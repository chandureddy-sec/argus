"""MISP Threat Intelligence hub API (/app/api/misp) inside Argus.

Session-cookie authenticated (same as the rest of /app/api). Only contacts the
admin-configured ``TL_MISP_URL`` (never caller-supplied URLs), routes every
request through ``SafeHttp`` with SSRF protection, enforces TLP clearance on
reads, requires ``analyst+`` + same-origin CSRF on pull/push, records audit
logs, and never exposes ``TL_MISP_API_KEY``.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

import httpx
from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from threatlens import tlp as tlp_rules
from threatlens.auth import same_origin
from threatlens.collect import stix_pattern, utcnow
from threatlens.connectors.custom import _MISP_TLP, FeedSpec, fetch_misp, parse_misp
from threatlens.db import upsert_insert
from threatlens.ioc.defang import defang
from threatlens.ioc.normalize import guess, normalize
from threatlens.ioc.types import Observable
from threatlens.models import AuditLog, Indicator, Sighting, Source
from threatlens.models import Observable as ObsRow
from threatlens.net.http import FetchError, SafeHttp, make_transport
from threatlens.settings import Settings
from threatlens.share import select as sel
from threatlens.share import sinks
from threatlens.webapp import _me, _settings, _sm

router = APIRouter(prefix="/app/api/misp", include_in_schema=False)

HUB_SOURCE_NAME = "misp-hub"
_MAX_PUSH_LIMIT = 500
_MAX_EVENT_LIMIT = 100
_STIX_NS = uuid.UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")
_THREAT_LEVEL = {"1": "High", "2": "Medium", "3": "Low", "4": "Undefined"}
_ANALYSIS = {"0": "Initial", "1": "Ongoing", "2": "Complete"}


class MispPushIn(BaseModel):
    min_score: float = Field(default=60.0, ge=0, le=100)
    max_tlp: Literal["TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT"] = "TLP:GREEN"
    distribution: int = Field(default=0, ge=0, le=3)
    publish: bool = False
    limit: int = Field(default=100, ge=1, le=_MAX_PUSH_LIMIT)


def _valid_base(raw: str | None) -> str | None:
    if not raw:
        return None
    base = raw.strip().rstrip("/")
    parsed = urlsplit(base)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return None
    if parsed.username or parsed.password:
        return None
    return base


def _cfg(settings: Settings) -> tuple[str | None, str | None]:
    base = _valid_base(settings.misp_url)
    key = settings.misp_api_key.get_secret_value().strip() if settings.misp_api_key else ""
    return base, key or None


def _headers(key: str) -> dict[str, str]:
    return {"Authorization": key, "Accept": "application/json"}


def _http_client(request: Request, settings: Settings) -> SafeHttp:
    override: httpx.AsyncBaseTransport | None = getattr(request.app.state, "misp_transport", None)
    if override is not None:
        return SafeHttp(transport=override, allow_http=True, timeout=30.0, retries=0)
    internal = bool(settings.misp_allow_internal)
    loopback = internal and bool(settings.allow_loopback_destinations)
    transport = make_transport(internal=internal, loopback=loopback)
    return SafeHttp(transport=transport, allow_http=internal, timeout=30.0, retries=0)


def _event_tlp(raw_tags: Any) -> str:
    tlp = "TLP:CLEAR"
    for t in raw_tags or []:
        if isinstance(t, dict):
            name = str(t.get("name", "")).strip().lower()
            if name in _MISP_TLP:
                tlp = tlp_rules.stricter(tlp, _MISP_TLP[name])
    return tlp


def _tag_names(raw_tags: Any) -> list[str]:
    out: list[str] = []
    for t in raw_tags or []:
        if isinstance(t, dict) and t.get("name"):
            out.append(str(t["name"])[:80])
    return out


def _safe_int(val: Any, fallback: int) -> int:
    try:
        return int(val)
    except (TypeError, ValueError):
        return fallback


def _shape_event(ev: dict[str, Any], *, include_attrs: bool = False) -> dict[str, Any]:
    tags_raw = ev.get("Tag") or []
    tlp = _event_tlp(tags_raw)
    orgc = ev.get("Orgc")
    org: dict[str, Any] = orgc if isinstance(orgc, dict) else {}
    tl_id = str(ev.get("threat_level_id", "4"))
    an_id = str(ev.get("analysis", "0"))
    attrs_raw = ev.get("Attribute")
    attr_list = attrs_raw if isinstance(attrs_raw, list) else []
    out: dict[str, Any] = {
        "id": str(ev.get("id", "")),
        "uuid": str(ev.get("uuid", "")),
        "info": str(ev.get("info", "")),
        "date": str(ev.get("date", "")),
        "org": str(org.get("name", "")),
        "threatLevel": _THREAT_LEVEL.get(tl_id, "Undefined"),
        "analysis": _ANALYSIS.get(an_id, "Initial"),
        "published": bool(ev.get("published")),
        "attributeCount": _safe_int(ev.get("attribute_count"), len(attr_list))
        if ev.get("attribute_count") not in (None, "")
        else len(attr_list),
        "tlp": tlp,
        "tags": _tag_names(tags_raw),
    }
    if include_attrs:
        attrs = []
        for a in ev.get("Attribute") or []:
            if not isinstance(a, dict) or a.get("deleted") in (True, "1", 1):
                continue
            attrs.append(
                {
                    "id": str(a.get("id", "")),
                    "type": str(a.get("type", "")),
                    "category": str(a.get("category", "")),
                    "value": str(a.get("value", "")),
                    "toIds": bool(a.get("to_ids")),
                    "comment": str(a.get("comment", ""))[:300],
                    "tlp": tlp_rules.stricter(tlp, _event_tlp(a.get("Tag") or [])),
                }
            )
        out["attributes"] = attrs
    return out


def _safe_err(e: Exception, key: str | None) -> str:
    msg = str(e) or type(e).__name__
    if key:
        msg = msg.replace(key, "[redacted]")
    return msg[:240]


@router.get("/status")
async def status(request: Request) -> dict[str, Any]:
    """Return connection state and MISP server version without exposing the API key."""
    await _me(request)
    s = _settings(request)
    base, key = _cfg(s)
    if not base or not key:
        return {
            "configured": False,
            "reachable": False,
            "url": base,
            "version": None,
            "allowInternal": bool(s.misp_allow_internal),
            "error": None,
        }
    try:
        async with _http_client(request, s) as http:
            res = await http.get(f"{base}/servers/getVersion", headers=_headers(key))
            ev_count: int | None = None
            try:
                ev_res = await http.post_json(
                    f"{base}/events/restSearch",
                    {"returnFormat": "json", "metadata": True, "limit": 100, "page": 1},
                    headers=_headers(key),
                )
                ev_doc = json.loads(ev_res.body or b"{}")
                resp_list = ev_doc.get("response") if isinstance(ev_doc, dict) else None
                if isinstance(resp_list, list):
                    ev_count = len(resp_list)
            except (FetchError, ValueError):
                ev_count = None
        doc = json.loads(res.body or b"{}")
        ver = (str(doc.get("version") or "") or None) if isinstance(doc, dict) else None
        return {
            "configured": True,
            "reachable": True,
            "url": base,
            "version": ver,
            "eventCount": ev_count,
            "allowInternal": bool(s.misp_allow_internal),
            "error": None,
        }
    except (FetchError, ValueError) as e:
        return {
            "configured": True,
            "reachable": False,
            "url": base,
            "version": None,
            "eventCount": None,
            "allowInternal": bool(s.misp_allow_internal),
            "error": _safe_err(e, key),
        }


@router.get("/events")
async def list_events(
    request: Request,
    q: Annotated[str | None, Query(max_length=120)] = None,
    limit: Annotated[int, Query(ge=1, le=_MAX_EVENT_LIMIT)] = 30,
) -> dict[str, Any]:
    """List recent MISP events filtered to the caller's TLP clearance."""
    me = await _me(request)
    s = _settings(request)
    base, key = _cfg(s)
    if not base or not key:
        raise HTTPException(503, "MISP is not configured (set TL_MISP_URL and TL_MISP_API_KEY)")

    payload: dict[str, Any] = {
        "returnFormat": "json",
        "metadata": True,
        "limit": limit,
        "page": 1,
    }
    if q and q.strip():
        payload["eventinfo"] = q.strip()
    try:
        async with _http_client(request, s) as http:
            res = await http.post_json(f"{base}/events/restSearch", payload, headers=_headers(key))
        doc = json.loads(res.body or b"{}")
    except (FetchError, ValueError) as e:
        raise HTTPException(502, f"MISP error: {_safe_err(e, key)}") from e

    items: list[dict[str, Any]] = []
    hidden = 0
    resp_list = doc.get("response") if isinstance(doc, dict) else None
    for wrap in resp_list if isinstance(resp_list, list) else []:
        ev = wrap.get("Event") if isinstance(wrap, dict) else None
        if not isinstance(ev, dict):
            continue
        shaped = _shape_event(ev)
        if not tlp_rules.may_read(me.clearance, shaped["tlp"]):
            hidden += 1
            continue
        items.append(shaped)
    return {"items": items, "hiddenByTlp": hidden}


@router.get("/events/{event_id}")
async def get_event(request: Request, event_id: int) -> dict[str, Any]:
    """Return one MISP event with attributes; hidden above the caller's TLP clearance."""
    me = await _me(request)
    s = _settings(request)
    base, key = _cfg(s)
    if not base or not key:
        raise HTTPException(503, "MISP is not configured (set TL_MISP_URL and TL_MISP_API_KEY)")
    try:
        async with _http_client(request, s) as http:
            res = await http.get(f"{base}/events/view/{event_id}", headers=_headers(key))
        doc = json.loads(res.body or b"{}")
    except FetchError as e:
        if e.status == 404:
            raise HTTPException(404, "MISP event not found") from e
        raise HTTPException(502, f"MISP error: {_safe_err(e, key)}") from e
    except ValueError as e:
        raise HTTPException(502, f"MISP returned invalid JSON: {_safe_err(e, key)}") from e

    ev = doc.get("Event") if isinstance(doc, dict) else None
    if not isinstance(ev, dict):
        raise HTTPException(404, "MISP event not found")
    shaped = _shape_event(ev, include_attrs=True)
    if not tlp_rules.may_read(me.clearance, shaped["tlp"]):
        raise HTTPException(404, "MISP event not found")
    shaped["attributes"] = [a for a in shaped["attributes"] if tlp_rules.may_read(me.clearance, a["tlp"])]
    return shaped


@router.get("/search")
async def search_attributes(
    request: Request,
    q: Annotated[str, Query(min_length=2, max_length=200)],
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> dict[str, Any]:
    """Search MISP attributes by value (IP, domain, hash, URL) with TLP filtering."""
    me = await _me(request)
    s = _settings(request)
    base, key = _cfg(s)
    if not base or not key:
        raise HTTPException(503, "MISP is not configured (set TL_MISP_URL and TL_MISP_API_KEY)")
    payload: dict[str, Any] = {
        "returnFormat": "json",
        "value": q.strip(),
        "deleted": False,
        "includeEventTags": True,
        "limit": limit,
    }
    try:
        async with _http_client(request, s) as http:
            res = await http.post_json(f"{base}/attributes/restSearch", payload, headers=_headers(key))
        doc = json.loads(res.body or b"{}")
    except (FetchError, ValueError) as e:
        raise HTTPException(502, f"MISP error: {_safe_err(e, key)}") from e

    items: list[dict[str, Any]] = []
    hidden = 0
    resp_obj = doc.get("response") if isinstance(doc, dict) else None
    attr_rows = resp_obj.get("Attribute") if isinstance(resp_obj, dict) else None
    for a in attr_rows if isinstance(attr_rows, list) else []:
        if not isinstance(a, dict) or a.get("deleted") in (True, "1", 1):
            continue
        ev_raw = a.get("Event")
        ev: dict[str, Any] = ev_raw if isinstance(ev_raw, dict) else {}
        tlp = tlp_rules.stricter(_event_tlp(ev.get("Tag")), _event_tlp(a.get("Tag")))
        if not tlp_rules.may_read(me.clearance, tlp):
            hidden += 1
            continue
        items.append(
            {
                "id": str(a.get("id", "")),
                "eventId": str(a.get("event_id", "")),
                "eventInfo": str(ev.get("info", ""))[:200],
                "type": str(a.get("type", "")),
                "category": str(a.get("category", "")),
                "value": str(a.get("value", "")),
                "toIds": bool(a.get("to_ids")),
                "tlp": tlp,
                "timestamp": str(a.get("timestamp", "")),
            }
        )
    return {"items": items, "hiddenByTlp": hidden}


async def _ensure_hub_source(session: AsyncSession, base_url: str) -> Source:
    src = await session.scalar(select(Source).where(Source.name == HUB_SOURCE_NAME))
    if src is not None:
        return src
    src = Source(
        name=HUB_SOURCE_NAME,
        title="MISP Threat Intel Hub",
        kind="custom",
        homepage=base_url,
        reliability="B",
        reliability_note="Configured directly via TL_MISP_URL inside Threat Intel.",
        license="Organization / MISP sharing policy",
        license_url="",
        commercial_use=True,
        redistribution=False,
        upstream="misp",
        interval_minutes=360,
        tlp_default="TLP:GREEN",
        requires_key=True,
        enabled=True,
        checkpoint={},
    )
    session.add(src)
    await session.flush()
    return src


@router.post("/pull")
async def pull_from_misp(request: Request) -> dict[str, Any]:
    """Pull published to_ids attributes from MISP into Argus indicators (reusing custom.py)."""
    same_origin(request)
    me = await _me(request)
    if not me.can("analyst"):
        raise HTTPException(403, "analyst role required")
    s = _settings(request)
    base, key = _cfg(s)
    if not base or not key:
        raise HTTPException(503, "MISP is not configured (set TL_MISP_URL and TL_MISP_API_KEY)")

    async with _sm(request)() as db, db.begin():
        src = await _ensure_hub_source(db, base)
        cp = dict(src.checkpoint or {})
        src_id = src.id

    try:
        async with _http_client(request, s) as http:
            res = await fetch_misp(http, f"{base}/attributes/restSearch", _headers(key), cp)
    except (FetchError, ValueError) as e:
        raise HTTPException(502, f"MISP pull failed: {_safe_err(e, key)}") from e

    spec = FeedSpec(
        name=HUB_SOURCE_NAME,
        title="MISP Threat Intel Hub",
        url=f"{base}/attributes/restSearch",
        format="misp",
        tlp="TLP:GREEN",
        confidence=70,
    )
    fetched = imported = skipped = 0
    now = utcnow()
    async with _sm(request)() as db, db.begin():
        for item in parse_misp(spec, res.body):
            fetched += 1
            norm = normalize(item.type, item.value) if item.type is not None else guess(item.value)
            if not isinstance(norm, Observable):
                skipped += 1
                continue
            obs = norm
            conf = item.confidence if item.confidence is not None else 70
            seen = item.seen_at or now
            if seen.tzinfo is None:
                seen = seen.replace(tzinfo=UTC)
            await db.execute(
                upsert_insert(db, ObsRow).values(
                    type=obs.type.value,
                    value=obs.value,
                    canonical_key=obs.key,
                    defanged=defang(obs.value, obs.type),
                    first_seen=seen,
                    last_seen=seen,
                    sightings_count=1,
                )
            )
            obs_row = await db.scalar(select(ObsRow).where(ObsRow.canonical_key == obs.key))
            if obs_row is None:
                skipped += 1
                continue
            tlp_val = tlp_rules.normalize(item.tlp)
            stix_id = f"indicator--{uuid.uuid5(_STIX_NS, obs.key)}"
            await db.execute(
                upsert_insert(db, Indicator).values(
                    observable_id=obs_row.id,
                    stix_id=stix_id,
                    pattern=stix_pattern(obs),
                    valid_from=seen,
                    confidence=conf,
                    priority_score=float(conf),
                    tlp=tlp_val,
                    status="active",
                    labels=list(item.labels),
                )
            )
            ind_row = await db.scalar(select(Indicator).where(Indicator.observable_id == obs_row.id))
            if ind_row is None:
                skipped += 1
                continue
            ind_row.tlp = tlp_rules.stricter(ind_row.tlp, tlp_val)
            existing_s = await db.scalar(
                select(Sighting).where(Sighting.indicator_id == ind_row.id, Sighting.source_id == src_id)
            )
            if existing_s is None:
                db.add(
                    Sighting(
                        indicator_id=ind_row.id,
                        source_id=src_id,
                        first_seen=seen,
                        last_seen=seen,
                        times_reported=1,
                        confidence=conf,
                        labels=list(item.labels),
                        context=dict(item.context),
                    )
                )
                imported += 1
            else:
                existing_s.last_seen = max(
                    existing_s.last_seen.replace(tzinfo=UTC)
                    if existing_s.last_seen.tzinfo is None
                    else existing_s.last_seen,
                    seen,
                )
                existing_s.times_reported += 1

        src_row = await db.get(Source, src_id)
        if src_row is not None:
            mark = res.headers.get("misp_timestamp")
            if mark:
                src_row.checkpoint = {**(src_row.checkpoint or {}), "misp_timestamp": mark}
            src_row.last_run_at = now
            src_row.last_success_at = now
            src_row.health = "ok"
            src_row.last_error = None
        db.add(
            AuditLog(
                actor=me.name[:100],
                action="misp.pull",
                target=base[:500],
                details={"fetched": fetched, "imported": imported, "skipped": skipped},
            )
        )
    return {
        "fetched": fetched,
        "imported": imported,
        "skipped": skipped,
        "updated": fetched - imported - skipped,
    }


@router.post("/push")
async def push_to_misp(request: Request, body: MispPushIn) -> dict[str, Any]:
    """Push shareable Argus indicators to MISP as events (one event per TLP level)."""
    same_origin(request)
    me = await _me(request)
    if not me.can("analyst"):
        raise HTTPException(403, "analyst role required")
    s = _settings(request)
    base, key = _cfg(s)
    if not base or not key:
        raise HTTPException(503, "MISP is not configured (set TL_MISP_URL and TL_MISP_API_KEY)")

    if not tlp_rules.may_read(me.clearance, body.max_tlp):
        raise HTTPException(403, f"your clearance ({me.clearance}) cannot push {body.max_tlp}")

    rules = sel.Rules(max_tlp=body.max_tlp, min_score=body.min_score, revocations=False)
    async with _sm(request)() as db:
        rows = await sel.page(db, rules, limit=body.limit)

    if not rows:
        return {"sent": 0, "heldBack": 0, "events": []}

    try:
        async with _http_client(request, s) as http:
            sent_res = await sinks.misp_push(
                http,
                {"url": base, "distribution": body.distribution, "publish": body.publish},
                {"key": key},
                rows,
                s.org_identity,
            )
    except (FetchError, ValueError) as e:
        raise HTTPException(502, f"MISP push failed: {_safe_err(e, key)}") from e

    async with _sm(request)() as db, db.begin():
        db.add(
            AuditLog(
                actor=me.name[:100],
                action="misp.push",
                target=base[:500],
                details={
                    "sent": sent_res.sent,
                    "heldBack": sent_res.held_back,
                    "maxTlp": body.max_tlp,
                    "minScore": body.min_score,
                    "publish": body.publish,
                    "events": sent_res.detail.get("events", []),
                },
            )
        )
    return {
        "sent": sent_res.sent,
        "heldBack": sent_res.held_back,
        "events": sent_res.detail.get("events", []),
    }
