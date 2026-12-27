"""Argus UI session-cookie routes for OCSF SIEM events, DLQ, and correlation."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.engine import CursorResult

from threatlens import tlp as tlp_rules
from threatlens.auth import same_origin
from threatlens.db import upsert_insert
from threatlens.detect.correlate import CorrelationRule, evaluate_store
from threatlens.models import AlertEvent, AlertRule, IngestDlq, OcsfEvent
from threatlens.rawstore import RawStore
from threatlens.siem.ocsf import MAX_BATCH_SIZE, ingest_batch
from threatlens.webapp import _me, _settings, _sm

router = APIRouter(prefix="/app/api/siem", include_in_schema=False)

BUILTIN_CORRELATION_RULES: tuple[CorrelationRule, ...] = (
    CorrelationRule(
        id="ssh_brute_force",
        title="Repeated authentication failures from one source IP",
        tactic="credential-access",
        technique="T1110",
        window_seconds=300,
        threshold=3,
        group_by="src_ip",
        class_uid=3002,
        severity_min=2,
    ),
    CorrelationRule(
        id="high_sev_detection_burst",
        title="High-severity detection finding burst",
        tactic="command-and-control",
        technique="T1071",
        window_seconds=600,
        threshold=2,
        group_by="src_ip",
        class_uid=2004,
        severity_min=4,
    ),
    CorrelationRule(
        id="network_beacon_repeat",
        title="Repeated network activity to same destination IP",
        tactic="command-and-control",
        technique="T1071.001",
        window_seconds=600,
        threshold=3,
        group_by="dst_ip",
        class_uid=4001,
        severity_min=2,
    ),
)


class IngestIn(BaseModel):
    source: str = Field(default="argus_ui", pattern=r"^[a-z0-9_.-]{1,64}$")
    org_id: str = Field(default="default", min_length=1, max_length=64)
    events: list[Any] = Field(min_length=1, max_length=MAX_BATCH_SIZE)


class CorrelateIn(BaseModel):
    hours: int = Field(default=24, ge=1, le=720)
    persist: bool = True


def _iso(dt: datetime) -> str:
    return (dt if dt.tzinfo else dt.replace(tzinfo=UTC)).astimezone(UTC).isoformat()


@router.get("/events")
async def list_events(
    request: Request,
    severity_min: Annotated[int | None, Query(ge=0, le=6)] = None,
    class_uid: Annotated[int | None, Query(ge=1000, le=9999)] = None,
    source: Annotated[str | None, Query(max_length=64)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 100,
) -> dict[str, Any]:
    """Return TLP-filtered OCSF events and summary counts for Argus."""
    me = await _me(request)
    allowed = tlp_rules.readable(me.clearance)
    conds: list[Any] = [OcsfEvent.tlp.in_(allowed)]
    if severity_min is not None:
        conds.append(OcsfEvent.severity_id >= severity_min)
    if class_uid is not None:
        conds.append(OcsfEvent.class_uid == class_uid)
    if source:
        conds.append(OcsfEvent.source == source)

    async with _sm(request)() as s:
        total = int(
            await s.scalar(select(func.count()).select_from(OcsfEvent).where(OcsfEvent.tlp.in_(allowed))) or 0
        )
        high_crit = int(
            await s.scalar(
                select(func.count())
                .select_from(OcsfEvent)
                .where(OcsfEvent.tlp.in_(allowed), OcsfEvent.severity_id >= 4)
            )
            or 0
        )
        dlq_open = 0
        if me.can("analyst"):
            dlq_open = int(
                await s.scalar(select(func.count()).select_from(IngestDlq).where(IngestDlq.status == "open"))
                or 0
            )
        rows = (
            await s.scalars(
                select(OcsfEvent)
                .where(*conds)
                .order_by(OcsfEvent.event_ts.desc(), OcsfEvent.id.desc())
                .limit(limit)
            )
        ).all()

    return {
        "summary": {"total": total, "highCritical": high_crit, "dlqOpen": dlq_open},
        "items": [
            {
                "id": r.id,
                "eventUid": r.event_uid,
                "orgId": r.org_id,
                "classUid": r.class_uid,
                "categoryUid": r.category_uid,
                "severityId": r.severity_id,
                "eventTs": _iso(r.event_ts),
                "ingestTs": _iso(r.ingest_ts),
                "source": r.source,
                "tlp": r.tlp,
                "message": r.message,
                "payload": r.payload,
                "rawSha256": r.raw_sha256,
            }
            for r in rows
        ],
    }


@router.get("/dlq")
async def list_dlq(
    request: Request,
    limit: Annotated[int, Query(ge=1, le=200)] = 100,
) -> dict[str, Any]:
    """Return dead-lettered ingestion items (analyst+ only)."""
    me = await _me(request)
    if not me.can("analyst"):
        raise HTTPException(403, "analyst role required")
    async with _sm(request)() as s:
        rows = (
            await s.scalars(
                select(IngestDlq).order_by(IngestDlq.received_at.desc(), IngestDlq.id.desc()).limit(limit)
            )
        ).all()
    return {
        "items": [
            {
                "id": r.id,
                "source": r.source,
                "receivedAt": _iso(r.received_at),
                "reason": r.reason,
                "detail": r.detail,
                "rawSha256": r.raw_sha256,
                "retryCount": r.retry_count,
                "status": r.status,
            }
            for r in rows
        ]
    }


@router.post("/ingest")
async def post_ingest(body: IngestIn, request: Request) -> dict[str, int]:
    """Ingest a JSON batch of OCSF events from the Argus UI (analyst+ only)."""
    same_origin(request)
    me = await _me(request)
    if not me.can("analyst"):
        raise HTTPException(403, "analyst role required")
    res = await ingest_batch(
        _sm(request),
        body.events,
        default_source=body.source,
        org_id=body.org_id,
        clearance=me.clearance,
        raw_store=RawStore(_settings(request).data_dir),
    )
    return {
        "received": res.received,
        "accepted": res.accepted,
        "duplicates": res.duplicates,
        "rejected": res.rejected,
    }


async def run_and_persist_correlation(
    sm: Any,
    *,
    hours: int = 24,
    persist: bool = True,
) -> tuple[list[Any], int]:
    """Evaluate built-in sliding-window correlation rules and optionally persist deduplicated alerts."""
    now = datetime.now(UTC)
    since = now - timedelta(hours=hours)
    hits = await evaluate_store(sm, BUILTIN_CORRELATION_RULES, since=since, now=now)
    persisted = 0
    if persist and hits:
        async with sm() as s, s.begin():
            rule = await s.scalar(select(AlertRule).where(AlertRule.name == "siem-correlation"))
            if rule is None:
                rule = AlertRule(
                    name="siem-correlation",
                    kind="environment",
                    enabled=True,
                    params={"source": "ocsf_correlation"},
                    channels=[],
                    max_tlp="TLP:AMBER+STRICT",
                    cursor={},
                    created_by="system",
                    created_at=now,
                    updated_at=now,
                )
                s.add(rule)
                await s.flush()
            for h in hits:
                stmt = (
                    upsert_insert(s, AlertEvent)
                    .values(
                        rule_id=rule.id,
                        dedup_key=f"corr:{h.dedup_key}",
                        title=f"[{h.technique}] {h.title}"[:300],
                        body={
                            "lines": [
                                f"{h.group_key}={h.group_value} ({h.hit_count} events)",
                                f"window: {_iso(h.first_seen)} -> {_iso(h.last_seen)}",
                            ],
                            "link": "/events",
                        },
                        tlp=h.tlp,
                        created_at=now,
                        delivered={"in_app": "recorded"},
                    )
                    .on_conflict_do_nothing(index_elements=["rule_id", "dedup_key"])
                )
                res = await s.execute(stmt)
                if isinstance(res, CursorResult) and (res.rowcount or 0) > 0:
                    persisted += 1
    return hits, persisted


@router.post("/correlate")
async def run_correlate(body: CorrelateIn, request: Request) -> dict[str, Any]:
    """Run built-in sliding-window correlation rules over recent OCSF events."""
    same_origin(request)
    me = await _me(request)
    if not me.can("analyst"):
        raise HTTPException(403, "analyst role required")
    hits, persisted = await run_and_persist_correlation(_sm(request), hours=body.hours, persist=body.persist)
    # Filter correlated alerts by caller TLP clearance.
    visible = [h for h in hits if tlp_rules.may_read(me.clearance, h.tlp)]
    return {
        "rulesChecked": len(BUILTIN_CORRELATION_RULES),
        "windowHours": body.hours,
        "persisted": persisted,
        "hits": [
            {
                "dedupKey": h.dedup_key,
                "ruleId": h.rule_id,
                "title": h.title,
                "tactic": h.tactic,
                "technique": h.technique,
                "groupKey": h.group_key,
                "groupValue": h.group_value,
                "hitCount": h.hit_count,
                "tlp": h.tlp,
                "firstSeen": _iso(h.first_seen),
                "lastSeen": _iso(h.last_seen),
                "eventUids": list(h.event_uids),
            }
            for h in visible
        ],
    }
