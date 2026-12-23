"""Strict OCSF v1.x event normalization, idempotent storage, and DLQ routing.

Every raw event payload is hashed (SHA-256) before validation, checked for
required OCSF fields, timezone-aware UTC ``event_ts``, valid severity/category,
size ceiling, and caller TLP clearance. Malformed or unauthorized items never
crash a batch — they are written to ``ingest_dlq`` with the failure reason.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.engine import CursorResult
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from threatlens import tlp as tlp_rules
from threatlens.db import upsert_insert
from threatlens.models import IngestDlq, OcsfEvent
from threatlens.rawstore import RawStore

MAX_EVENT_BYTES = 65_536
MAX_BATCH_SIZE = 500
MAX_DLQ_PAYLOAD_CHARS = 16_384
_SAFE_SOURCE = re.compile(r"^[a-z0-9_.-]{1,64}$")
_SAFE_RAW_SOURCE = re.compile(r"[^a-z0-9_]+")

# Canonical OCSF v1.x class_uid -> category_uid mapping (non-exhaustive; unknown positive
# class_uid still requires an explicit category_uid in 1..8).
CLASS_CATEGORY: dict[int, int] = {
    1001: 1,  # File System Activity
    1002: 1,  # Kernel Extension Activity
    1007: 1,  # Process Activity
    2001: 2,  # Security Finding
    2002: 2,  # Vulnerability Finding
    2004: 2,  # Detection Finding
    3002: 3,  # Authentication
    3004: 3,  # Entity Management
    4001: 4,  # Network Activity
    4002: 4,  # HTTP Activity
    4003: 4,  # DNS Activity
    5001: 5,  # Device Inventory Info
    6003: 6,  # API Activity
}


class NormalizeError(Exception):
    """Raised when a raw telemetry item cannot be normalized to an OCSF envelope."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(detail or reason)
        self.reason = reason
        self.detail = detail


@dataclass(frozen=True)
class NormalizedEvent:
    org_id: str
    event_uid: str
    class_uid: int
    category_uid: int
    activity_id: int
    severity_id: int
    event_ts: datetime
    ingest_ts: datetime
    source: str
    tlp: str
    message: str
    payload: dict[str, Any]
    raw_sha256: str
    raw_bytes: bytes


@dataclass(frozen=True)
class IngestSummary:
    received: int
    accepted: int
    duplicates: int
    rejected: int


def _canonical_bytes(raw: Any) -> bytes:
    return json.dumps(raw, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode(
        "utf-8"
    )


def _parse_utc_ts(value: Any) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise NormalizeError("missing_event_ts", "event_ts must be a timezone-aware ISO-8601 string")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError as e:
        raise NormalizeError("invalid_event_ts", str(e)[:200]) from e
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise NormalizeError("naive_event_ts", "event_ts must include a timezone offset or 'Z'")
    return dt.astimezone(UTC)


def _safe_int(value: Any, field: str, *, lo: int, hi: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise NormalizeError(f"invalid_{field}", f"{field} must be an integer")
    if value < lo or value > hi:
        raise NormalizeError(f"invalid_{field}", f"{field} must be between {lo} and {hi}")
    return value


def _raw_store_source(source: str) -> str:
    cleaned = _SAFE_RAW_SOURCE.sub("_", source.lower()).strip("_")[:64]
    return f"ingest_{cleaned or 'unknown'}"[:64]


def normalize_event(
    raw: Any,
    *,
    default_source: str,
    org_id: str = "default",
    clearance: str = "TLP:GREEN",
    ingest_ts: datetime | None = None,
) -> NormalizedEvent:
    """Validate and normalize one raw JSON event into an OCSF envelope."""
    raw_bytes = _canonical_bytes(raw)
    if len(raw_bytes) > MAX_EVENT_BYTES:
        raise NormalizeError("payload_too_large", f"event exceeds {MAX_EVENT_BYTES} bytes")
    if not isinstance(raw, dict):
        raise NormalizeError("invalid_envelope", "event must be a JSON object")

    source = str(raw.get("source") or default_source).strip().lower()
    if not _SAFE_SOURCE.match(source):
        raise NormalizeError("invalid_source", "source must match [a-z0-9_.-]{1,64}")

    class_uid = _safe_int(raw.get("class_uid"), "class_uid", lo=1000, hi=9999)
    raw_cat = raw.get("category_uid")
    if raw_cat is None:
        cat = CLASS_CATEGORY.get(class_uid)
        if cat is None:
            raise NormalizeError("missing_category_uid", "unknown class_uid requires category_uid (1-8)")
        category_uid = cat
    else:
        category_uid = _safe_int(raw_cat, "category_uid", lo=1, hi=8)

    activity_id = _safe_int(raw.get("activity_id", 1), "activity_id", lo=0, hi=99)
    severity_id = _safe_int(raw.get("severity_id"), "severity_id", lo=0, hi=6)
    event_ts = _parse_utc_ts(raw.get("event_ts"))

    raw_tlp = raw.get("tlp")
    tlp = "TLP:GREEN" if raw_tlp is None else str(raw_tlp).strip().upper()
    if tlp not in tlp_rules.LEVELS:
        raise NormalizeError("invalid_tlp", f"unknown TLP marking {tlp!r}")
    if not tlp_rules.may_read(clearance, tlp):
        raise NormalizeError(
            "tlp_clearance_exceeded", f"caller clearance {clearance} cannot ingest {tlp}"
        )

    sha = hashlib.sha256(raw_bytes).hexdigest()
    provided_uid = raw.get("event_uid")
    if provided_uid is not None:
        uid = str(provided_uid).strip()
        if not uid or len(uid) > 64:
            raise NormalizeError("invalid_event_uid", "event_uid must be 1..64 characters")
    else:
        uid = sha

    message = str(raw.get("message") or "")[:4096]
    raw_payload = raw.get("payload")
    payload: dict[str, Any] = raw_payload if isinstance(raw_payload, dict) else {}
    now = (ingest_ts or datetime.now(UTC)).astimezone(UTC)

    return NormalizedEvent(
        org_id=(org_id or "default").strip()[:64],
        event_uid=uid,
        class_uid=class_uid,
        category_uid=category_uid,
        activity_id=activity_id,
        severity_id=severity_id,
        event_ts=event_ts,
        ingest_ts=now,
        source=source,
        tlp=tlp,
        message=message,
        payload=payload,
        raw_sha256=sha,
        raw_bytes=raw_bytes,
    )


async def ingest_batch(
    sm: async_sessionmaker[AsyncSession],
    events: list[Any],
    *,
    default_source: str,
    org_id: str = "default",
    clearance: str = "TLP:GREEN",
    raw_store: RawStore | None = None,
    now: datetime | None = None,
) -> IngestSummary:
    """Normalize and store a batch of events; malformed items go to ``ingest_dlq``."""
    ts = (now or datetime.now(UTC)).astimezone(UTC)
    accepted_rows: list[dict[str, Any]] = []
    dlq_rows: list[IngestDlq] = []
    seen_uids: set[str] = set()
    in_batch_dups = 0

    for item in events:
        try:
            ev = normalize_event(
                item,
                default_source=default_source,
                org_id=org_id,
                clearance=clearance,
                ingest_ts=ts,
            )
        except NormalizeError as err:
            raw_bytes = _canonical_bytes(item)
            dlq_rows.append(
                IngestDlq(
                    org_id=(org_id or "default").strip()[:64],
                    source=default_source[:64],
                    received_at=ts,
                    reason=err.reason[:120],
                    detail=err.detail[:1000],
                    raw_payload=raw_bytes.decode("utf-8", errors="replace")[:MAX_DLQ_PAYLOAD_CHARS],
                    raw_sha256=hashlib.sha256(raw_bytes).hexdigest(),
                )
            )
            continue

        if ev.event_uid in seen_uids:
            in_batch_dups += 1
            continue
        seen_uids.add(ev.event_uid)

        raw_ref: str | None = None
        if raw_store is not None:
            _, raw_ref = raw_store.put(_raw_store_source(ev.source), ev.raw_bytes)

        accepted_rows.append(
            {
                "org_id": ev.org_id,
                "event_uid": ev.event_uid,
                "class_uid": ev.class_uid,
                "category_uid": ev.category_uid,
                "activity_id": ev.activity_id,
                "severity_id": ev.severity_id,
                "event_ts": ev.event_ts,
                "ingest_ts": ev.ingest_ts,
                "source": ev.source,
                "tlp": ev.tlp,
                "message": ev.message,
                "payload": ev.payload,
                "raw_ref": raw_ref,
                "raw_sha256": ev.raw_sha256,
            }
        )

    inserted = 0
    async with sm() as s, s.begin():
        for row in accepted_rows:
            stmt = (
                upsert_insert(s, OcsfEvent)
                .values(**row)
                .on_conflict_do_nothing(index_elements=["event_uid"])
            )
            res = await s.execute(stmt)
            if isinstance(res, CursorResult) and (res.rowcount or 0) > 0:
                inserted += 1
        if dlq_rows:
            s.add_all(dlq_rows)

    db_dups = len(accepted_rows) - inserted
    return IngestSummary(
        received=len(events),
        accepted=inserted,
        duplicates=in_batch_dups + db_dups,
        rejected=len(dlq_rows),
    )
