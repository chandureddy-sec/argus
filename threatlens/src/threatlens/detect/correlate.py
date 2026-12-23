"""Sliding-window SIEM correlation evaluator over OCSF events (Phase 3.3).

Evaluates declarative threshold rules over normalized ``OcsfEvent`` streams,
grouping by entity attribute (e.g. ``payload.src_ip`` or ``payload.user``),
mapping hits to MITRE ATT&CK tactics/techniques, propagating the strictest
TLP marking across contributing events, and emitting deterministic dedup keys
so replays never duplicate alerts.
"""

from __future__ import annotations

import hashlib
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from threatlens import tlp as tlp_rules
from threatlens.models import OcsfEvent


class EventLike(Protocol):
    event_uid: str
    class_uid: int
    severity_id: int
    event_ts: datetime
    source: str
    tlp: str
    payload: dict[str, Any]


@dataclass(frozen=True)
class CorrelationRule:
    id: str
    title: str
    tactic: str
    technique: str
    window_seconds: int
    threshold: int
    group_by: str = "src_ip"
    class_uid: int | None = None
    severity_min: int = 0
    source: str | None = None
    falsepositives: tuple[str, ...] = ()


@dataclass(frozen=True)
class CorrelatedAlert:
    dedup_key: str
    rule_id: str
    title: str
    tactic: str
    technique: str
    group_key: str
    group_value: str
    hit_count: int
    tlp: str
    first_seen: datetime
    last_seen: datetime
    event_uids: tuple[str, ...]


def _aware_utc(dt: datetime) -> datetime:
    return (dt if dt.tzinfo else dt.replace(tzinfo=UTC)).astimezone(UTC)


def _extract_field(payload: dict[str, Any], path: str) -> str | None:
    cur: Any = payload
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    if cur is None or isinstance(cur, (dict, list)):
        return None
    val = str(cur).strip()
    return val if val else None


def _dedup_key(rule_id: str, group_value: str, bucket_start: datetime, window_s: int) -> str:
    bucket = int(bucket_start.timestamp()) // max(1, window_s)
    raw = f"{rule_id}|{group_value}|{bucket}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def evaluate_window(
    events: Sequence[EventLike],
    rule: CorrelationRule,
) -> list[CorrelatedAlert]:
    """Evaluate one sliding-window correlation rule over an in-memory event list."""
    if rule.threshold < 1 or rule.window_seconds < 1:
        raise ValueError("threshold and window_seconds must be positive")

    grouped: dict[str, list[EventLike]] = defaultdict(list)
    for ev in events:
        if rule.class_uid is not None and ev.class_uid != rule.class_uid:
            continue
        if ev.severity_id < rule.severity_min:
            continue
        if rule.source is not None and ev.source != rule.source:
            continue
        val = _extract_field(ev.payload or {}, rule.group_by)
        if val is None:
            continue
        grouped[val].append(ev)

    window = timedelta(seconds=rule.window_seconds)
    alerts: list[CorrelatedAlert] = []
    seen_keys: set[str] = set()

    for group_value, group_events in sorted(grouped.items()):
        ordered = sorted(group_events, key=lambda e: (_aware_utc(e.event_ts), e.event_uid))
        left = 0
        for right, cur in enumerate(ordered):
            cur_ts = _aware_utc(cur.event_ts)
            while left <= right and cur_ts - _aware_utc(ordered[left].event_ts) > window:
                left += 1
            slice_ = ordered[left : right + 1]
            if len(slice_) < rule.threshold:
                continue
            first_ts = _aware_utc(slice_[0].event_ts)
            key = _dedup_key(rule.id, group_value, first_ts, rule.window_seconds)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            strictest_tlp = tlp_rules.stricter(*(e.tlp for e in slice_))
            alerts.append(
                CorrelatedAlert(
                    dedup_key=key,
                    rule_id=rule.id,
                    title=rule.title,
                    tactic=rule.tactic,
                    technique=rule.technique,
                    group_key=rule.group_by,
                    group_value=group_value,
                    hit_count=len(slice_),
                    tlp=strictest_tlp,
                    first_seen=first_ts,
                    last_seen=cur_ts,
                    event_uids=tuple(e.event_uid for e in slice_),
                )
            )
    return alerts


async def evaluate_store(
    sm: async_sessionmaker[AsyncSession],
    rules: Sequence[CorrelationRule],
    *,
    since: datetime,
    now: datetime | None = None,
) -> list[CorrelatedAlert]:
    """Load OCSF events from ``since``..``now`` and evaluate all correlation rules."""
    until = _aware_utc(now or datetime.now(UTC))
    start = _aware_utc(since)
    async with sm() as s:
        rows = (
            await s.scalars(
                select(OcsfEvent)
                .where(OcsfEvent.event_ts >= start, OcsfEvent.event_ts <= until)
                .order_by(OcsfEvent.event_ts, OcsfEvent.id)
            )
        ).all()
    out: list[CorrelatedAlert] = []
    for rule in rules:
        out.extend(evaluate_window(rows, rule))
    return out
