"""Phase 1.2-1.3 tests: OCSF normalization, dual UTC timestamps, RawStore archiving,
idempotency, DLQ routing, RBAC, backpressure, and TLP clearance filtering."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from threatlens.api.app import create_app
from threatlens.auth import MemoryRateLimiter, create_key
from threatlens.models import IngestDlq, OcsfEvent
from threatlens.rawstore import RawStore
from threatlens.settings import Settings
from threatlens.siem.ocsf import (
    MAX_BATCH_SIZE,
    MAX_EVENT_BYTES,
    NormalizeError,
    ingest_batch,
    normalize_event,
)

SM = async_sessionmaker[AsyncSession]


def _sample_event(**overrides: Any) -> dict[str, Any]:
    ev: dict[str, Any] = {
        "class_uid": 2004,
        "severity_id": 4,
        "event_ts": "2026-12-23T13:00:00+05:30",
        "message": "Suspicious C2 beacon detected",
        "tlp": "TLP:GREEN",
        "payload": {"src_ip": "198.51.100.10", "dst_port": 443},
    }
    ev.update(overrides)
    return ev


def test_normalize_converts_offset_ts_to_utc_and_infers_category() -> None:
    ev = normalize_event(_sample_event(), default_source="edr-01", org_id="acme")
    assert ev.class_uid == 2004
    assert ev.category_uid == 2
    assert ev.event_ts.tzinfo == UTC
    assert ev.event_ts.hour == 7
    assert ev.event_ts.minute == 30
    assert ev.source == "edr-01"
    assert ev.org_id == "acme"
    assert len(ev.raw_sha256) == 64


@pytest.mark.parametrize(
    ("bad", "reason"),
    [
        ("not-an-object", "invalid_envelope"),
        (_sample_event(event_ts="2026-12-23T13:00:00"), "naive_event_ts"),
        (_sample_event(event_ts=""), "missing_event_ts"),
        (_sample_event(class_uid=9999), "missing_category_uid"),
        (_sample_event(severity_id=9), "invalid_severity_id"),
        (_sample_event(severity_id=True), "invalid_severity_id"),
        (_sample_event(tlp="TLP:PURPLE"), "invalid_tlp"),
        (_sample_event(tlp="TLP:RED"), "tlp_clearance_exceeded"),
        (_sample_event(message="x" * (MAX_EVENT_BYTES + 10)), "payload_too_large"),
    ],
)
def test_normalize_rejects_malformed_or_unauthorized_events(bad: Any, reason: str) -> None:
    with pytest.raises(NormalizeError) as exc:
        normalize_event(bad, default_source="sensor1", clearance="TLP:GREEN")
    assert exc.value.reason == reason


async def test_ingest_batch_idempotency_dlq_and_rawstore(sm: SM, tmp_path: Path) -> None:
    store = RawStore(tmp_path / "data")
    valid = _sample_event(event_uid="evt-001")
    bad = _sample_event(event_ts="2026-12-23T00:00:00")  # naive
    now = datetime(2026, 12, 23, 8, 0, tzinfo=UTC)

    first = await ingest_batch(
        sm,
        [valid, valid, bad],
        default_source="fw-edge",
        clearance="TLP:AMBER",
        raw_store=store,
        now=now,
    )
    assert first.received == 3
    assert first.accepted == 1
    assert first.duplicates == 1
    assert first.rejected == 1

    second = await ingest_batch(
        sm,
        [valid],
        default_source="fw-edge",
        clearance="TLP:AMBER",
        raw_store=store,
        now=now,
    )
    assert second.accepted == 0
    assert second.duplicates == 1

    async with sm() as s:
        stored = (await s.scalars(select(OcsfEvent))).one()
        dlq = (await s.scalars(select(IngestDlq))).one()
    assert stored.raw_ref is not None
    assert store.get(stored.raw_ref, stored.raw_sha256)
    assert dlq.reason == "naive_event_ts"
    assert dlq.status == "open"


async def test_ingest_api_rbac_backpressure_and_tlp_isolation(sm: SM, tmp_path: Path) -> None:
    async with sm() as s, s.begin():
        _, viewer_key = await create_key(s, "viewer-it", "viewer", clearance="TLP:GREEN")
        _, analyst_key = await create_key(s, "analyst-it", "analyst", clearance="TLP:AMBER")

    app = create_app(
        Settings(data_dir=tmp_path / "data"),
        checks={"db": lambda: _noop()},
        sessionmaker=sm,
        limiter=MemoryRateLimiter(),
    )
    transport = httpx.ASGITransport(app=app)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=transport, base_url="http://test") as c,
    ):
        viewer_h = {"Authorization": f"Bearer {viewer_key}"}
        analyst_h = {"Authorization": f"Bearer {analyst_key}"}

        # Viewer cannot ingest or inspect DLQ.
        r = await c.post("/api/v1/ingest/events", json={"events": [_sample_event()]}, headers=viewer_h)
        assert r.status_code == 403
        assert (await c.get("/api/v1/ingest/dlq", headers=viewer_h)).status_code == 403

        # Oversized batch rejected by backpressure cap.
        big = {"events": [_sample_event()] * (MAX_BATCH_SIZE + 1)}
        assert (await c.post("/api/v1/ingest/events", json=big, headers=analyst_h)).status_code == 422

        # Analyst ingests GREEN, AMBER, RED (exceeds AMBER -> DLQ), and a bad event.
        batch = {
            "source": "sensor_a",
            "org_id": "acme",
            "events": [
                _sample_event(event_uid="g1", tlp="TLP:GREEN"),
                _sample_event(event_uid="a1", tlp="TLP:AMBER"),
                _sample_event(event_uid="r1", tlp="TLP:RED"),
                {"class_uid": 2004},  # missing severity_id / event_ts
            ],
        }
        res = await c.post("/api/v1/ingest/events", json=batch, headers=analyst_h)
        assert res.status_code == 200
        assert res.json() == {"received": 4, "accepted": 2, "duplicates": 0, "rejected": 2}

        # Viewer sees only GREEN; analyst sees GREEN + AMBER.
        v_events = (await c.get("/api/v1/ingest/events", headers=viewer_h)).json()
        a_events = (await c.get("/api/v1/ingest/events", headers=analyst_h)).json()
        assert [e["event_uid"] for e in v_events] == ["g1"]
        assert {e["event_uid"] for e in a_events} == {"g1", "a1"}

        dlq = (await c.get("/api/v1/ingest/dlq", headers=analyst_h)).json()
        assert {d["reason"] for d in dlq} == {"tlp_clearance_exceeded", "invalid_severity_id"}


async def _noop() -> None:
    return None
