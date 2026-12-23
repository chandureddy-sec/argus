"""In-app SIEM Events, DLQ, and live correlation route tests."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from threatlens.api.app import create_app
from threatlens.auth import MemoryRateLimiter
from threatlens.settings import Settings
from threatlens.users import create_user

SM = async_sessionmaker[AsyncSession]
SAME = {"Sec-Fetch-Site": "same-origin"}


async def _noop() -> None:
    return None


async def _login(c: httpx.AsyncClient, username: str) -> None:
    r = await c.post(
        "/app/api/session",
        json={"username": username, "password": "StrongPassword!123"},
        headers=SAME,
    )
    assert r.status_code == 200


async def test_siem_app_rbac_tlp_ingest_and_correlate(sm: SM, tmp_path: Path) -> None:
    async with sm() as s, s.begin():
        await create_user(s, "viewer1", "StrongPassword!123", role="viewer")
        await create_user(s, "analyst1", "StrongPassword!123", role="analyst")

    app = create_app(
        Settings(secret_key="x" * 32, data_dir=tmp_path / "data"),  # type: ignore[arg-type]
        checks={"db": _noop},
        sessionmaker=sm,
        limiter=MemoryRateLimiter(),
    )
    now = datetime.now(UTC)
    events = [
        {
            "event_uid": f"ui-ssh-{i}",
            "class_uid": 3002,
            "severity_id": 3,
            "event_ts": (now - timedelta(seconds=i * 15)).isoformat(),
            "tlp": "TLP:GREEN",
            "message": "SSH failed",
            "payload": {"src_ip": "198.51.100.77"},
        }
        for i in range(3)
    ] + [
        {
            "event_uid": "ui-amber-1",
            "class_uid": 2004,
            "severity_id": 5,
            "event_ts": now.isoformat(),
            "tlp": "TLP:AMBER",
            "message": "Amber secret finding",
            "payload": {"src_ip": "203.0.113.9"},
        },
        {"class_uid": 3002},  # invalid -> DLQ
    ]

    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c,
    ):
        assert (await c.get("/app/api/siem/events")).status_code == 401

        await _login(c, "analyst1")
        ing = await c.post("/app/api/siem/ingest", json={"events": events}, headers=SAME)
        assert ing.status_code == 200
        assert ing.json() == {"received": 5, "accepted": 4, "duplicates": 0, "rejected": 1}

        dlq = (await c.get("/app/api/siem/dlq")).json()
        assert len(dlq["items"]) == 1

        corr = await c.post("/app/api/siem/correlate", json={"hours": 24}, headers=SAME)
        assert corr.status_code == 200
        hits = corr.json()["hits"]
        assert corr.json()["persisted"] >= 1
        assert any(h["technique"] == "T1110" and h["groupValue"] == "198.51.100.77" for h in hits)
        # Re-running correlation deduplicates AlertEvent rows cleanly.
        corr2 = await c.post("/app/api/siem/correlate", json={"hours": 24}, headers=SAME)
        assert corr2.status_code == 200
        assert corr2.json()["persisted"] == 0

        # Viewer cannot inspect DLQ or ingest, and only sees TLP:GREEN events.
        await c.delete("/app/api/session", headers=SAME)
        await _login(c, "viewer1")
        assert (await c.get("/app/api/siem/dlq")).status_code == 403
        assert (
            await c.post("/app/api/siem/ingest", json={"events": [events[0]]}, headers=SAME)
        ).status_code == 403
        v_events = (await c.get("/app/api/siem/events")).json()
        assert v_events["summary"]["total"] == 3
        assert all(i["tlp"] == "TLP:GREEN" for i in v_events["items"])
