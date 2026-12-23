"""Tests for RFC 5424 / RFC 3164 Syslog parsing and /api/v1/ingest/syslog."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from threatlens.api.app import create_app
from threatlens.auth import MemoryRateLimiter, create_key
from threatlens.models import IngestDlq, OcsfEvent
from threatlens.settings import Settings
from threatlens.siem.syslog import parse_syslog_line

SM = async_sessionmaker[AsyncSession]


async def _noop() -> None:
    return None


def test_parse_rfc5424_and_rfc3164() -> None:
    now = datetime(2026, 12, 23, 12, 0, tzinfo=UTC)
    l5424 = "<34>1 2026-12-23T11:55:00Z fw01 sshd 412 - - Failed password for root from 198.51.100.12 port 22"
    e1 = parse_syslog_line(l5424, now=now)
    assert e1["class_uid"] == 3002
    assert e1["severity_id"] == 5  # crit (34 & 7 == 2)
    assert e1["payload"]["src_ip"] == "198.51.100.12"
    assert e1["payload"]["user"] == "root"

    l3164 = "<13>Dec 23 11:56:00 edge01 suricata[991]: ALERT src=203.0.113.5 dst=10.0.0.5 beacon"
    e2 = parse_syslog_line(l3164, now=now)
    assert e2["class_uid"] == 2004
    assert e2["payload"]["src_ip"] == "203.0.113.5"
    assert e2["payload"]["dst_ip"] == "10.0.0.5"

    bad = parse_syslog_line("not a valid syslog message", now=now)
    assert "parse_error" in bad


async def test_syslog_ingest_api_routes_bad_lines_to_dlq(sm: SM, tmp_path: Path) -> None:
    async with sm() as s, s.begin():
        _, key = await create_key(s, "syslog-shipper", "analyst", clearance="TLP:AMBER")

    app = create_app(
        Settings(secret_key="x" * 32, data_dir=tmp_path / "data"),  # type: ignore[arg-type]
        checks={"db": _noop},
        sessionmaker=sm,
        limiter=MemoryRateLimiter(),
    )
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c,
    ):
        r = await c.post(
            "/api/v1/ingest/syslog",
            headers={"Authorization": f"Bearer {key}"},
            json={
                "source": "edge_syslog",
                "lines": [
                    "<34>1 2026-12-23T11:55:00Z host1 sshd 1 - - Failed password for admin from 198.51.100.8",
                    "garbage line without pri header",
                ],
            },
        )
        assert r.status_code == 200
        assert r.json() == {"received": 2, "accepted": 1, "duplicates": 0, "rejected": 1}

    async with sm() as s:
        assert len((await s.scalars(select(OcsfEvent))).all()) == 1
        assert len((await s.scalars(select(IngestDlq))).all()) == 1
