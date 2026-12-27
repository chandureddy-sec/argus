"""Tests for the in-app MISP Threat Intelligence Hub (/app/api/misp)."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from threatlens.api.app import create_app
from threatlens.auth import MemoryRateLimiter
from threatlens.db import Base
from threatlens.models import AuditLog, Indicator, Observable, User
from threatlens.settings import Settings
from threatlens.users import hash_password

SAME = {"Origin": "http://test"}
SECRET_KEY = "misp-test-secret-key-do-not-expose"  # noqa: S105 - unit test dummy key


async def _noop() -> None:
    return None


async def _make_db() -> async_sessionmaker[AsyncSession]:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    sm = async_sessionmaker(engine, expire_on_commit=False)
    async with sm() as s, s.begin():
        s.add_all(
            [
                User(
                    login="viewer1",
                    name="Viewer One",
                    password_hash=hash_password("StrongPassword!123"),
                    role="viewer",
                    tlp_clearance="TLP:GREEN",
                ),
                User(
                    login="analyst1",
                    name="Analyst One",
                    password_hash=hash_password("StrongPassword!123"),
                    role="analyst",
                    tlp_clearance="TLP:AMBER+STRICT",
                ),
            ]
        )
        obs = Observable(
            type="ipv4-addr",
            value="203.0.113.42",
            canonical_key="ipv4-addr:203.0.113.42",
            defanged="203.0.113[.]42",
            sightings_count=1,
        )
        s.add(obs)
        await s.flush()
        s.add(
            Indicator(
                observable_id=obs.id,
                stix_id="indicator--11111111-1111-4111-8111-111111111111",
                pattern="[ipv4-addr:value = '203.0.113.42']",
                confidence=80,
                priority_score=85.0,
                tlp="TLP:GREEN",
                status="active",
                labels=["c2"],
            )
        )
    return sm


def _mock_misp(req: httpx.Request) -> httpx.Response:
    if req.headers.get("Authorization") != SECRET_KEY:
        return httpx.Response(403, json={"message": "invalid key"})
    if req.url.path == "/servers/getVersion":
        return httpx.Response(200, json={"version": "2.5.4"})
    if req.url.path == "/events/restSearch":
        return httpx.Response(
            200,
            json={
                "response": [
                    {
                        "Event": {
                            "id": "10",
                            "uuid": "u-10",
                            "info": "Public Phishing Campaign",
                            "date": "2026-12-20",
                            "org": "CIRCL",
                            "Orgc": {"name": "CIRCL"},
                            "threat_level_id": "2",
                            "analysis": "2",
                            "published": True,
                            "attribute_count": "2",
                            "Tag": [{"name": "tlp:green"}],
                        }
                    },
                    {
                        "Event": {
                            "id": "11",
                            "uuid": "u-11",
                            "info": "Restricted Red Event",
                            "date": "2026-12-21",
                            "Orgc": {"name": "SOC"},
                            "threat_level_id": "1",
                            "analysis": "1",
                            "published": False,
                            "attribute_count": "1",
                            "Tag": [{"name": "tlp:red"}],
                        }
                    },
                ]
            },
        )
    if req.url.path == "/events/view/11":
        return httpx.Response(
            200,
            json={
                "Event": {
                    "id": "11",
                    "uuid": "u-11",
                    "info": "Restricted Red Event",
                    "date": "2026-12-21",
                    "Orgc": {"name": "SOC"},
                    "threat_level_id": "1",
                    "analysis": "1",
                    "published": False,
                    "Tag": [{"name": "tlp:red"}],
                    "Attribute": [{"id": "1", "type": "ip-dst", "value": "198.51.100.9", "to_ids": True}],
                }
            },
        )
    if req.url.path == "/attributes/restSearch":
        return httpx.Response(
            200,
            json={
                "response": {
                    "Attribute": [
                        {
                            "id": "101",
                            "event_id": "10",
                            "type": "domain",
                            "category": "Network activity",
                            "value": "bad-c2.example.com",
                            "to_ids": True,
                            "timestamp": "1700000000",
                            "Tag": [{"name": "tlp:green"}],
                            "Event": {"info": "Public Phishing Campaign", "Tag": []},
                        }
                    ]
                }
            },
        )
    if req.url.path == "/events/add":
        body = json.loads(req.content)
        assert body["Event"]["Attribute"][0]["value"] == "203.0.113.42"
        return httpx.Response(200, json={"Event": {"id": "99"}})
    return httpx.Response(404, json={"message": "not found"})


@pytest.mark.asyncio
async def test_misp_unconfigured_and_auth() -> None:
    sm = await _make_db()
    app = create_app(
        settings=Settings(env="test", misp_url=None, misp_api_key=None),
        checks={"db": _noop},
        sessionmaker=sm,
        limiter=MemoryRateLimiter(),
    )
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c,
    ):
        assert (await c.get("/app/api/misp/status")).status_code == 401
        await c.post(
            "/app/api/session",
            json={"username": "viewer1", "password": "StrongPassword!123"},
            headers=SAME,
        )
        r = await c.get("/app/api/misp/status")
        assert r.status_code == 200
        assert r.json()["configured"] is False


@pytest.mark.asyncio
async def test_misp_tlp_filtering_pull_and_push() -> None:
    sm = await _make_db()
    app = create_app(
        settings=Settings(
            env="test",
            misp_url="https://misp.example.org",
            misp_api_key=SECRET_KEY,  # type: ignore[arg-type]
        ),
        checks={"db": _noop},
        sessionmaker=sm,
        limiter=MemoryRateLimiter(),
    )
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c,
    ):
        app.state.misp_transport = httpx.MockTransport(_mock_misp)
        await c.post(
            "/app/api/session",
            json={"username": "viewer1", "password": "StrongPassword!123"},
            headers=SAME,
        )

        st = (await c.get("/app/api/misp/status")).json()
        assert st["reachable"] is True
        assert st["version"] == "2.5.4"
        assert SECRET_KEY not in json.dumps(st)

        # Viewer (TLP:GREEN) sees event 10, never event 11 (TLP:RED)
        ev = (await c.get("/app/api/misp/events")).json()
        assert [e["id"] for e in ev["items"]] == ["10"]
        assert ev["hiddenByTlp"] == 1
        assert (await c.get("/app/api/misp/events/11")).status_code == 404

        # Viewer cannot pull or push
        assert (await c.post("/app/api/misp/pull", headers=SAME)).status_code == 403
        assert (await c.post("/app/api/misp/push", json={}, headers=SAME)).status_code == 403

        # Switch to analyst
        await c.delete("/app/api/session", headers=SAME)
        await c.post(
            "/app/api/session",
            json={"username": "analyst1", "password": "StrongPassword!123"},
            headers=SAME,
        )

        # Pull imports bad-c2.example
        pr = await c.post("/app/api/misp/pull", headers=SAME)
        assert pr.status_code == 200
        assert pr.json()["imported"] == 1

        # Push rejects clearance escalation (analyst is AMBER+STRICT, ok; test min_score)
        push_r = await c.post(
            "/app/api/misp/push",
            json={"min_score": 60, "max_tlp": "TLP:GREEN", "distribution": 0, "publish": False},
            headers=SAME,
        )
        assert push_r.status_code == 200
        body: dict[str, Any] = push_r.json()
        assert body["sent"] == 1
        assert body["events"] == ["99"]

    async with sm() as s:
        actions = list((await s.scalars(select(AuditLog.action))).all())
        assert "misp.pull" in actions
        assert "misp.push" in actions


@pytest.mark.asyncio
async def test_misp_handles_malformed_response_shapes() -> None:
    from threatlens.api.misp import _shape_event

    shaped = _shape_event({"id": "1", "attribute_count": "not-a-number", "Attribute": [{"id": "a"}]})
    assert shaped["attributeCount"] == 1

    sm = await _make_db()
    app = create_app(
        settings=Settings(
            env="test",
            misp_url="https://misp.example.org",
            misp_api_key=SECRET_KEY,  # type: ignore[arg-type]
        ),
        checks={"db": _noop},
        sessionmaker=sm,
        limiter=MemoryRateLimiter(),
    )

    def bad_shapes(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/events/restSearch":
            return httpx.Response(200, json={"response": {"error": "weird"}})
        if req.url.path == "/attributes/restSearch":
            return httpx.Response(200, json={"response": ["unexpected-list"]})
        return httpx.Response(200, json=["list-root"])

    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c,
    ):
        app.state.misp_transport = httpx.MockTransport(bad_shapes)
        await c.post(
            "/app/api/session",
            json={"username": "viewer1", "password": "StrongPassword!123"},
            headers=SAME,
        )
        assert (await c.get("/app/api/misp/events")).json() == {"items": [], "hiddenByTlp": 0}
        assert (await c.get("/app/api/misp/search", params={"q": "example"})).json() == {
            "items": [],
            "hiddenByTlp": 0,
        }
        assert (await c.get("/app/api/misp/status")).json()["version"] is None
