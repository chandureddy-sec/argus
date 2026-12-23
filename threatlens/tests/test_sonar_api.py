"""In-app SonarQube / Code Quality proxy API tests."""

from __future__ import annotations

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


async def _login(c: httpx.AsyncClient) -> None:
    r = await c.post(
        "/app/api/session",
        json={"username": "ada", "password": "StrongPassword!123"},
        headers=SAME,
    )
    assert r.status_code == 200


async def test_sonar_requires_auth_and_reports_unconfigured(sm: SM) -> None:
    async with sm() as s, s.begin():
        await create_user(s, "ada", "StrongPassword!123", role="admin")
    app = create_app(
        Settings(secret_key="x" * 32, sonar_url=None, sonar_token=None, sonar_project_key=None),  # type: ignore[arg-type]
        checks={"db": _noop},
        sessionmaker=sm,
        limiter=MemoryRateLimiter(),
    )
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c,
    ):
        assert (await c.get("/app/api/sonar/summary")).status_code == 401
        await _login(c)
        r = await c.get("/app/api/sonar/summary")
        assert r.status_code == 200
        assert r.json()["configured"] is False
        assert r.json()["reachable"] is False


async def test_sonar_summary_proxies_metrics_and_never_leaks_token(sm: SM) -> None:
    async with sm() as s, s.begin():
        await create_user(s, "ada", "StrongPassword!123", role="admin")

    def mock_sonar(req: httpx.Request) -> httpx.Response:
        assert req.headers.get("authorization", "").startswith("Basic ")
        match req.url.path:
            case "/api/qualitygates/project_status":
                return httpx.Response(
                    200,
                    json={
                        "projectStatus": {
                            "status": "OK",
                            "conditions": [
                                {
                                    "metricKey": "coverage",
                                    "status": "OK",
                                    "actualValue": "78.5",
                                    "errorThreshold": "70",
                                }
                            ],
                        }
                    },
                )
            case "/api/measures/component":
                return httpx.Response(
                    200,
                    json={
                        "component": {
                            "measures": [
                                {"metric": "bugs", "value": "2"},
                                {"metric": "vulnerabilities", "value": "0"},
                                {"metric": "security_rating", "value": "1.0"},
                                {"metric": "coverage", "value": "78.5"},
                            ]
                        }
                    },
                )
            case "/api/issues/search":
                return httpx.Response(
                    200,
                    json={
                        "total": 1,
                        "issues": [
                            {
                                "key": "i1",
                                "severity": "MAJOR",
                                "type": "BUG",
                                "rule": "python:S1234",
                                "message": "Example issue",
                                "component": "argus:threatlens/src/app.py",
                                "line": 42,
                                "effort": "10min",
                            }
                        ],
                    },
                )
        return httpx.Response(404)

    settings = Settings(
        secret_key="x" * 32,  # type: ignore[arg-type]
        sonar_url="http://sonarqube:9000",
        sonar_token="super-secret-sonar-token",  # type: ignore[arg-type]  # noqa: S106
        sonar_project_key="chandureddy-sec_argus",
    )
    app = create_app(
        settings,
        checks={"db": _noop},
        sessionmaker=sm,
        limiter=MemoryRateLimiter(),
    )
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c,
    ):
        app.state.sonar_transport = httpx.MockTransport(mock_sonar)
        await _login(c)
        r = await c.get("/app/api/sonar/summary")
        assert r.status_code == 200
        text = r.text
        assert "super-secret-sonar-token" not in text
        body = r.json()
        assert body["configured"] is True
        assert body["reachable"] is True
        assert body["qualityGate"]["status"] == "OK"
        assert body["metrics"]["bugs"] == 2.0
        assert body["metrics"]["securityRating"] == "A"
        assert body["issues"][0]["file"] == "threatlens/src/app.py"
