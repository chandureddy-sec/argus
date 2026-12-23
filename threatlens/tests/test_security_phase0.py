"""Phase 0 security baseline tests: prod fail-closed config, arq JSON serializer,
and ReconX engine auth header rejection."""

from __future__ import annotations

import httpx
import pytest
from pydantic import ValidationError

from threatlens import recon, session
from threatlens.settings import Environment, Settings
from threatlens.worker import WorkerSettings, json_deserializer, json_serializer


def test_prod_rejects_missing_or_short_secret_key() -> None:
    with pytest.raises(ValidationError, match="TL_SECRET_KEY"):
        Settings(env=Environment.PROD, secret_key=None)
    with pytest.raises(ValidationError, match="TL_SECRET_KEY"):
        Settings(env=Environment.PROD, secret_key="too-short")  # type: ignore[arg-type]  # noqa: S106


def test_prod_rejects_sso_mock_and_loopback() -> None:
    strong = "x" * 32
    with pytest.raises(ValidationError, match="TL_SSO_MOCK"):
        Settings(env=Environment.PROD, secret_key=strong, sso_mock=True)  # type: ignore[arg-type]
    with pytest.raises(ValidationError, match="TL_ALLOW_LOOPBACK_DESTINATIONS"):
        Settings(env=Environment.PROD, secret_key=strong, allow_loopback_destinations=True)  # type: ignore[arg-type]


def test_session_secret_refuses_ephemeral_in_prod() -> None:
    s = Settings.model_construct(env=Environment.PROD, secret_key=None)
    with pytest.raises(RuntimeError, match="TL_SECRET_KEY"):
        session.secret(s)


def test_arq_uses_json_serializer() -> None:
    assert WorkerSettings.job_serializer is json_serializer
    assert WorkerSettings.job_deserializer is json_deserializer
    payload = {"t": 1, "f": "collect_source", "a": ["urlhaus", False], "k": {}, "et": 1700000000000}
    raw = json_serializer(payload)
    assert raw.startswith(b"{")
    assert json_deserializer(raw) == payload
    with pytest.raises(TypeError, match="JSON object"):
        json_deserializer(b'["not-a-dict"]')


async def test_recon_engine_sends_token_and_surfaces_401() -> None:
    seen: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        tok = req.headers.get("x-reconx-token", "")
        seen.append(tok)
        if tok != "expected-token":
            return httpx.Response(401, text="unauthorized")
        return httpx.Response(200, json={"threatlens": True})

    ok_engine = recon.Engine(
        "http://reconx:8787",
        api_token="expected-token",  # noqa: S106
        transport=httpx.MockTransport(handler),
    )
    assert await ok_engine.get_json("/api/config") == {"threatlens": True}
    await ok_engine.aclose()

    bad_engine = recon.Engine("http://reconx:8787", transport=httpx.MockTransport(handler))
    with pytest.raises(recon.EngineError, match="unauthorized") as exc:
        await bad_engine.get_json("/api/config")
    assert exc.value.status == 401
    await bad_engine.aclose()
    assert seen == ["expected-token", ""]
