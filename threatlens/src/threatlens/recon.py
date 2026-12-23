"""The ReconX engine as Argus uses it (ADR 0014).

ReconX's web server runs on an internal compose network only, authenticated
with a shared ``RECONX_API_TOKEN`` / ``TL_RECONX_API_TOKEN`` sent as
``X-ReconX-Token``. Every request reaches it through Argus, after Argus's
sign-in, role checks and audit. This module is the client; ``recon_api`` the
routes.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import AsyncIterator
from typing import Any

import httpx
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from threatlens import assets
from threatlens.logs import get_logger
from threatlens.models import AppSetting

log = get_logger("threatlens.recon")

JOB_ID = re.compile(r"^[0-9a-f]{12}$")
REPORT_FILE = re.compile(r"^recon_[A-Za-z0-9._-]{1,180}\.json$")
MONITOR_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
IMPORTED_KEY = "recon_imported_files"  # app_settings: report files already imported as assets
MAX_REMEMBERED = 5000


class EngineError(Exception):
    """The engine is unreachable or refused; ``status`` is its HTTP status, if any."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


def valid_ref(ref: str) -> bool:
    """A scan reference: ``job:<id>`` (an unsaved scan) or a saved report file name."""
    job = ref.removeprefix("job:")
    return bool(JOB_ID.match(job)) if ref.startswith("job:") else bool(REPORT_FILE.match(ref))


def ref_path(ref: str, action: str = "") -> str:
    """Engine path for a scan reference (validated by the caller)."""
    if ref.startswith("job:"):
        base = f"/api/job/{ref[4:]}"
        return base + (f"/{action}" if action else "/report")
    return f"/api/scan/{ref}" + (f"/{action}" if action else "")


class Engine:
    def __init__(
        self,
        base_url: str,
        *,
        api_token: str | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._token = (api_token or "").strip()
        self.client = httpx.AsyncClient(
            base_url=self.base_url,
            transport=transport,
            timeout=httpx.Timeout(30.0, connect=5.0),
            follow_redirects=False,
        )

    async def aclose(self) -> None:
        await self.client.aclose()

    def _headers(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        h = dict(extra or {})
        if self._token:
            h["X-ReconX-Token"] = self._token
        return h

    async def _send(self, method: str, path: str, **kw: Any) -> httpx.Response:
        kw["headers"] = self._headers(kw.get("headers"))
        try:
            return await self.client.request(method, path, **kw)
        except httpx.HTTPError as e:
            raise EngineError(f"the recon engine isn't reachable ({type(e).__name__})") from e

    async def get(self, path: str, params: dict[str, str] | None = None) -> httpx.Response:
        return await self._send("GET", path, params=params)

    async def get_json(self, path: str, params: dict[str, str] | None = None) -> Any:
        r = await self.get(path, params)
        if r.status_code != 200:
            raise EngineError(r.text.strip()[:300] or "engine error", r.status_code)
        return r.json()

    async def post_json(self, path: str, body: Any | None = None) -> Any:
        """POST with the env-configured engine API token."""
        r = await self._send("POST", path, json=body if body is not None else {})
        if r.status_code not in (200, 202):
            raise EngineError(r.text.strip()[:300] or "engine error", r.status_code)
        return r.json()

    async def stream(self, path: str) -> AsyncIterator[bytes]:
        """Relay a server-sent event stream, chunk by chunk."""
        try:
            async with self.client.stream(
                "GET", path, headers=self._headers(), timeout=httpx.Timeout(None, connect=5.0)
            ) as r:
                if r.status_code != 200:
                    err = json.dumps(
                        {"step": "error", "message": "scan not found", "percent": 100, "level": "error"}
                    )
                    yield f"data: {err}\n\n".encode()
                    return
                async for chunk in r.aiter_bytes():
                    yield chunk
        except httpx.HTTPError:
            err = json.dumps(
                {"step": "error", "message": "lost the recon engine", "percent": 100, "level": "error"}
            )
            yield f"data: {err}\n\n".encode()


# ── scans → assets ───────────────────────────────────────────────────────────


async def import_report(
    sm: async_sessionmaker[AsyncSession], engine: Engine, file: str, actor: str
) -> assets.ImportSummary:
    """Import one saved report as own assets (idempotent: same file, same import)."""
    r = await engine.get(f"/api/scan/{file}")
    if r.status_code != 200:
        raise EngineError("report not found", r.status_code)
    body = r.content
    summary = await assets.import_reconx(sm, json.loads(body), hashlib.sha256(body).hexdigest(), actor)
    await _remember(sm, [file])
    return summary


async def _imported(s: AsyncSession) -> list[str]:
    row = await s.get(AppSetting, IMPORTED_KEY)
    return list((row.value or {}).get("files", [])) if row else []


async def _remember(sm: async_sessionmaker[AsyncSession], files: list[str]) -> None:
    async with sm() as s, s.begin():
        row = await s.get(AppSetting, IMPORTED_KEY)
        known = list((row.value or {}).get("files", [])) if row else []
        merged = list(dict.fromkeys([*known, *files]))[-MAX_REMEMBERED:]
        if row is None:
            s.add(AppSetting(key=IMPORTED_KEY, value={"files": merged}, updated_by="recon"))
        else:
            row.value = {"files": merged}


async def import_new_reports(sm: async_sessionmaker[AsyncSession], engine: Engine) -> dict[str, int]:
    """Import every saved report not imported yet: scheduled monitor runs save
    theirs without anyone pressing Save. Run by the worker."""
    scans = await engine.get_json("/api/scans")
    async with sm() as s:
        done = set(await _imported(s))
    files = [
        str(x["file"])
        for x in scans
        if isinstance(x, dict) and x.get("file") and REPORT_FILE.match(str(x["file"]))
    ]
    out = {"seen": len(files), "imported": 0, "failed": 0}
    for f in files:
        if f in done:
            continue
        try:
            await import_report(sm, engine, f, actor="recon-monitor")
            out["imported"] += 1
        except (EngineError, ValueError, KeyError) as e:
            out["failed"] += 1
            log.warning("recon.import_failed", file=f, error=str(e)[:200])
    return out


async def imported_files(sm: async_sessionmaker[AsyncSession]) -> set[str]:
    async with sm() as s:
        return set(await _imported(s))
