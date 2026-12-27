"""Tests for unified SAST runner: Zip Slip/bomb guards, SSRF Git URL checks,
cross-scanner deduplication, and /app/api/sast/scan RBAC."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from threatlens.api.app import create_app
from threatlens.auth import MemoryRateLimiter
from threatlens.sast.runner import (
    RawFinding,
    SourceError,
    _fetch_sonarqube,
    _norm_file,
    _safe_subprocess_env,
    deduplicate,
    safe_extract_zip,
    validate_git_url,
)
from threatlens.settings import Settings
from threatlens.users import create_user

SM = async_sessionmaker[AsyncSession]
SAME = {"Sec-Fetch-Site": "same-origin"}


async def _noop() -> None:
    return None


def _make_zip(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def test_safe_extract_zip_blocks_traversal_and_extracts_clean(tmp_path: Path) -> None:
    with pytest.raises(SourceError, match="traversal"):
        safe_extract_zip(_make_zip({"../evil.py": b"bad"}), tmp_path / "t1")
    with pytest.raises(SourceError, match="absolute"):
        safe_extract_zip(_make_zip({"/etc/passwd": b"bad"}), tmp_path / "t2")
    n = safe_extract_zip(_make_zip({"./": b"", "app/main.py": b"print(1)\n"}), tmp_path / "t3")
    assert n == 1
    assert (tmp_path / "t3" / "app" / "main.py").is_file()


def test_safe_extract_zip_tracks_streamed_bytes_across_entries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("threatlens.sast.runner.MAX_UNPACKED_BYTES", 100)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("a.txt", b"x" * 10)
        zf.writestr("b.txt", b"y" * 10)

    # Simulate spoofed headers (file_size=0) whose actual decompressed streams total 120 bytes > 100.
    real_open = zipfile.ZipFile.open

    def spoofed_open(self: zipfile.ZipFile, name: str | zipfile.ZipInfo, *args: object, **kwargs: object):  # type: ignore[no-untyped-def]
        _ = (self, name, args, kwargs, real_open)
        return io.BytesIO(b"z" * 60)

    monkeypatch.setattr(zipfile.ZipFile, "open", spoofed_open)
    with pytest.raises(SourceError, match="stream exceeded"):
        safe_extract_zip(buf.getvalue(), tmp_path / "bomb")


def test_norm_file_preserves_dotfiles(tmp_path: Path) -> None:
    assert _norm_file(f"{tmp_path.as_posix()}/.github/workflows/ci.yml", tmp_path) == (
        ".github/workflows/ci.yml"
    )
    assert _norm_file("./.env.example") == ".env.example"
    assert _norm_file("././src/app.py") == "src/app.py"


def test_safe_subprocess_env_strips_app_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in ("TL_SECRET_KEY", "TL_DATABASE_URL", "TL_MISP_API_KEY", "TL_SONAR_TOKEN", "RECONX_API_TOKEN"):
        monkeypatch.setenv(key, "super-secret-value")
    env = _safe_subprocess_env(GIT_TERMINAL_PROMPT="0")
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    for key in ("TL_SECRET_KEY", "TL_DATABASE_URL", "TL_MISP_API_KEY", "TL_SONAR_TOKEN", "RECONX_API_TOKEN"):
        assert key not in env


async def test_fetch_sonarqube_validates_url_and_bad_json() -> None:
    bad_url_settings = Settings(
        secret_key="x" * 32,  # type: ignore[arg-type]
        sonar_url="file:///etc/passwd",
        sonar_project_key="argus",
    )
    findings, st = await _fetch_sonarqube(bad_url_settings)
    assert findings == []
    assert st.status == "failed"

    ok_settings = Settings(
        secret_key="x" * 32,  # type: ignore[arg-type]
        sonar_url="http://sonarqube:9000",
        sonar_project_key="argus",
    )
    html_transport = httpx.MockTransport(lambda _req: httpx.Response(200, text="<html>oops</html>"))
    findings2, st2 = await _fetch_sonarqube(ok_settings, transport=html_transport)
    assert findings2 == []
    assert st2.status == "failed"
    assert "JSON" in (st2.error or "")


@pytest.mark.parametrize(
    "bad_url",
    [
        "file:///etc/passwd",
        "http://github.com/org/repo.git",
        "ssh://git@github.com/org/repo.git",
        "https://user:pass@github.com/org/repo.git",
        "https://127.0.0.1/repo.git",
        "https://169.254.169.254/repo.git",
    ],
)
def test_validate_git_url_rejects_unsafe_schemes_and_private_ips(bad_url: str) -> None:
    with pytest.raises(SourceError):
        validate_git_url(bad_url)


def test_deduplicate_merges_cross_scanner_findings_and_keeps_max_severity() -> None:
    raw = [
        RawFinding(
            scanner="semgrep",
            severity="MEDIUM",
            category="sast",
            rule="python.lang.security.audit.sqli",
            title="SQL injection",
            message="User input in SQL query",
            file="./app/db.py",
            line=42,
            cwe="CWE-89",
        ),
        RawFinding(
            scanner="sonarqube",
            severity="CRITICAL",
            category="vulnerability",
            rule="python:S3649",
            title="SQL injection detected",
            message="Parameterized queries required here to prevent SQL injection",
            file="app/db.py",
            line=42,
            cwe="CWE-89",
        ),
        RawFinding(
            scanner="trivy",
            severity="HIGH",
            category="sca",
            rule="CVE-2026-12345",
            title="openssl vuln",
            message="DoS",
            file="requirements.txt",
            cve="CVE-2026-12345",
            package="openssl",
        ),
        RawFinding(
            scanner="semgrep",
            severity="HIGH",
            category="sca",
            rule="supply-chain.openssl",
            title="openssl vuln",
            message="DoS",
            file="requirements.txt",
            cve="CVE-2026-12345",
            package="openssl",
        ),
    ]
    unique, removed = deduplicate(raw)
    assert len(unique) == 2
    assert removed == 2
    by_cwe = {u.cwe or u.cve: u for u in unique}
    assert by_cwe["CWE-89"].severity == "CRITICAL"
    assert set(by_cwe["CWE-89"].detectedBy) == {"semgrep", "sonarqube"}
    assert set(by_cwe["CVE-2026-12345"].detectedBy) == {"trivy", "semgrep"}


async def test_sast_scan_api_rbac_and_sonarqube_merge(sm: SM) -> None:
    async with sm() as s, s.begin():
        await create_user(s, "viewer1", "StrongPassword!123", role="viewer")
        await create_user(s, "analyst1", "StrongPassword!123", role="analyst")

    def mock_sonar(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "issues": [
                    {
                        "key": "s1",
                        "severity": "MAJOR",
                        "type": "VULNERABILITY",
                        "rule": "python:S1234",
                        "message": "Potential CWE-79 XSS",
                        "component": "argus:web/app.tsx",
                        "line": 10,
                    }
                ]
            },
        )

    app = create_app(
        Settings(
            secret_key="x" * 32,  # type: ignore[arg-type]
            sonar_url="http://sonarqube:9000",
            sonar_token="tok",  # type: ignore[arg-type]  # noqa: S106
            sonar_project_key="argus",
        ),
        checks={"db": _noop},
        sessionmaker=sm,
        limiter=MemoryRateLimiter(),
    )
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c,
    ):
        app.state.sonar_transport = httpx.MockTransport(mock_sonar)
        r401 = await c.post("/app/api/sast/scan", data={"source_kind": "current"}, headers=SAME)
        assert r401.status_code == 401

        await c.post(
            "/app/api/session",
            json={"username": "viewer1", "password": "StrongPassword!123"},
            headers=SAME,
        )
        r403 = await c.post("/app/api/sast/scan", data={"source_kind": "current"}, headers=SAME)
        assert r403.status_code == 403

        await c.delete("/app/api/session", headers=SAME)
        await c.post(
            "/app/api/session",
            json={"username": "analyst1", "password": "StrongPassword!123"},
            headers=SAME,
        )
        r = await c.post(
            "/app/api/sast/scan",
            data={"source_kind": "current", "scanners": "sonarqube"},
            headers=SAME,
        )
        assert r.status_code == 200
        body = r.json()
        assert body["summary"]["rawTotal"] == 1
        assert body["summary"]["uniqueTotal"] == 1
        assert body["findings"][0]["cwe"] == "CWE-79"
