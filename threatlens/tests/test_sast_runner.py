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
from threatlens.sast.runner import RawFinding, SourceError, deduplicate, safe_extract_zip, validate_git_url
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
    n = safe_extract_zip(_make_zip({"app/main.py": b"print(1)\n"}), tmp_path / "t3")
    assert n == 1
    assert (tmp_path / "t3" / "app" / "main.py").is_file()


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
