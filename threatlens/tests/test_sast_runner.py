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
        assert isinstance(body["id"], int)


def test_to_sarif_and_diff_findings() -> None:
    from threatlens.sast.formats import diff_findings, to_sarif

    base_findings = [
        {
            "id": "f1",
            "severity": "HIGH",
            "category": "sast",
            "title": "SQL injection",
            "message": "Untrusted SQL input",
            "file": "app/db.py",
            "line": 12,
            "cwe": "CWE-89",
            "cve": "",
            "detectedBy": ["semgrep"],
            "rules": ["py.sqli"],
            "mergedCount": 1,
        },
        {
            "id": "f2",
            "severity": "MEDIUM",
            "category": "sca",
            "title": "Old lib",
            "message": "CVE-2026-0001",
            "file": "uv.lock",
            "line": None,
            "cwe": "",
            "cve": "CVE-2026-0001",
            "package": "demo",
            "fixedVersion": "2.0.0",
            "detectedBy": ["trivy"],
            "rules": ["CVE-2026-0001"],
            "mergedCount": 1,
        },
    ]
    cur_findings = [
        base_findings[0],
        {
            "id": "f3",
            "severity": "CRITICAL",
            "category": "secret",
            "title": "Exposed key",
            "message": "Secret found",
            "file": "app/cfg.py",
            "line": 4,
            "cwe": "CWE-798",
            "cve": "",
            "detectedBy": ["semgrep", "trivy"],
            "rules": ["generic-key"],
            "mergedCount": 2,
        },
    ]

    d = diff_findings(cur_findings, base_findings)
    assert d["newCount"] == 1
    assert d["resolvedCount"] == 1
    assert d["unchangedCount"] == 1
    assert d["newBySeverity"]["CRITICAL"] == 1
    assert d["new"][0]["id"] == "f3"
    assert d["resolved"][0]["id"] == "f2"

    sarif = to_sarif(
        {"source": "argus:demo", "selectedScanners": ["semgrep", "trivy"], "findings": cur_findings}
    )
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert len(run["tool"]["driver"]["rules"]) == 2
    assert run["tool"]["driver"]["rules"][0]["helpUri"].endswith("definitions/89.html")
    assert run["results"][1]["level"] == "error"
    assert run["results"][1]["partialFingerprints"]["primaryLocationLineHash"] == "f3"
    assert run["results"][1]["locations"][0]["physicalLocation"]["region"]["startLine"] == 4


async def test_sast_history_baseline_diff_sarif_sbom_and_rbac(
    sm: SM, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sqlalchemy import select

    from threatlens.models import AuditLog, SastScan

    async with sm() as s, s.begin():
        await create_user(s, "viewer2", "StrongPassword!123", role="viewer")
        await create_user(s, "analyst2", "StrongPassword!123", role="analyst")
        await create_user(s, "admin2", "StrongPassword!123", role="admin")

    issue_batches = [
        [
            {
                "key": "s1",
                "severity": "MAJOR",
                "type": "VULNERABILITY",
                "rule": "python:S1",
                "message": "Potential CWE-79 XSS",
                "component": "argus:web/a.tsx",
                "line": 10,
            }
        ],
        [
            {
                "key": "s1",
                "severity": "MAJOR",
                "type": "VULNERABILITY",
                "rule": "python:S1",
                "message": "Potential CWE-79 XSS",
                "component": "argus:web/a.tsx",
                "line": 10,
            },
            {
                "key": "s2",
                "severity": "CRITICAL",
                "type": "VULNERABILITY",
                "rule": "python:S2",
                "message": "Potential CWE-89 SQLi",
                "component": "argus:api/b.py",
                "line": 22,
            },
        ],
    ]
    call_idx = 0

    def mock_sonar(_req: httpx.Request) -> httpx.Response:
        nonlocal call_idx
        issues = issue_batches[min(call_idx, len(issue_batches) - 1)]
        call_idx += 1
        return httpx.Response(200, json={"issues": issues})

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
        await c.post(
            "/app/api/session",
            json={"username": "analyst2", "password": "StrongPassword!123"},
            headers=SAME,
        )
        r1 = await c.post(
            "/app/api/sast/scan",
            data={"source_kind": "current", "scanners": "sonarqube", "note": "initial"},
            headers=SAME,
        )
        assert r1.status_code == 200
        id1 = r1.json()["id"]
        assert r1.json()["diff"] is None

        # Mark scan 1 as baseline
        rb = await c.post(f"/app/api/sast/scans/{id1}/baseline", headers=SAME)
        assert rb.status_code == 200
        assert rb.json()["isBaseline"] is True

        # Attach a synthetic CycloneDX SBOM to scan 1 to verify SBOM download endpoint.
        async with sm() as s, s.begin():
            row = await s.get(SastScan, id1)
            assert row is not None
            row.sbom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"name": "demo"}]}
            row.sbom_components = 1

        r2 = await c.post(
            "/app/api/sast/scan",
            data={"source_kind": "current", "scanners": "sonarqube"},
            headers=SAME,
        )
        assert r2.status_code == 200
        b2 = r2.json()
        id2 = b2["id"]
        assert b2["baselineId"] == id1
        assert b2["diff"]["newCount"] == 1
        assert b2["diff"]["unchangedCount"] == 1

        # List, diff, SARIF, SBOM
        listing = (await c.get("/app/api/sast/scans")).json()["items"]
        assert [x["id"] for x in listing][:2] == [id2, id1]
        assert "findings" not in listing[0]

        diff_r = (await c.get(f"/app/api/sast/scans/{id2}/diff")).json()
        assert diff_r["newCount"] == 1
        assert diff_r["new"][0]["cwe"] == "CWE-89"

        sarif_r = await c.get(f"/app/api/sast/scans/{id2}/sarif")
        assert sarif_r.status_code == 200
        assert sarif_r.headers["content-type"].startswith("application/sarif+json")
        assert sarif_r.json()["version"] == "2.1.0"

        sbom_ok = await c.get(f"/app/api/sast/scans/{id1}/sbom")
        assert sbom_ok.status_code == 200
        assert sbom_ok.json()["bomFormat"] == "CycloneDX"
        assert (await c.get(f"/app/api/sast/scans/{id2}/sbom")).status_code == 404

        # Delete is admin-only
        assert (await c.delete(f"/app/api/sast/scans/{id2}", headers=SAME)).status_code == 403
        await c.delete("/app/api/session", headers=SAME)
        await c.post(
            "/app/api/session",
            json={"username": "admin2", "password": "StrongPassword!123"},
            headers=SAME,
        )
        assert (await c.delete(f"/app/api/sast/scans/{id2}", headers=SAME)).status_code == 200

    async with sm() as s:
        actions = set((await s.scalars(select(AuditLog.action))).all())
        assert {"sast.scan", "sast.baseline", "sast.delete"}.issubset(actions)
