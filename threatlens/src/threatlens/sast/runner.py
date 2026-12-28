"""Unified SAST runner: safe source staging, Semgrep/Trivy/SonarQube execution,
and cross-scanner finding deduplication.

Security invariants:
* ZIP extraction rejects Zip Slip (``..`` / absolute paths), symlinks, > 5,000 files,
  > 25 MB compressed, or > 100 MB unpacked (zip-bomb defense).
* Git cloning allows ``https://`` only, resolves hostnames and checks every IP with
  ``threatlens.net.guard.is_public`` (SSRF defense), disables hooks and prompts,
  uses ``--depth 1``, and enforces a strict timeout.
* Semgrep always runs with ``--metrics=off`` and explicit rulesets (never ``--config auto``).
* Temporary source directories are always deleted in a ``finally`` / ``TemporaryDirectory``.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import stat
import subprocess  # nosec B404 - fixed argv lists, shell=False
import tempfile
import time
import zipfile
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlparse

import httpx

from threatlens.net.guard import is_public
from threatlens.settings import Settings

MAX_ZIP_BYTES = 25 * 1024 * 1024
MAX_UNPACKED_BYTES = 100 * 1024 * 1024
MAX_ZIP_FILES = 5_000
MAX_SCAN_TIMEOUT_S = 180
MAX_SBOM_BYTES = 5 * 1024 * 1024
VALID_SCANNERS = ("semgrep", "trivy", "sonarqube")

SEV_ORDER = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_CWE_RE = re.compile(r"\bCWE-\d{1,5}\b", re.IGNORECASE)
_NON_ALNUM = re.compile(r"[^a-z0-9]+")


class SourceError(ValueError):
    """Raised when an uploaded archive or Git URL fails safety validation."""


@dataclass
class RawFinding:
    scanner: str
    severity: str
    category: str
    rule: str
    title: str
    message: str
    file: str = ""
    line: int | None = None
    cwe: str = ""
    cve: str = ""
    package: str = ""
    installed_version: str = ""
    fixed_version: str = ""


@dataclass
class UnifiedFinding:
    id: str
    severity: str
    category: str
    title: str
    message: str
    file: str
    line: int | None
    cwe: str
    cve: str
    package: str
    installedVersion: str  # noqa: N815 - JSON API field
    fixedVersion: str  # noqa: N815 - JSON API field
    detectedBy: list[str] = field(default_factory=list)  # noqa: N815 - JSON API field
    rules: list[str] = field(default_factory=list)
    mergedCount: int = 1  # noqa: N815 - JSON API field


@dataclass
class ScannerStatus:
    name: str
    status: str  # ok | skipped | failed
    rawCount: int  # noqa: N815 - JSON API field
    durationMs: int  # noqa: N815 - JSON API field
    error: str | None = None
    detail: str | None = None


def norm_severity(val: str | None) -> str:
    s = (val or "INFO").strip().upper()
    if s in ("BLOCKER", "CRITICAL"):
        return "CRITICAL"
    if s in ("ERROR", "HIGH"):
        return "HIGH"
    if s in ("WARNING", "WARN", "MAJOR", "MEDIUM"):
        return "MEDIUM"
    if s in ("MINOR", "LOW"):
        return "LOW"
    return "INFO"


def _norm_file(path: str, root: Path | None = None) -> str:
    p = path.replace("\\", "/").strip()
    if root is not None:
        r = root.as_posix().rstrip("/") + "/"
        if p.startswith(r):
            p = p[len(r) :]
    while p.startswith("./"):
        p = p[2:]
    p = p.lstrip("/")
    return p[:300]


def _slug(text: str) -> str:
    return _NON_ALNUM.sub(" ", text.lower()).strip()[:80]


def dedup_key(f: RawFinding) -> str:
    """Deterministic cross-scanner fingerprint for merging duplicate findings."""
    file_norm = _norm_file(f.file).lower()
    if f.cve:
        # Same CVE in the same file/package from multiple scanners merges into one entry.
        anchor = file_norm or f.package.lower() or "repo"
        return f"cve|{anchor}|{f.cve.upper()}"
    if f.cwe and file_norm and f.line:
        return f"cwe|{file_norm}|{f.line}|{f.cwe.upper()}"
    if file_norm and f.line:
        # Same file + line + similar rule/title across Semgrep & SonarQube merges cleanly.
        topic = f.cwe.upper() if f.cwe else _slug(f.title or f.rule)
        return f"loc|{file_norm}|{f.line}|{topic}"
    return f"rule|{f.scanner}|{file_norm}|{f.rule.lower()}|{_slug(f.title)}"


def deduplicate(raw: Sequence[RawFinding]) -> tuple[list[UnifiedFinding], int]:
    """Merge duplicate findings across scanners, keeping the highest severity."""
    buckets: dict[str, UnifiedFinding] = {}
    for f in raw:
        sev = norm_severity(f.severity)
        key = dedup_key(f)
        if key not in buckets:
            fid = hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]
            buckets[key] = UnifiedFinding(
                id=fid,
                severity=sev,
                category=f.category,
                title=f.title[:240] or f.rule,
                message=f.message[:1000],
                file=_norm_file(f.file),
                line=f.line,
                cwe=f.cwe.upper(),
                cve=f.cve.upper(),
                package=f.package,
                installedVersion=f.installed_version,
                fixedVersion=f.fixed_version,
                detectedBy=[f.scanner],
                rules=[f.rule] if f.rule else [],
                mergedCount=1,
            )
            continue

        cur = buckets[key]
        cur.mergedCount += 1
        if f.scanner not in cur.detectedBy:
            cur.detectedBy.append(f.scanner)
        if f.rule and f.rule not in cur.rules:
            cur.rules.append(f.rule)
        if SEV_ORDER.get(sev, 1) > SEV_ORDER.get(cur.severity, 1):
            cur.severity = sev
        if not cur.cwe and f.cwe:
            cur.cwe = f.cwe.upper()
        if not cur.cve and f.cve:
            cur.cve = f.cve.upper()
        if not cur.fixedVersion and f.fixed_version:
            cur.fixedVersion = f.fixed_version
        if not cur.package and f.package:
            cur.package = f.package
        if len(f.message) > len(cur.message):
            cur.message = f.message[:1000]

    ordered = sorted(
        buckets.values(),
        key=lambda u: (-SEV_ORDER.get(u.severity, 1), -len(u.detectedBy), u.file, u.line or 0),
    )
    removed = max(0, len(raw) - len(ordered))
    return ordered, removed


# ── Safe source staging ──────────────────────────────────────────────────────


_ENV_ALLOWLIST = (
    "PATH",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "SYSTEMROOT",
    "WINDIR",
    "PATHEXT",
    "COMSPEC",
    "TEMP",
    "TMP",
    "TMPDIR",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
)


def _safe_subprocess_env(**extra: str) -> dict[str, str]:
    """Minimal allowlisted environment so app secrets never leak to scanners."""
    env = {k: v for k in _ENV_ALLOWLIST if (v := os.environ.get(k)) is not None}
    env.update(extra)
    return env


def safe_extract_zip(zip_bytes: bytes, dest: Path) -> int:
    """Safely extract a ZIP archive with Zip Slip, symlink, and zip-bomb checks."""
    if len(zip_bytes) > MAX_ZIP_BYTES:
        raise SourceError(f"ZIP exceeds {MAX_ZIP_BYTES // (1024 * 1024)} MB limit")
    if not zip_bytes:
        raise SourceError("ZIP file is empty")

    import io

    try:
        zf = zipfile.ZipFile(io.BytesIO(zip_bytes))
    except zipfile.BadZipFile as e:
        raise SourceError("uploaded file is not a valid ZIP archive") from e

    dest_root = dest.resolve()
    total_unpacked = 0
    actual_total = 0
    file_count = 0

    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_ZIP_FILES:
            raise SourceError(f"ZIP contains more than {MAX_ZIP_FILES} entries")
        for info in infos:
            # Reject symlinks (Unix mode 0120000).
            unix_mode = (info.external_attr >> 16) & 0o170000
            if unix_mode == stat.S_IFLNK:
                raise SourceError(f"ZIP symlink rejected: {info.filename}")

            rel = info.filename.replace("\\", "/")
            if rel.startswith("/") or ":" in rel.split("/")[0]:
                raise SourceError(f"absolute path rejected in ZIP: {info.filename}")
            posix = PurePosixPath(rel)
            if ".." in posix.parts:
                raise SourceError(f"path traversal rejected in ZIP: {info.filename}")
            if not posix.parts:
                continue

            target = (dest_root / Path(*posix.parts)).resolve()
            if not target.is_relative_to(dest_root):
                raise SourceError(f"path escapes destination: {info.filename}")

            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue

            total_unpacked += info.file_size
            file_count += 1
            if total_unpacked > MAX_UNPACKED_BYTES:
                raise SourceError(f"ZIP unpacked size exceeds {MAX_UNPACKED_BYTES // (1024 * 1024)} MB")
            if file_count > MAX_ZIP_FILES:
                raise SourceError(f"ZIP exceeds {MAX_ZIP_FILES} files")

            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src_f, target.open("wb") as out_f:
                while chunk := src_f.read(65536):
                    actual_total += len(chunk)
                    if actual_total > MAX_UNPACKED_BYTES:
                        raise SourceError("ZIP stream exceeded unpacked size limit")
                    out_f.write(chunk)
    return file_count


def validate_git_url(raw_url: str) -> str:
    """Validate an HTTPS public Git URL (defending against SSRF & scheme injection)."""
    url = raw_url.strip()
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise SourceError("only https:// public Git repository URLs are allowed")
    if parsed.username or parsed.password:
        raise SourceError("credentials embedded in Git URL are not allowed")
    host = parsed.hostname
    try:
        infos = socket.getaddrinfo(host, parsed.port or 443, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise SourceError(f"cannot resolve repository host: {host}") from e
    if not infos:
        raise SourceError(f"no IP addresses resolved for {host}")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not is_public(ip):
            raise SourceError(f"repository host resolves to blocked non-public address ({ip})")
    return url


def _clone_repo(git_url: str, dest: Path) -> None:
    if not shutil.which("git"):
        raise SourceError("git is not installed on the server")
    env = _safe_subprocess_env(GIT_TERMINAL_PROMPT="0", GIT_ALLOW_PROTOCOL="https")
    cmd = [
        "git",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "protocol.file.allow=never",
        "clone",
        "--depth",
        "1",
        "--single-branch",
        "--no-tags",
        "--",
        git_url,
        str(dest),
    ]
    try:
        proc = subprocess.run(  # noqa: S603  # nosec B603
            cmd,
            capture_output=True,
            text=True,
            timeout=90,
            env=env,
            check=False,
        )
    except subprocess.TimeoutExpired as e:
        raise SourceError("git clone timed out after 90s") from e
    if proc.returncode != 0:
        msg = (proc.stderr or proc.stdout).strip()[:240]
        raise SourceError(f"git clone failed: {msg or 'unknown error'}")


# ── Scanner runners ──────────────────────────────────────────────────────────


def _find_semgrep() -> str | None:
    for cand in ("/opt/semgrep-venv/bin/semgrep", shutil.which("semgrep")):
        if cand and Path(cand).is_file():
            return cand
    return None


def _run_semgrep(target: Path) -> tuple[list[RawFinding], ScannerStatus]:
    t0 = time.perf_counter()
    exe = _find_semgrep()
    if not exe:
        return [], ScannerStatus("semgrep", "skipped", 0, 0, error="semgrep binary not installed")
    cmd = [
        exe,
        "scan",
        "--metrics=off",
        "--json",
        "--quiet",
        "--config",
        "p/python",
        "--config",
        "p/golang",
        "--config",
        "p/typescript",
        "--config",
        "p/secrets",
        "--exclude",
        ".venv",
        "--exclude",
        "node_modules",
        "--exclude",
        ".git",
        "--exclude",
        "dist",
        "--exclude",
        "build",
        str(target),
    ]
    tmp_root = tempfile.gettempdir()
    env = _safe_subprocess_env(
        SEMGREP_SEND_METRICS="off",
        XDG_CONFIG_HOME=tmp_root,
        HOME=tmp_root,
    )
    try:
        proc = subprocess.run(  # noqa: S603  # nosec B603
            cmd,
            capture_output=True,
            text=True,
            timeout=MAX_SCAN_TIMEOUT_S,
            env=env,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return [], ScannerStatus(
            "semgrep", "failed", 0, int((time.perf_counter() - t0) * 1000), error="timed out"
        )
    dur = int((time.perf_counter() - t0) * 1000)
    if not proc.stdout.strip():
        err = (proc.stderr or "semgrep returned no JSON").strip()[:240]
        return [], ScannerStatus("semgrep", "failed", 0, dur, error=err)
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as e:
        return [], ScannerStatus("semgrep", "failed", 0, dur, error=f"invalid JSON: {e}")

    out: list[RawFinding] = []
    for r in data.get("results") or []:
        extra = r.get("extra") or {}
        meta = extra.get("metadata") or {}
        cwe_raw = meta.get("cwe")
        cwe_str = str(cwe_raw[0] if isinstance(cwe_raw, list) and cwe_raw else cwe_raw or "")
        m_cwe = _CWE_RE.search(cwe_str)
        msg = str(extra.get("message") or "")
        check_id = str(r.get("check_id") or "")
        out.append(
            RawFinding(
                scanner="semgrep",
                severity=norm_severity(extra.get("severity")),
                category=str(meta.get("category") or "sast"),
                rule=check_id,
                title=check_id.split(".")[-1].replace("-", " ").replace("_", " ").capitalize(),
                message=msg,
                file=_norm_file(str(r.get("path") or ""), target),
                line=(r.get("start") or {}).get("line"),
                cwe=m_cwe.group(0).upper() if m_cwe else "",
            )
        )
    return out, ScannerStatus(
        "semgrep", "ok", len(out), dur, detail="p/python, p/golang, p/typescript, p/secrets"
    )


def _trivy_cache_dir() -> Path:
    env_dir = os.environ.get("TRIVY_CACHE_DIR")
    if env_dir:
        p = Path(env_dir)
    else:
        default_disk = Path("/var/cache/trivy")
        if os.name != "nt" and default_disk.exists() and os.access(default_disk, os.W_OK):
            p = default_disk
        else:
            p = Path(tempfile.gettempdir()) / "trivy-cache"
    (p / "tmp").mkdir(parents=True, exist_ok=True)
    return p


def _run_trivy(target: Path) -> tuple[list[RawFinding], ScannerStatus]:
    t0 = time.perf_counter()
    exe = shutil.which("trivy")
    if not exe:
        return [], ScannerStatus("trivy", "skipped", 0, 0, error="trivy binary not installed")
    cache_dir = _trivy_cache_dir()
    trivy_tmp = cache_dir / "tmp"
    cmd = [
        exe,
        "fs",
        "--cache-dir",
        str(cache_dir),
        "--scanners",
        "vuln,misconfig,secret",
        "--skip-dirs",
        ".venv,node_modules,.git,dist,build",
        "--format",
        "json",
        "--quiet",
        str(target),
    ]
    env = _safe_subprocess_env(
        HOME=str(trivy_tmp),
        TMPDIR=str(trivy_tmp),
        TRIVY_NO_PROGRESS="true",
    )
    try:
        proc = subprocess.run(  # noqa: S603  # nosec B603
            cmd,
            capture_output=True,
            text=True,
            timeout=MAX_SCAN_TIMEOUT_S,
            env=env,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return [], ScannerStatus(
            "trivy", "failed", 0, int((time.perf_counter() - t0) * 1000), error="timed out"
        )
    dur = int((time.perf_counter() - t0) * 1000)
    if not proc.stdout.strip():
        if proc.returncode < 0:
            err = f"trivy killed by signal {-proc.returncode}"
        else:
            err = (proc.stderr or f"trivy exited {proc.returncode} with no JSON").strip()[:240]
        return [], ScannerStatus("trivy", "failed", 0, dur, error=err)
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as e:
        return [], ScannerStatus("trivy", "failed", 0, dur, error=f"invalid JSON: {e}")

    out: list[RawFinding] = []
    for res in data.get("Results") or []:
        rel_target = _norm_file(str(res.get("Target") or ""), target)
        for v in res.get("Vulnerabilities") or []:
            vid = str(v.get("VulnerabilityID") or "")
            m_cve = _CVE_RE.search(vid)
            cwe_ids = v.get("CweIDs") or []
            out.append(
                RawFinding(
                    scanner="trivy",
                    severity=norm_severity(v.get("Severity")),
                    category="sca",
                    rule=vid,
                    title=str(v.get("Title") or f"{v.get('PkgName', '')} {vid}"),
                    message=str(v.get("Description") or v.get("Title") or "")[:1000],
                    file=rel_target,
                    cve=m_cve.group(0).upper() if m_cve else "",
                    cwe=str(cwe_ids[0]).upper() if cwe_ids else "",
                    package=str(v.get("PkgName") or ""),
                    installed_version=str(v.get("InstalledVersion") or ""),
                    fixed_version=str(v.get("FixedVersion") or ""),
                )
            )
        for m in res.get("Misconfigurations") or []:
            out.append(
                RawFinding(
                    scanner="trivy",
                    severity=norm_severity(m.get("Severity")),
                    category="misconfig",
                    rule=str(m.get("ID") or ""),
                    title=str(m.get("Title") or m.get("ID") or ""),
                    message=str(m.get("Description") or m.get("Message") or "")[:1000],
                    file=rel_target,
                    line=(m.get("CauseMetadata") or {}).get("StartLine"),
                )
            )
        for sec in res.get("Secrets") or []:
            out.append(
                RawFinding(
                    scanner="trivy",
                    severity=norm_severity(sec.get("Severity")),
                    category="secret",
                    rule=str(sec.get("RuleID") or ""),
                    title=str(sec.get("Title") or sec.get("RuleID") or "Exposed secret"),
                    message=f"Secret pattern detected in {rel_target}",  # never echo secret match
                    file=rel_target,
                    line=sec.get("StartLine"),
                )
            )
    return out, ScannerStatus("trivy", "ok", len(out), dur, detail="vuln, misconfig, secret")


def _run_trivy_sbom(target: Path) -> tuple[dict[str, Any] | None, str | None]:
    """Generate a CycloneDX SBOM via Trivy (bounded to MAX_SBOM_BYTES)."""
    exe = shutil.which("trivy")
    if not exe:
        return None, "trivy binary not installed"
    cache_dir = _trivy_cache_dir()
    trivy_tmp = cache_dir / "tmp"
    cmd = [
        exe,
        "fs",
        "--cache-dir",
        str(cache_dir),
        "--format",
        "cyclonedx",
        "--skip-dirs",
        ".venv,node_modules,.git,dist,build",
        "--quiet",
        str(target),
    ]
    env = _safe_subprocess_env(
        HOME=str(trivy_tmp),
        TMPDIR=str(trivy_tmp),
        TRIVY_NO_PROGRESS="true",
    )
    try:
        proc = subprocess.run(  # noqa: S603  # nosec B603
            cmd,
            capture_output=True,
            text=True,
            timeout=MAX_SCAN_TIMEOUT_S,
            env=env,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None, "SBOM generation timed out"
    raw = proc.stdout
    if not raw.strip():
        return None, (proc.stderr or "trivy returned empty SBOM").strip()[:200]
    if len(raw.encode("utf-8")) > MAX_SBOM_BYTES:
        return None, f"SBOM exceeds {MAX_SBOM_BYTES // (1024 * 1024)} MB limit"
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as e:
        return None, f"invalid SBOM JSON: {e}"
    if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX":
        return None, "unexpected SBOM format from trivy"
    return doc, None


async def _fetch_sonarqube(
    settings: Settings,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> tuple[list[RawFinding], ScannerStatus]:
    t0 = time.perf_counter()
    base = (settings.sonar_url or "").strip().rstrip("/")
    project = (settings.sonar_project_key or "").strip()
    if not base or not project:
        return [], ScannerStatus(
            "sonarqube", "skipped", 0, 0, error="TL_SONAR_URL / TL_SONAR_PROJECT_KEY not configured"
        )
    parsed_sonar = urlparse(base)
    if (
        parsed_sonar.scheme not in ("http", "https")
        or not parsed_sonar.netloc
        or parsed_sonar.username
        or parsed_sonar.password
    ):
        return [], ScannerStatus(
            "sonarqube", "failed", 0, 0, error="TL_SONAR_URL must be an http(s) URL without credentials"
        )
    tok = settings.sonar_token.get_secret_value().strip() if settings.sonar_token else ""
    headers = (
        {"Authorization": f"Basic {base64.b64encode(f'{tok}:'.encode()).decode('ascii')}"} if tok else {}
    )
    try:
        async with httpx.AsyncClient(
            base_url=base,
            headers=headers,
            transport=transport,
            timeout=httpx.Timeout(12.0, connect=4.0),
            follow_redirects=False,
        ) as client:
            r = await client.get(
                "/api/issues/search",
                params={
                    "componentKeys": project,
                    "resolved": "false",
                    "types": "VULNERABILITY,BUG",
                    "ps": "200",
                    "s": "SEVERITY",
                    "asc": "false",
                },
            )
    except httpx.HTTPError as e:
        return [], ScannerStatus(
            "sonarqube",
            "failed",
            0,
            int((time.perf_counter() - t0) * 1000),
            error=f"unreachable ({type(e).__name__})",
        )
    dur = int((time.perf_counter() - t0) * 1000)
    if r.status_code != 200:
        return [], ScannerStatus("sonarqube", "failed", 0, dur, error=f"HTTP {r.status_code}")
    try:
        data = r.json()
    except ValueError:
        return [], ScannerStatus("sonarqube", "failed", 0, dur, error="invalid JSON from SonarQube")
    if not isinstance(data, dict):
        return [], ScannerStatus(
            "sonarqube", "failed", 0, dur, error="unexpected response shape from SonarQube"
        )
    out: list[RawFinding] = []
    for it in data.get("issues") or []:
        comp = str(it.get("component") or "")
        if ":" in comp:
            comp = comp.split(":", 1)[1]
        msg = str(it.get("message") or "")
        m_cwe = _CWE_RE.search(msg)
        m_cve = _CVE_RE.search(msg)
        out.append(
            RawFinding(
                scanner="sonarqube",
                severity=norm_severity(it.get("severity")),
                category=str(it.get("type") or "sast").lower(),
                rule=str(it.get("rule") or ""),
                title=msg[:140] or str(it.get("rule") or ""),
                message=msg,
                file=_norm_file(comp),
                line=it.get("line"),
                cwe=m_cwe.group(0).upper() if m_cwe else "",
                cve=m_cve.group(0).upper() if m_cve else "",
            )
        )
    return out, ScannerStatus("sonarqube", "ok", len(out), dur, detail=f"project {project} (vulns + bugs)")


# ── Unified orchestrator ─────────────────────────────────────────────────────


def _workspace_dir() -> Path | None:
    ws_path = Path(os.environ.get("ARGUS_WORKSPACE_DIR", "/workspace"))
    if ws_path.is_dir() and any(ws_path.iterdir()):
        return ws_path
    return None


async def run_unified_scan(
    *,
    source_kind: str,
    scanners: Sequence[str],
    settings: Settings,
    zip_bytes: bytes | None = None,
    git_url: str | None = None,
    sonar_transport: httpx.AsyncBaseTransport | None = None,
    include_sbom: bool = True,
) -> dict[str, Any]:
    """Stage source safely, run selected scanners, deduplicate, and return report JSON."""
    selected = [s for s in dict.fromkeys(scanners) if s in VALID_SCANNERS]
    if not selected:
        raise SourceError("select at least one scanner (semgrep, trivy, sonarqube)")

    all_raw: list[RawFinding] = []
    statuses: list[ScannerStatus] = []
    source_label = source_kind
    sbom_doc: dict[str, Any] | None = None
    sbom_note: str | None = None

    with tempfile.TemporaryDirectory(prefix="argus-sast-") as tmp:
        target = Path(tmp) / "src"
        target.mkdir()

        needs_fs = "semgrep" in selected or "trivy" in selected
        fs_target: Path | None = None
        if source_kind == "zip":
            if zip_bytes is None:
                raise SourceError("ZIP file is required when source_kind='zip'")
            files = safe_extract_zip(zip_bytes, target)
            source_label = f"zip ({files} files)"
            fs_target = target
        elif source_kind == "git":
            if not git_url:
                raise SourceError("git_url is required when source_kind='git'")
            validated = await asyncio.to_thread(validate_git_url, git_url)
            await asyncio.to_thread(_clone_repo, validated, target)
            source_label = validated
            fs_target = target
        elif source_kind == "current":
            source_label = f"argus:{settings.sonar_project_key or 'workspace'}"
            ws_path = await asyncio.to_thread(_workspace_dir)
            if ws_path is not None:
                fs_target = ws_path
            elif needs_fs:
                for sc in ("semgrep", "trivy"):
                    if sc in selected:
                        statuses.append(
                            ScannerStatus(
                                sc,
                                "skipped",
                                0,
                                0,
                                detail="workspace source not mounted; upload a ZIP or supply a Git URL",
                            )
                        )
        else:
            raise SourceError("source_kind must be 'zip', 'git', or 'current'")

        tasks: list[Any] = []
        if fs_target is not None:
            if "semgrep" in selected:
                tasks.append(asyncio.to_thread(_run_semgrep, fs_target))
            if "trivy" in selected:
                tasks.append(asyncio.to_thread(_run_trivy, fs_target))
        if "sonarqube" in selected:
            tasks.append(_fetch_sonarqube(settings, transport=sonar_transport))

        if tasks:
            results = await asyncio.gather(*tasks)
            for raw_list, st in results:
                all_raw.extend(raw_list)
                statuses.append(st)

        # Generate SBOM after Trivy finishes so two processes never contend on BoltDB cache locks.
        if include_sbom and fs_target is not None and "trivy" in selected:
            sbom_doc, sbom_note = await asyncio.to_thread(_run_trivy_sbom, fs_target)

    unique, removed = deduplicate(all_raw)
    by_sev = dict.fromkeys(("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"), 0)
    for u in unique:
        by_sev[u.severity] = by_sev.get(u.severity, 0) + 1

    sbom_components = (
        len(sbom_doc.get("components") or [])
        if isinstance(sbom_doc, dict) and isinstance(sbom_doc.get("components"), list)
        else 0
    )

    return {
        "source": source_label,
        "sourceKind": source_kind,
        "selectedScanners": selected,
        "scanners": [asdict(st) for st in statuses],
        "summary": {
            "rawTotal": len(all_raw),
            "uniqueTotal": len(unique),
            "duplicatesRemoved": removed,
            "bySeverity": by_sev,
        },
        "findings": [asdict(u) for u in unique],
        "sbom": sbom_doc,
        "sbomComponents": sbom_components,
        "sbomNote": sbom_note,
    }
