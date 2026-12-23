"""Read-only SonarQube / SonarCloud proxy for the Argus Code Quality page.

Session-cookie authenticated (same as the rest of /app/api). Only queries the
admin-configured ``TL_SONAR_URL`` / ``TL_SONAR_PROJECT_KEY`` origin (never
caller-supplied URLs), disables redirects, and never exposes ``TL_SONAR_TOKEN``.
"""

from __future__ import annotations

import base64
from typing import Any
from urllib.parse import urlparse

import httpx
from fastapi import APIRouter, Request

from threatlens.settings import Settings
from threatlens.webapp import _me, _settings

router = APIRouter(prefix="/app/api/sonar", include_in_schema=False)

METRIC_KEYS = (
    "bugs",
    "vulnerabilities",
    "security_hotspots",
    "code_smells",
    "coverage",
    "duplicated_lines_density",
    "reliability_rating",
    "security_rating",
    "sqale_rating",
    "ncloc",
)
_RATING_MAP = {"1.0": "A", "2.0": "B", "3.0": "C", "4.0": "D", "5.0": "E"}


def _auth_header(settings: Settings) -> dict[str, str]:
    tok = settings.sonar_token.get_secret_value().strip() if settings.sonar_token else ""
    if not tok:
        return {}
    encoded = base64.b64encode(f"{tok}:".encode()).decode("ascii")
    return {"Authorization": f"Basic {encoded}"}


def _valid_base(raw: str | None) -> str | None:
    if not raw:
        return None
    base = raw.strip().rstrip("/")
    parsed = urlparse(base)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return None
    return base


def _rating(val: str | None) -> str | None:
    if val is None:
        return None
    return _RATING_MAP.get(val, val)


def _num(val: str | None) -> float | None:
    if val is None:
        return None
    try:
        return float(val)
    except ValueError:
        return None


@router.get("/summary")
async def summary(request: Request) -> dict[str, Any]:
    """Return Quality Gate status, core metrics, and top open issues for Argus."""
    await _me(request)
    s = _settings(request)
    base = _valid_base(s.sonar_url)
    project = (s.sonar_project_key or "").strip()
    if not base or not project:
        return {
            "configured": False,
            "reachable": False,
            "projectKey": project or None,
            "qualityGate": None,
            "metrics": None,
            "issues": [],
            "error": None,
        }

    headers = _auth_header(s)
    transport: httpx.AsyncBaseTransport | None = getattr(request.app.state, "sonar_transport", None)
    try:
        async with httpx.AsyncClient(
            base_url=base,
            headers=headers,
            transport=transport,
            timeout=httpx.Timeout(10.0, connect=3.0),
            follow_redirects=False,
        ) as client:
            gate_r = await client.get("/api/qualitygates/project_status", params={"projectKey": project})
            meas_r = await client.get(
                "/api/measures/component",
                params={"component": project, "metricKeys": ",".join(METRIC_KEYS)},
            )
            iss_r = await client.get(
                "/api/issues/search",
                params={
                    "componentKeys": project,
                    "resolved": "false",
                    "ps": "25",
                    "s": "SEVERITY",
                    "asc": "false",
                },
            )
    except httpx.HTTPError as e:
        return {
            "configured": True,
            "reachable": False,
            "projectKey": project,
            "qualityGate": None,
            "metrics": None,
            "issues": [],
            "error": f"SonarQube unreachable ({type(e).__name__})",
        }

    if gate_r.status_code in (401, 403) or meas_r.status_code in (401, 403):
        return {
            "configured": True,
            "reachable": False,
            "projectKey": project,
            "qualityGate": None,
            "metrics": None,
            "issues": [],
            "error": "SonarQube authentication failed — check TL_SONAR_TOKEN",
        }
    if meas_r.status_code != 200:
        return {
            "configured": True,
            "reachable": False,
            "projectKey": project,
            "qualityGate": None,
            "metrics": None,
            "issues": [],
            "error": f"SonarQube returned HTTP {meas_r.status_code}",
        }

    gate_status: str | None = None
    gate_conditions: list[dict[str, Any]] = []
    if gate_r.status_code == 200:
        ps = gate_r.json().get("projectStatus") or {}
        gate_status = str(ps.get("status") or "") or None
        for c in ps.get("conditions") or []:
            gate_conditions.append(
                {
                    "metric": str(c.get("metricKey") or ""),
                    "status": str(c.get("status") or ""),
                    "actual": str(c.get("actualValue") or ""),
                    "threshold": str(c.get("errorThreshold") or ""),
                }
            )

    raw_measures = {
        str(m.get("metric")): str(m.get("value"))
        for m in ((meas_r.json().get("component") or {}).get("measures") or [])
        if m.get("metric") is not None and m.get("value") is not None
    }
    metrics = {
        "bugs": _num(raw_measures.get("bugs")),
        "vulnerabilities": _num(raw_measures.get("vulnerabilities")),
        "securityHotspots": _num(raw_measures.get("security_hotspots")),
        "codeSmells": _num(raw_measures.get("code_smells")),
        "coverage": _num(raw_measures.get("coverage")),
        "duplicatedLinesDensity": _num(raw_measures.get("duplicated_lines_density")),
        "reliabilityRating": _rating(raw_measures.get("reliability_rating")),
        "securityRating": _rating(raw_measures.get("security_rating")),
        "maintainabilityRating": _rating(raw_measures.get("sqale_rating")),
        "ncloc": _num(raw_measures.get("ncloc")),
    }

    issues: list[dict[str, Any]] = []
    total_issues = 0
    if iss_r.status_code == 200:
        body = iss_r.json()
        total_issues = int(body.get("total") or 0)
        for it in body.get("issues") or []:
            comp = str(it.get("component") or "")
            if ":" in comp:
                comp = comp.split(":", 1)[1]
            issues.append(
                {
                    "key": str(it.get("key") or ""),
                    "severity": str(it.get("severity") or "INFO"),
                    "type": str(it.get("type") or "CODE_SMELL"),
                    "rule": str(it.get("rule") or ""),
                    "message": str(it.get("message") or ""),
                    "file": comp,
                    "line": it.get("line"),
                    "effort": str(it.get("effort") or ""),
                }
            )

    return {
        "configured": True,
        "reachable": True,
        "projectKey": project,
        "qualityGate": {"status": gate_status, "conditions": gate_conditions},
        "metrics": metrics,
        "issues": issues,
        "issuesTotal": total_issues,
        "error": None,
    }
