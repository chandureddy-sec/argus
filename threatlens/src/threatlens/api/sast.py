"""Unified SAST scan API (/app/api/sast/scan) for Semgrep, Trivy, and SonarQube."""

from __future__ import annotations

from typing import Annotated, Any

import httpx
from fastapi import APIRouter, File, Form, HTTPException, Request, UploadFile

from threatlens.auth import same_origin
from threatlens.models import AuditLog
from threatlens.sast.runner import MAX_ZIP_BYTES, SourceError, run_unified_scan
from threatlens.webapp import _me, _settings, _sm

router = APIRouter(prefix="/app/api/sast", include_in_schema=False)


@router.post("/scan")
async def run_scan(
    request: Request,
    source_kind: Annotated[str, Form()] = "current",
    scanners: Annotated[str, Form()] = "semgrep,trivy,sonarqube",
    git_url: Annotated[str | None, Form()] = None,
    file: Annotated[UploadFile | None, File()] = None,
) -> dict[str, Any]:
    """Run selected SAST scanners (semgrep, trivy, sonarqube) and return a deduplicated report."""
    same_origin(request)
    me = await _me(request)
    if not me.can("analyst"):
        raise HTTPException(403, "analyst role required")

    selected = [s.strip().lower() for s in scanners.split(",") if s.strip()]
    zip_bytes: bytes | None = None
    if source_kind == "zip":
        if file is None:
            raise HTTPException(400, "upload a .zip source archive")
        zip_bytes = await file.read(MAX_ZIP_BYTES + 1)
        if len(zip_bytes) > MAX_ZIP_BYTES:
            raise HTTPException(413, "ZIP archive exceeds 25 MB limit")

    sonar_transport: httpx.AsyncBaseTransport | None = getattr(
        request.app.state, "sonar_transport", None
    )
    try:
        report = await run_unified_scan(
            source_kind=source_kind,
            scanners=selected,
            settings=_settings(request),
            zip_bytes=zip_bytes,
            git_url=git_url,
            sonar_transport=sonar_transport,
        )
    except SourceError as e:
        raise HTTPException(400, str(e)) from e

    async with _sm(request)() as s, s.begin():
        s.add(
            AuditLog(
                actor=me.name[:100],
                action="sast.scan",
                target=str(report["source"])[:500],
                details={
                    "scanners": report["selectedScanners"],
                    "rawTotal": report["summary"]["rawTotal"],
                    "uniqueTotal": report["summary"]["uniqueTotal"],
                    "duplicatesRemoved": report["summary"]["duplicatesRemoved"],
                },
            )
        )
    return report
