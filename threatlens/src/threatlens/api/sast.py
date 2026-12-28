"""Unified SAST scan API (/app/api/sast) with history, baselines, diff, SARIF & SBOM."""

from __future__ import annotations

import json
from typing import Annotated, Any

import httpx
from fastapi import APIRouter, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import Response
from sqlalchemy import desc, select, update

from threatlens.auth import same_origin
from threatlens.models import AuditLog, SastScan
from threatlens.sast.formats import diff_findings, to_sarif
from threatlens.sast.runner import MAX_ZIP_BYTES, SourceError, run_unified_scan
from threatlens.webapp import _me, _settings, _sm

router = APIRouter(prefix="/app/api/sast", include_in_schema=False)


def _scan_meta(row: SastScan) -> dict[str, Any]:
    return {
        "id": row.id,
        "createdAt": row.created_at.isoformat(),
        "actor": row.actor,
        "source": row.source,
        "sourceKind": row.source_kind,
        "selectedScanners": list(row.selected_scanners or []),
        "scanners": list(row.scanners or []),
        "summary": dict(row.summary or {}),
        "hasSbom": row.sbom is not None,
        "sbomComponents": row.sbom_components,
        "isBaseline": bool(row.is_baseline),
        "note": row.note,
    }


def _scan_full(row: SastScan) -> dict[str, Any]:
    return {
        **_scan_meta(row),
        "findings": list(row.findings or []),
    }


async def _find_baseline(request: Request, source: str, exclude_id: int | None = None) -> SastScan | None:
    async with _sm(request)() as s:
        stmt = (
            select(SastScan)
            .where(SastScan.source == source, SastScan.is_baseline.is_(True))
            .order_by(desc(SastScan.created_at), desc(SastScan.id))
            .limit(1)
        )
        if exclude_id is not None:
            stmt = stmt.where(SastScan.id != exclude_id)
        return await s.scalar(stmt)


@router.post("/scan")
async def run_scan(
    request: Request,
    source_kind: Annotated[str, Form()] = "current",
    scanners: Annotated[str, Form()] = "semgrep,trivy,sonarqube",
    git_url: Annotated[str | None, Form()] = None,
    include_sbom: Annotated[bool, Form()] = True,
    note: Annotated[str, Form(max_length=300)] = "",
    file: Annotated[UploadFile | None, File()] = None,
) -> dict[str, Any]:
    """Run selected SAST scanners, persist the scan, and diff against the active baseline."""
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

    sonar_transport: httpx.AsyncBaseTransport | None = getattr(request.app.state, "sonar_transport", None)
    try:
        report = await run_unified_scan(
            source_kind=source_kind,
            scanners=selected,
            settings=_settings(request),
            zip_bytes=zip_bytes,
            git_url=git_url,
            sonar_transport=sonar_transport,
            include_sbom=include_sbom,
        )
    except SourceError as e:
        raise HTTPException(400, str(e)) from e

    sbom_doc = report.pop("sbom", None)
    sbom_components = int(report.pop("sbomComponents", 0) or 0)
    sbom_note = report.pop("sbomNote", None)

    async with _sm(request)() as s, s.begin():
        row = SastScan(
            actor=me.name[:100],
            source=str(report["source"])[:500],
            source_kind=str(report["sourceKind"]),
            selected_scanners=list(report["selectedScanners"]),
            scanners=list(report["scanners"]),
            summary=dict(report["summary"]),
            findings=list(report["findings"]),
            sbom=sbom_doc,
            sbom_components=sbom_components,
            is_baseline=False,
            note=note.strip()[:300],
        )
        s.add(row)
        await s.flush()
        s.add(
            AuditLog(
                actor=me.name[:100],
                action="sast.scan",
                target=str(report["source"])[:500],
                details={
                    "scanId": row.id,
                    "scanners": report["selectedScanners"],
                    "rawTotal": report["summary"]["rawTotal"],
                    "uniqueTotal": report["summary"]["uniqueTotal"],
                    "duplicatesRemoved": report["summary"]["duplicatesRemoved"],
                    "hasSbom": sbom_doc is not None,
                    "sbomComponents": sbom_components,
                },
            )
        )
        row_id = row.id
        created_at = row.created_at.isoformat()

    baseline = await _find_baseline(request, str(report["source"]), exclude_id=row_id)
    diff_info: dict[str, Any] | None = None
    if baseline is not None:
        d = diff_findings(report["findings"], baseline.findings or [])
        diff_info = {
            "baselineId": baseline.id,
            "newCount": d["newCount"],
            "resolvedCount": d["resolvedCount"],
            "unchangedCount": d["unchangedCount"],
            "newBySeverity": d["newBySeverity"],
            "newIds": [str(it.get("id") or "") for it in d["new"] if it.get("id")],
        }

    return {
        "id": row_id,
        "createdAt": created_at,
        "actor": me.name[:100],
        "isBaseline": False,
        "note": note.strip()[:300],
        "hasSbom": sbom_doc is not None,
        "sbomComponents": sbom_components,
        "sbomNote": sbom_note,
        "baselineId": baseline.id if baseline is not None else None,
        "diff": diff_info,
        **report,
    }


@router.get("/scans")
async def list_scans(
    request: Request,
    limit: Annotated[int, Query(ge=1, le=100)] = 30,
    source: Annotated[str | None, Query(max_length=500)] = None,
) -> dict[str, Any]:
    """List saved SAST scans newest-first (metadata only, omitting full findings & SBOM)."""
    await _me(request)
    async with _sm(request)() as s:
        stmt = select(SastScan).order_by(desc(SastScan.created_at), desc(SastScan.id)).limit(limit)
        if source and source.strip():
            stmt = stmt.where(SastScan.source == source.strip())
        rows = list((await s.scalars(stmt)).all())
    return {"items": [_scan_meta(r) for r in rows]}


@router.get("/scans/{scan_id}")
async def get_scan(request: Request, scan_id: int) -> dict[str, Any]:
    """Return a single persisted SAST scan report with optional diff vs active baseline."""
    await _me(request)
    async with _sm(request)() as s:
        row = await s.get(SastScan, scan_id)
    if row is None:
        raise HTTPException(404, "SAST scan not found")
    out = _scan_full(row)
    baseline = await _find_baseline(request, row.source, exclude_id=row.id)
    diff_info: dict[str, Any] | None = None
    if baseline is not None:
        d = diff_findings(out["findings"], baseline.findings or [])
        diff_info = {
            "baselineId": baseline.id,
            "newCount": d["newCount"],
            "resolvedCount": d["resolvedCount"],
            "unchangedCount": d["unchangedCount"],
            "newBySeverity": d["newBySeverity"],
            "newIds": [str(it.get("id") or "") for it in d["new"] if it.get("id")],
        }
    out["baselineId"] = baseline.id if baseline is not None else None
    out["diff"] = diff_info
    return out


@router.post("/scans/{scan_id}/baseline")
async def set_baseline(request: Request, scan_id: int) -> dict[str, Any]:
    """Mark a saved SAST scan as the active baseline for its source target."""
    same_origin(request)
    me = await _me(request)
    if not me.can("analyst"):
        raise HTTPException(403, "analyst role required")
    async with _sm(request)() as s, s.begin():
        row = await s.get(SastScan, scan_id)
        if row is None:
            raise HTTPException(404, "SAST scan not found")
        await s.execute(update(SastScan).where(SastScan.source == row.source).values(is_baseline=False))
        row.is_baseline = True
        s.add(
            AuditLog(
                actor=me.name[:100],
                action="sast.baseline",
                target=row.source[:500],
                details={"scanId": row.id},
            )
        )
        return _scan_meta(row)


@router.delete("/scans/{scan_id}")
async def delete_scan(request: Request, scan_id: int) -> dict[str, Any]:
    """Delete a saved SAST scan (admin only, audited)."""
    same_origin(request)
    me = await _me(request)
    if not me.can("admin"):
        raise HTTPException(403, "admin role required")
    async with _sm(request)() as s, s.begin():
        row = await s.get(SastScan, scan_id)
        if row is None:
            raise HTTPException(404, "SAST scan not found")
        src = row.source
        await s.delete(row)
        s.add(
            AuditLog(
                actor=me.name[:100],
                action="sast.delete",
                target=src[:500],
                details={"scanId": scan_id},
            )
        )
    return {"deleted": scan_id}


@router.get("/scans/{scan_id}/diff")
async def get_scan_diff(
    request: Request,
    scan_id: int,
    baseline_id: Annotated[int | None, Query(ge=1)] = None,
) -> dict[str, Any]:
    """Compare a saved scan against an explicit or active baseline scan."""
    await _me(request)
    async with _sm(request)() as s:
        row = await s.get(SastScan, scan_id)
        if row is None:
            raise HTTPException(404, "SAST scan not found")
        if baseline_id is not None:
            base = await s.get(SastScan, baseline_id)
        else:
            base = await s.scalar(
                select(SastScan)
                .where(
                    SastScan.source == row.source,
                    SastScan.is_baseline.is_(True),
                    SastScan.id != row.id,
                )
                .order_by(desc(SastScan.created_at), desc(SastScan.id))
                .limit(1)
            )
    if base is None:
        raise HTTPException(404, "no baseline scan found for comparison")
    return {
        "scanId": row.id,
        "baseline": _scan_meta(base),
        **diff_findings(row.findings or [], base.findings or []),
    }


@router.get("/scans/{scan_id}/sarif")
async def download_sarif(request: Request, scan_id: int) -> Response:
    """Export a saved SAST scan as a SARIF 2.1.0 JSON report."""
    await _me(request)
    async with _sm(request)() as s:
        row = await s.get(SastScan, scan_id)
    if row is None:
        raise HTTPException(404, "SAST scan not found")
    doc = to_sarif(_scan_full(row))
    return Response(
        content=json.dumps(doc, indent=2),
        media_type="application/sarif+json",
        headers={
            "Content-Disposition": f'attachment; filename="argus-sast-{row.id}.sarif.json"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/scans/{scan_id}/sbom")
async def download_sbom(request: Request, scan_id: int) -> Response:
    """Download the CycloneDX SBOM captured with a saved SAST scan."""
    await _me(request)
    async with _sm(request)() as s:
        row = await s.get(SastScan, scan_id)
    if row is None:
        raise HTTPException(404, "SAST scan not found")
    if row.sbom is None:
        raise HTTPException(404, "no CycloneDX SBOM stored for this scan")
    return Response(
        content=json.dumps(row.sbom, indent=2),
        media_type="application/vnd.cyclonedx+json",
        headers={
            "Content-Disposition": f'attachment; filename="argus-sbom-{row.id}.cdx.json"',
            "X-Content-Type-Options": "nosniff",
        },
    )
