"""Authenticated HTTP/JSON SIEM ingestion & OCSF query API (Phase 1.2-1.3)."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from threatlens import tlp as tlp_rules
from threatlens.auth import Principal, require
from threatlens.models import IngestDlq, OcsfEvent
from threatlens.rawstore import RawStore
from threatlens.settings import Settings, get_settings
from threatlens.siem.ocsf import MAX_BATCH_SIZE, ingest_batch
from threatlens.siem.syslog import parse_syslog_line

router = APIRouter(prefix="/api/v1/ingest", tags=["ingest"])
Viewer = Annotated[Principal, Depends(require("viewer"))]
Analyst = Annotated[Principal, Depends(require("analyst"))]
Limit = Annotated[int, Query(ge=1, le=500)]
Offset = Annotated[int, Query(ge=0, le=1_000_000)]


def _sm(request: Request) -> async_sessionmaker[AsyncSession]:
    sm: async_sessionmaker[AsyncSession] = request.app.state.sessionmaker
    return sm


def _settings(request: Request) -> Settings:
    s: Settings = getattr(request.app.state, "settings", None) or get_settings()
    return s


class IngestBatchIn(BaseModel):
    source: str = Field(default="http_ingest", pattern=r"^[a-z0-9_.-]{1,64}$")
    org_id: str = Field(default="default", min_length=1, max_length=64)
    events: list[Any] = Field(min_length=1, max_length=MAX_BATCH_SIZE)


class SyslogBatchIn(BaseModel):
    source: str = Field(default="syslog", pattern=r"^[a-z0-9_.-]{1,64}$")
    org_id: str = Field(default="default", min_length=1, max_length=64)
    tlp: str = Field(default="TLP:GREEN", max_length=20)
    lines: list[str] = Field(min_length=1, max_length=MAX_BATCH_SIZE)


class IngestResultOut(BaseModel):
    received: int
    accepted: int
    duplicates: int
    rejected: int


class OcsfEventOut(BaseModel):
    id: int
    org_id: str
    event_uid: str
    class_uid: int
    category_uid: int
    activity_id: int
    severity_id: int
    event_ts: datetime
    ingest_ts: datetime
    source: str
    tlp: str
    message: str
    payload: dict[str, Any]
    raw_ref: str | None
    raw_sha256: str


class DlqItemOut(BaseModel):
    id: int
    org_id: str
    source: str
    received_at: datetime
    reason: str
    detail: str
    raw_sha256: str
    retry_count: int
    status: str


@router.post("/events", response_model=IngestResultOut)
async def post_events(
    body: IngestBatchIn,
    request: Request,
    principal: Analyst,
) -> IngestResultOut:
    """Ingest a batch of OCSF JSON events. Malformed items are routed to the DLQ."""
    store = RawStore(_settings(request).data_dir)
    res = await ingest_batch(
        _sm(request),
        body.events,
        default_source=body.source,
        org_id=body.org_id,
        clearance=principal.clearance,
        raw_store=store,
    )
    return IngestResultOut(
        received=res.received,
        accepted=res.accepted,
        duplicates=res.duplicates,
        rejected=res.rejected,
    )


@router.post("/syslog")
async def post_syslog(
    body: SyslogBatchIn,
    request: Request,
    principal: Analyst,
) -> IngestResultOut:
    """Parse RFC 5424/3164 syslog lines into OCSF events; bad lines route to the DLQ."""
    parsed = [
        parse_syslog_line(line, default_source=body.source, tlp=body.tlp)
        for line in body.lines
    ]
    res = await ingest_batch(
        _sm(request),
        parsed,
        default_source=body.source,
        org_id=body.org_id,
        clearance=principal.clearance,
        raw_store=RawStore(_settings(request).data_dir),
    )
    return IngestResultOut(
        received=res.received,
        accepted=res.accepted,
        duplicates=res.duplicates,
        rejected=res.rejected,
    )


@router.get("/events", response_model=list[OcsfEventOut])
async def list_events(
    request: Request,
    principal: Viewer,
    class_uid: Annotated[int | None, Query(ge=1000, le=9999)] = None,
    severity_min: Annotated[int | None, Query(ge=0, le=6)] = None,
    source: Annotated[str | None, Query(max_length=64)] = None,
    org_id: Annotated[str | None, Query(max_length=64)] = None,
    since: datetime | None = None,
    until: datetime | None = None,
    limit: Limit = 100,
    offset: Offset = 0,
) -> list[OcsfEventOut]:
    """Query normalized OCSF events filtered by caller TLP clearance."""
    stmt = select(OcsfEvent).where(OcsfEvent.tlp.in_(tlp_rules.readable(principal.clearance)))
    if class_uid is not None:
        stmt = stmt.where(OcsfEvent.class_uid == class_uid)
    if severity_min is not None:
        stmt = stmt.where(OcsfEvent.severity_id >= severity_min)
    if source is not None:
        stmt = stmt.where(OcsfEvent.source == source)
    if org_id is not None:
        stmt = stmt.where(OcsfEvent.org_id == org_id)
    if since is not None:
        stmt = stmt.where(OcsfEvent.event_ts >= since)
    if until is not None:
        stmt = stmt.where(OcsfEvent.event_ts <= until)
    stmt = stmt.order_by(OcsfEvent.event_ts.desc(), OcsfEvent.id.desc()).limit(limit).offset(offset)

    async with _sm(request)() as s:
        rows = (await s.scalars(stmt)).all()
    return [
        OcsfEventOut(
            id=r.id,
            org_id=r.org_id,
            event_uid=r.event_uid,
            class_uid=r.class_uid,
            category_uid=r.category_uid,
            activity_id=r.activity_id,
            severity_id=r.severity_id,
            event_ts=r.event_ts,
            ingest_ts=r.ingest_ts,
            source=r.source,
            tlp=r.tlp,
            message=r.message,
            payload=r.payload,
            raw_ref=r.raw_ref,
            raw_sha256=r.raw_sha256,
        )
        for r in rows
    ]


@router.get("/dlq", response_model=list[DlqItemOut])
async def list_dlq(
    request: Request,
    _principal: Analyst,
    status: Annotated[str | None, Query(pattern=r"^(open|replayed|discarded)$")] = None,
    source: Annotated[str | None, Query(max_length=64)] = None,
    limit: Limit = 100,
    offset: Offset = 0,
) -> list[DlqItemOut]:
    """Inspect dead-lettered ingestion records (analyst+ only)."""
    stmt = select(IngestDlq)
    if status is not None:
        stmt = stmt.where(IngestDlq.status == status)
    if source is not None:
        stmt = stmt.where(IngestDlq.source == source)
    stmt = stmt.order_by(IngestDlq.received_at.desc(), IngestDlq.id.desc()).limit(limit).offset(offset)

    async with _sm(request)() as s:
        rows = (await s.scalars(stmt)).all()
    return [
        DlqItemOut(
            id=r.id,
            org_id=r.org_id,
            source=r.source,
            received_at=r.received_at,
            reason=r.reason,
            detail=r.detail,
            raw_sha256=r.raw_sha256,
            retry_count=r.retry_count,
            status=r.status,
        )
        for r in rows
    ]
