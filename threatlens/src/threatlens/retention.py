"""Retention purge job for high-growth tables and raw feed payloads (F-17 / Phase 1.1).

* ``connector_runs`` older than ``TL_RETENTION_RUNS_DAYS`` (default 90).
* ``enrichments`` expired before ``now - TL_RETENTION_ENRICH_DAYS`` (default 90).
* ``raw_documents`` fetched before ``now - TL_RETENTION_RAW_DAYS`` (default 90),
  plus their gzipped blobs in ``RawStore`` when no surviving row shares ``payload_ref``.
* ``audit_log`` is intentionally **never** auto-purged (minimum 365d append-only policy).
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, select
from sqlalchemy.engine import CursorResult
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from threatlens.logs import get_logger
from threatlens.models import ConnectorRun, Enrichment, IngestDlq, OcsfEvent, RawDocument
from threatlens.rawstore import RawStore, RawStoreError
from threatlens.settings import Settings

log = get_logger("threatlens.retention")


def _count(res: object) -> int:
    return int(res.rowcount or 0) if isinstance(res, CursorResult) else 0


async def purge_expired(
    sm: async_sessionmaker[AsyncSession],
    store: RawStore,
    settings: Settings,
    now: datetime | None = None,
) -> dict[str, int]:
    """Delete expired operational rows and orphaned raw payload files."""
    ts = (now or datetime.now(UTC)).astimezone(UTC)
    runs_cutoff = ts - timedelta(days=settings.retention_runs_days)
    enrich_cutoff = ts - timedelta(days=settings.retention_enrich_days)
    raw_cutoff = ts - timedelta(days=settings.retention_raw_days)
    events_cutoff = ts - timedelta(days=settings.retention_events_days)
    dlq_cutoff = ts - timedelta(days=settings.retention_dlq_days)

    candidate_refs: list[str] = []
    async with sm() as s, s.begin():
        runs_res = await s.execute(delete(ConnectorRun).where(ConnectorRun.started_at < runs_cutoff))
        enrich_res = await s.execute(delete(Enrichment).where(Enrichment.expires_at < enrich_cutoff))
        events_res = await s.execute(delete(OcsfEvent).where(OcsfEvent.ingest_ts < events_cutoff))
        dlq_res = await s.execute(delete(IngestDlq).where(IngestDlq.received_at < dlq_cutoff))
        old_docs = (
            await s.execute(
                select(RawDocument.id, RawDocument.payload_ref).where(RawDocument.fetched_at < raw_cutoff)
            )
        ).all()
        old_ids = [int(row[0]) for row in old_docs]
        candidate_refs = sorted({str(row[1]) for row in old_docs if row[1]})
        raw_deleted = 0
        if old_ids:
            raw_res = await s.execute(delete(RawDocument).where(RawDocument.id.in_(old_ids)))
            raw_deleted = _count(raw_res)
        still_used: set[str] = set()
        if candidate_refs:
            used_rows = await s.scalars(
                select(RawDocument.payload_ref).where(RawDocument.payload_ref.in_(candidate_refs))
            )
            still_used = set(used_rows)

    blobs_deleted = 0
    for ref in candidate_refs:
        if ref in still_used:
            continue
        try:
            if store.delete(ref):
                blobs_deleted += 1
        except RawStoreError as e:
            log.warning("retention.blob_skip", ref=ref, error=str(e))

    out = {
        "connector_runs": _count(runs_res),
        "enrichments": _count(enrich_res),
        "raw_documents": raw_deleted,
        "raw_blobs": blobs_deleted,
        "ocsf_events": _count(events_res),
        "ingest_dlq": _count(dlq_res),
    }
    log.info("retention.purged", **out)
    return out
