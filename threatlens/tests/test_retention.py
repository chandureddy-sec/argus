"""Phase 1.1 retention purge tests: prunes old operational rows and orphaned blobs
while preserving fresh rows, shared payload files, and audit_log."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from threatlens.models import AuditLog, ConnectorRun, Enrichment, RawDocument, Source
from threatlens.rawstore import RawStore, RawStoreError
from threatlens.retention import purge_expired
from threatlens.settings import Settings

SM = async_sessionmaker[AsyncSession]


def test_rawstore_delete_blocks_traversal(tmp_path: Path) -> None:
    store = RawStore(tmp_path / "data")
    with pytest.raises(RawStoreError, match="outside"):
        store.delete("../escape.gz")
    sha, ref = store.put("feodo", b"payload")
    assert sha
    assert store.delete(ref) is True
    assert store.delete(ref) is False


async def test_purge_expired_respects_ttl_shared_blobs_and_audit(
    sm: SM, tmp_path: Path
) -> None:
    now = datetime(2026, 12, 22, 12, 0, tzinfo=UTC)
    old = now - timedelta(days=120)
    fresh = now - timedelta(days=5)
    store = RawStore(tmp_path / "data")
    sha_old, ref_old = store.put("feodo", b"old-unique")
    sha_shared, ref_shared = store.put("feodo", b"shared-body")

    async with sm() as s, s.begin():
        def _src(name: str) -> Source:
            return Source(
                name=name,
                title=name,
                kind="feed",
                homepage="https://example.invalid/",
                reliability="B",
                license="CC0",
                license_url="https://example.invalid/license",
                commercial_use=True,
                redistribution=True,
                upstream=name,
                interval_minutes=60,
            )

        src = _src("feodo")
        s.add(src)
        await s.flush()
        doc_old = RawDocument(
            source_id=src.id,
            fetched_at=old,
            url="u",
            sha256=sha_old,
            size=10,
            payload_ref=ref_old,
        )
        doc_shared_old = RawDocument(
            source_id=src.id,
            fetched_at=old,
            url="u",
            sha256=sha_shared,
            size=11,
            payload_ref=ref_shared,
        )
        src2 = _src("urlhaus")
        s.add(src2)
        await s.flush()
        doc_shared_fresh = RawDocument(
            source_id=src2.id,
            fetched_at=fresh,
            url="u",
            sha256=sha_shared,
            size=11,
            payload_ref=ref_shared,
        )
        s.add_all([doc_old, doc_shared_old, doc_shared_fresh])
        await s.flush()
        s.add_all(
            [
                ConnectorRun(source_id=src.id, started_at=old, status="success", raw_document_id=doc_old.id),
                ConnectorRun(source_id=src.id, started_at=fresh, status="success"),
                Enrichment(
                    enricher="rdap",
                    canonical_key="ipv4:1.1.1.1",
                    type="ipv4-addr",
                    value="1.1.1.1",
                    status="ok",
                    mode="passive",
                    fetched_at=old,
                    expires_at=old,
                ),
                Enrichment(
                    enricher="rdap",
                    canonical_key="ipv4:8.8.8.8",
                    type="ipv4-addr",
                    value="8.8.8.8",
                    status="ok",
                    mode="passive",
                    fetched_at=fresh,
                    expires_at=fresh,
                ),
                AuditLog(actor="admin", action="test.keep", target="audit", details={}, at=old),
            ]
        )

    settings = Settings(
        data_dir=tmp_path / "data",
        retention_raw_days=90,
        retention_runs_days=90,
        retention_enrich_days=90,
    )
    out = await purge_expired(sm, store, settings, now=now)
    assert out == {
        "connector_runs": 1,
        "enrichments": 1,
        "raw_documents": 2,
        "raw_blobs": 1,
        "ocsf_events": 0,
        "ingest_dlq": 0,
    }
    assert not (tmp_path / "data" / ref_old).exists()
    assert (tmp_path / "data" / ref_shared).exists()
    async with sm() as s:
        assert len((await s.scalars(select(ConnectorRun))).all()) == 1
        assert len((await s.scalars(select(Enrichment))).all()) == 1
        assert len((await s.scalars(select(RawDocument))).all()) == 1
        assert len((await s.scalars(select(AuditLog))).all()) == 1
