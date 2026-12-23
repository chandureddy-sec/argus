---
trigger: model_decision
description: Guidance when designing or changing event/log ingestion, parsers, raw storage, database schemas, Alembic migrations, or OCSF normalization in ThreatLens or ReconX.
---

# SIEM Schema, Parsers & Normalization

## Current State
- Threat-intel entities live in PostgreSQL (`threatlens/src/threatlens/models.py`, 40 tables; Alembic `0001`–`0015`).
- Raw feed documents are gzipped and SHA-256 content-addressed under `<data_dir>/raw/<source>/<sha[:2]>/<sha>.gz` via `threatlens/src/threatlens/rawstore.py` (no automated retention purge yet).
- ReconX stores local scan history/monitors in pure-Go SQLite (`internal/storage/sqlite.go`) and `reports/` JSON files.
- Host/endpoint SIEM log ingestion (Syslog, HTTP/JSON event collector, agent stream, DLQ) is **not yet implemented** (planned in `docs/planning/wazuh-parity-plan.md`).

## Target Invariants
1. **Normalize toward OCSF:** Any new event, alert, or finding table/envelope must map fields to OCSF v1.x classes (e.g., Detection Finding `2004`, Security Finding `2001`, Network Activity `4001`, Authentication `3002`) with `class_uid`, `category_uid`, `severity_id`, and `metadata.product`.
2. **Preserve Raw Telemetry:** Store the immutable raw payload (or content-addressed ref + SHA-256) alongside parsed fields so rules can be re-run retroactively.
3. **Dual UTC Timestamps:** Always store timezone-aware UTC `event_ts` (when it happened at source) separately from `ingest_ts` (when Argus received it). Never mix naive `datetime.now()` with UTC columns; keep clocks injectable for deterministic tests (matching `32130ca`).
4. **Dead-Letter Queue (DLQ):** Failed parses must never be silently dropped or re-fetched in tight loops. Route malformed payloads with error reason, source, and retry count to a DLQ table/stream.
5. **Retention & Partitioning:** Every high-growth table (`raw_documents`, `connector_runs`, `enrichments`, `audit_log`, future `events`) needs an explicit TTL policy, retention prune job, and composite index supporting range scans + TLP filtering.
6. **Parser Fixture Tests:** Every parser/normalizer change requires positive, malformed, edge-case (Unicode/timezone/truncated), and idempotency tests in `threatlens/tests/` (plus Go table-driven tests in `internal/`).
7. **Migrations:** Generate reversible Alembic migrations (`threatlens/migrations/versions/NNNN_*.py`). Test against real PostgreSQL when adding Postgres-specific indexes, JSONB ops, or partitions.
