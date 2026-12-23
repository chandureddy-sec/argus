# Argus — Agent Operating Guide

Self-hosted attack-surface recon + threat intelligence platform (ReconX + ThreatLens) evolving toward full SIEM/XDR parity.
Branch baseline at onboarding: `style/ui-premium` @ `32130ca`.

## Actual Stack & Entrypoints

| Layer | Path | Stack | Entrypoint |
|---|---|---|---|
| **API + Worker + CLI** | `threatlens/` | Python 3.12, FastAPI, SQLAlchemy 2 (asyncpg), Alembic (`0001`–`0015`), arq, pySigma (`>=1.5.1`), yara-python, suricataparser, fpdf2, anthropic, `uv` | `threatlens/src/threatlens/api/app.py` (`create_app`), `worker.py` (`WorkerSettings`), `cli.py` |
| **Recon Engine** | `cmd/`, `internal/`, `pkg/` | Go 1.25 (`cobra`, `miekg/dns`, `chromedp`, pure-Go `modernc.org/sqlite`) | `cmd/reconx/main.go`, `internal/cli/serve.go` (`:8787`, internal only) |
| **Web UI (SPA)** | `web/` | React 18, TypeScript 5.6, Vite 5.4 (`base: "/app/"`), Tailwind 3.4, Recharts 3.10, Lucide | `web/src/App.tsx`, `web/src/index.css` |
| **Infra** | `threatlens/docker-compose.yml` | PostgreSQL 16, Redis 7, `reconx` (`deploy/reconx.Dockerfile`), `api`/`worker` (`threatlens/Dockerfile`) | `.\tl up` (Windows) or `docker compose -f threatlens/docker-compose.yml up -d --wait` |

## Verified Commands

```powershell
# Python (ThreatLens) — run inside threatlens/
uv run pytest -q
uv run ruff check src tests migrations
uv run ruff format --check src tests migrations
uv run mypy
uv run bandit -c pyproject.toml -r src
uv run pip-audit --ignore-vuln PYSEC-2026-2447
uv run threatlens validate-profile

# Go (ReconX) — run at repo root
go test ./...
go vet ./...

# Web UI — run inside web/
npm run typecheck
npm run build
```

## Non-Negotiable Target Invariants

1. **Schema & Telemetry:** Current store is relational PostgreSQL (`threatlens/src/threatlens/models.py`, 40 tables) + content-addressed raw feed archive (`threatlens/src/threatlens/rawstore.py`). New host/SIEM telemetry MUST normalize toward **OCSF** with raw payload preserved and distinct UTC `event_ts` vs `ingest_ts`.
2. **Threat Intel (TIP):** Every feed connector stays isolated in `threatlens/src/threatlens/connectors/` via `net/http.py` (`SafeHttp`), with deduplication, 0–100 explainable scoring (`scoring/`), TTL/decay expiry, and **TLP markings** (`tlp.py`) enforced on every query, export, lookup, alert, and AI prompt.
3. **Detections:** Portable Sigma YAML (`pySigma` → Splunk/KQL/Elastic), Suricata, YARA, and Wazuh rules live in `threatlens/src/threatlens/detect/` with MITRE ATT&CK tags, false-positive notes, and positive/negative fixture tests.
4. **Security (OWASP Top 10:2025):**
   - Fail-closed startup config in `prod` (no ephemeral/default `TL_SECRET_KEY`, no default DB/Redis passwords, `TL_SSO_MOCK=false`).
   - Parameterized SQLAlchemy queries only; strict Pydantic validation; never `pickle` in untrusted queues (migrate `arq` to JSON serializer).
   - SSRF defense (`net/guard.py`) on **all** outbound fetchers — including Go `internal/monitor/notify.go` and active modules (`crawler`, `httprobe`, `jsanalysis`, `tls`).
   - Auth/RBAC (`viewer` < `analyst` < `admin`) + real auth on the Go `reconx` engine (`internal/cli/serve.go`) + immutable `audit_log` + PII masking & retention TTL.
   - Untrusted-log/report prompt-injection isolation (`threatlens/src/threatlens/ai.py`: nonce tags, strict JSON schema, grounding verification, human approval, off unless `TL_AI_ENABLED=true`, never `TLP:RED`).
5. **Safe Refactoring:** Make incremental, test-backed changes. Never rewrite working modules blindly, never discard uncommitted user changes (e.g. `threatlens/docker-compose.yml`), and never expose raw secret values from `.env`.
6. **Semgrep Hygiene:** Always pass `--metrics=off` to Semgrep; never use `--config auto`.

## Scoped Rules (loaded on demand)

- `.agents/rules/siem-schema-and-parsers.md` (`model_decision`) — OCSF migration, DLQ, parser fixtures
- `.agents/rules/detection-rules-sigma.md` (`glob`) — `pySigma`, ATT&CK tags, rule validation
- `.agents/rules/security-and-owasp.md` (`glob`) — OWASP 2025, SSRF, secrets, containers, Go/Python seam
- `.agents/rules/soc-ui-design-system.md` (`glob`) — `#080B09` / `#22C55E` SOC tokens, peak-density triage, charts
- `.agents/rules/pentest-and-release-gate.md` (`manual`) — pre-release security & regression gate

## Key Docs

- `docs/AUDIT_AND_GAP_REPORT.md` — keep/fix/refactor/missing inventory & config checklist
- `docs/architecture/SPEC.md` — phased migration roadmap from current state
- `docs/architecture/CONSTRAINTS.md` — measurable quality, latency, security & RAM gates
- `docs/architecture/DESIGN.md` — current Matte Rich tokens vs target SOC command center
- Existing ADRs: `threatlens/docs/adr/0001`–`0022` · Audit: `docs/audits/ARGUS_TECHNICAL_AUDIT.md` · Wazuh plan: `docs/planning/wazuh-parity-plan.md` · Index: `docs/README.md`
