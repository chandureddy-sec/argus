<div align="center">

<img src="brand/threatlens.svg" alt="Argus" width="72" height="72" />

# Argus

### Self-Hosted VAPT · SAST · SIEM · Threat Intelligence

**One unified security workbench** — map your attack surface, run deduplicated multi-engine SAST scans, correlate OCSF telemetry, score threat indicators 0–100, share intelligence over **MISP v3.0** & **TAXII 2.1**, and turn verdicts into cases, alerts, and firewall blocklists.

<p>
  <img src="https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.12" />
  <img src="https://img.shields.io/badge/Go-1.26-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.26" />
  <img src="https://img.shields.io/badge/React-18-20232A?style=flat-square&logo=react&logoColor=61DAFB" alt="React 18" />
  <img src="https://img.shields.io/badge/FastAPI-Backend-009688?style=flat-square&logo=fastapi&logoColor=white" alt="FastAPI" />
  <img src="https://img.shields.io/badge/PostgreSQL-16-4169E1?style=flat-square&logo=postgresql&logoColor=white" alt="PostgreSQL 16" />
  <img src="https://img.shields.io/badge/Redis-7-DC382D?style=flat-square&logo=redis&logoColor=white" alt="Redis 7" />
  <img src="https://img.shields.io/badge/Docker-Compose-2496ED?style=flat-square&logo=docker&logoColor=white" alt="Docker Compose" />
</p>

<p>
  <img src="https://img.shields.io/badge/SAST-Semgrep%20%2B%20Trivy%20%2B%20SonarQube-10B981?style=flat-square" alt="Unified SAST" />
  <img src="https://img.shields.io/badge/TIP-MISP%203.0%20%7C%20STIX%202.1%20%7C%20TAXII%202.1-0F766E?style=flat-square" alt="TIP Standards" />
  <img src="https://img.shields.io/badge/SIEM-OCSF%20%7C%20Syslog%20%7C%20Sigma-1E293B?style=flat-square" alt="SIEM Standards" />
  <img src="https://img.shields.io/badge/Theme-Obsidian%20Slate%20%26%20Emerald-059669?style=flat-square" alt="Obsidian Slate & Emerald" />
</p>

<p>
  <a href="#-end-to-end-workflow">Workflow</a> ·
  <a href="#-system-architecture">Architecture</a> ·
  <a href="#-capabilities">Capabilities</a> ·
  <a href="#-quick-start">Quick Start</a> ·
  <a href="#-security-model">Security Model</a> ·
  <a href="#-development--quality-gates">Development</a> ·
  <a href="#-documentation">Docs</a>
</p>

</div>

---

## Why Argus?

Security teams usually juggle half a dozen disconnected dashboards. Argus brings **external attack-surface discovery**, **code security (SAST)**, **threat intelligence (TIP + MISP)**, **OCSF SIEM event correlation**, and **incident response** behind a single sign-in with **TLP 2.0 clearance enforcement** and **zero mandatory SaaS lock-in**.

| Question | How Argus answers it |
|---|---|
| **What do we expose?** | Passive recon (DNS, CT logs, RDAP, archives, Shodan InternetDB), scan diffs, monitors, lookalike domains, and authorised active scans (DAST). |
| **Is our code vulnerable?** | **Unified SAST Scan Studio** runs **Semgrep**, **Trivy**, and **SonarQube** together on `.zip` uploads, public HTTPS Git repos, or the Argus workspace itself, then deduplicates overlapping findings into one report. |
| **Is this indicator malicious?** | Collects 20+ open intel & KB feeds, scores every IP/domain/URL/hash/CVE **0–100** with full reason breakdowns, verifies against enrichment providers, and syncs bidirectionally with **MISP**. |
| **Are we seeing it in logs?** | Normalizes telemetry into **OCSF** with UTC timestamps, DLQ handling, sliding-window alert correlation, Sigma/Suricata/YARA/Wazuh detection exports, and retro-hunts. |
| **What action do we take?** | Evidence-backed **Cases** (Markdown/PDF), **dual-admin Blocklists** with safe-list checks and EDL/STIX exports, and TLP-aware alerts to Slack, Teams, Telegram, email, or webhooks. |

---

## End-to-End Workflow

```mermaid
flowchart LR
    subgraph Discover["1 · Discover (VAPT)"]
        R1["Passive Recon<br/>DNS · CT · RDAP · OSINT"]
        R2["Active Scan (DAST)<br/>Admin + Authorised Only"]
        R3["Lookalikes & Monitors<br/>Diffs & Drift Alerts"]
    end

    subgraph Code["2 · Code Security (SAST)"]
        S1["Source Selection<br/>ZIP · HTTPS Git · Argus"]
        S2["Parallel Scanners<br/>Semgrep · Trivy · SonarQube"]
        S3["Dedup Engine<br/>CVE / File+Line+CWE Merge"]
        S1 --> S2 --> S3
    end

    subgraph Intel["3 · Threat Intel (TIP)"]
        I1["20+ Feeds & KBs<br/>KEV · NVD · EPSS · ATT&CK"]
        I2["Scoring & Verify<br/>0–100 + Provider Lookups"]
        I3["MISP v3.0 Hub<br/>Pull / Push · TLP-Filtered"]
        I1 --> I2 <--> I3
    end

    subgraph Detect["4 · Detect (SIEM)"]
        D1["OCSF Ingest & Syslog<br/>DLQ + Retention TTL"]
        D2["Correlation & Rules<br/>Sliding Window · Sigma"]
        D1 --> D2
    end

    subgraph Respond["5 · Respond"]
        P1["Cases & Reports<br/>HTML / PDF / Markdown"]
        P2["Blocklist (EDL/STIX)<br/>Monitor → Dual-Admin"]
        P3["Alert Routing<br/>Slack · Teams · Webhook"]
    end

    Discover --> Intel
    Code --> Respond
    Intel --> Detect
    Detect --> Respond
    Intel --> Respond
```

---

## System Architecture

All core services run inside an **internal Docker network** (`threatlens_backend`) with read-only root filesystems, dropped Linux capabilities, non-root users, and strict SSRF guards on outbound traffic.

```mermaid
flowchart TB
    Browser["Analyst Browser<br/>React 18 · Obsidian Slate & Emerald UI"]
    Clients["Firewalls · SIEM · Scripts<br/>/api/v1 (API key) · /feeds (token) · /taxii2"]

    Browser -->|":8000 /app · Session + 2FA (TOTP)"| API
    Clients -->|":8000 · RBAC + Rate Limit"| API

    subgraph Core["Core Stack — threatlens/docker-compose.yml"]
        API["api · FastAPI (Python 3.12)<br/>REST API · Web UI · SAST Runner<br/>Semgrep · Trivy · /workspace:ro"]
        Worker["worker · arq<br/>Feed Ingestion · Scoring · Retention<br/>Scan Import · Alerts"]
        ReconX["reconx · Go 1.26<br/>Passive / Active Recon · Monitors<br/>netguard SSRF Guard"]
        DB[("PostgreSQL 16<br/>Indicators · OCSF · Cases · Audit")]
        Redis[("Redis 7 (auth)<br/>Queue · Rate Limits · Heartbeat")]
        TrivyVol[("trivycache volume<br/>Persistent Vuln DB")]

        API --> DB
        API --> Redis
        API -->|"X-Token"| ReconX
        API --- TrivyVol
        Worker --> DB
        Worker --> Redis
        Worker -->|"Import"| ReconX
    end

    subgraph Optional["Optional Overlays (separate RAM budget)"]
        Sonar["argus-sonarqube<br/>docker-compose.sonar.yml"]
        subgraph MISPStack["docker-compose.misp.yml"]
            MispNginx["misp-nginx :8080"]
            MispCore["misp-core (PHP-FPM)"]
            MispDB[("MariaDB 10.11")]
            MispRedis[("Valkey 8 (auth)")]
            MispNginx --> MispCore --> MispDB
            MispCore --> MispRedis
        end
    end

    API -->|"TL_SONAR_URL"| Sonar
    API -->|"TL_MISP_URL · SafeHttp"| MispNginx
    Worker -->|"HTTPS · SafeHttp"| ExtFeeds["External Feeds<br/>KEV · NVD · OSV · OTX · abuse.ch"]
    MispCore -.->|"egress · CIRCL OSINT"| ExtMISP["Community MISP Feeds"]
```

---

## Capabilities

Organized to mirror Argus's live sidebar navigation:

| Module | Sub-sections & Pages | Highlights |
|---|---|---|
| **Overview** | **Dashboard**, **Threat landscape**, **Assets**, **Global search** | Live KPIs, threat map of geolocated IPs, activity calendar, weekly active malware/actors/CVEs, full discovered asset inventory |
| **VAPT** | **Recon & Surface**: Passive recon, Scan history, Compare scans, Monitors, Lookalike domains<br>**SAST**: Code quality (SAST)<br>**DAST & Exposure**: Active scan (DAST), Vulnerabilities (CVE) | Passive OSINT recon, scan diffs, scheduled drift monitors, CT-log brand impersonation; **Unified SAST Scan Studio** (Semgrep + Trivy + SonarQube + dedup + JSON export); CISA KEV + EPSS patch priority |
| **Threat Intel** | **Triage & Lookup**: Verify IOC, Bulk check, Indicators<br>**Intelligence**: ATT&CK matrix, **MISP sharing**, Report assistant, Intel products | Multi-provider IOC verification, 0–100 explainable scoring, threat journey drawer, MITRE ATT&CK matrix + Navigator export, **in-app MISP v3.0 hub** (browse events, live search, TLP-filtered pull/push), AI-assisted report drafting (off by default), HTML/PDF intel briefs |
| **SIEM & Detections** | **Engineering**: Detections & hunts<br>**Monitoring**: Event stream (OCSF), Alerts | OCSF telemetry ingest & Syslog (RFC 5424/3164), DLQ inspection, sliding-window correlation, Sigma → Splunk/KQL/Elastic, Suricata, YARA, Wazuh rules, retro-hunt packs |
| **Response** | **Containment**: Cases, Blocklist | Evidence-backed investigations with Markdown/PDF export; monitor-first blocklist requiring **two admins** to enforce, with auto-expiry and asset/private-IP protection |
| **Platform** | **Data & Feeds**: Feed catalog, Integrations<br>**Administration**: Audit log, Settings | Toggle 20+ feeds or add custom JSON/CSV/text/TAXII/MISP feeds; outbound TAXII 2.1, STIX, EDL, Splunk HEC, Elastic, Sentinel, MISP, Slack/Teams/Telegram/email/webhook; RBAC, 2FA (TOTP), TLP clearances, immutable audit log |

### Spotlight: Unified SAST Scan Studio (`/app/code-quality`)

```mermaid
flowchart LR
    Src["Choose Source<br/>• Upload .zip (Zip-Slip guarded)<br/>• Public HTTPS Git (SSRF guarded)<br/>• Current Argus project (/workspace:ro)"]
    Sel["Select Scanners<br/>☑ Semgrep (--metrics=off)<br/>☑ Trivy (vuln, misconfig, secret)<br/>☑ SonarQube (vulns + bugs)"]
    Run["Parallel Run & Normalize<br/>CRITICAL · HIGH · MEDIUM · LOW · INFO"]
    Dedup["Cross-Scanner Deduplication<br/>Merge by CVE or file + line + CWE<br/>Keep highest severity + detectedBy[]"]
    Out["Unified Report<br/>Filter by severity / scanner<br/>Export JSON"]
    Src --> Sel --> Run --> Dedup --> Out
```

### Spotlight: Built-in Threat & Enrichment Sources

- **Feeds & Knowledge Bases:** URLhaus, ThreatFox, Feodo Tracker, OpenPhish, Spamhaus DROP, Tor exit nodes, AlienVault OTX, CISA KEV, NVD, EPSS, OSV, MITRE ATT&CK *(plus custom text/CSV/JSON/TAXII 2.1/MISP feeds — e.g. CIRCL OSINT Feed)*.
- **Lookup Providers:** AbuseIPDB, GreyNoise, VirusTotal, MalwareBazaar, urlscan, RDAP, RIPEstat, crt.sh, DNS.
- Sources requiring an API key cleanly report **`skipped`** until configured in `threatlens/.env`.

---

## Quick Start

> **Prerequisites:** Docker Desktop (Windows/macOS) or Docker Engine (Linux), and Git.  
> All published ports bind to **`127.0.0.1` only** — put a TLS reverse proxy in front before exposing Argus to a network.

<details open>
<summary><b>Windows (PowerShell)</b></summary>

```powershell
git clone https://github.com/chandureddy-sec/argus.git
cd argus\threatlens
.\tl up                       # generates .env with random secrets, builds & starts the core stack
.\tl user "your name" admin   # creates your admin account (prompts for password)
```

Open **`http://127.0.0.1:8000/app/`** and enable 2FA under **Settings → Two-Factor & SSO**.

Handy commands: `.\tl status` · `.\tl logs` · `.\tl down` (keeps volumes) · `.\tl up --build` · `.\tl sources`

</details>

<details>
<summary><b>Linux / macOS</b></summary>

```bash
git clone https://github.com/chandureddy-sec/argus.git
cd argus/threatlens
cp .env.example .env
# Edit .env: set POSTGRES_PASSWORD, REDIS_PASSWORD, RECONX_API_TOKEN, and TL_SECRET_KEY
docker compose up -d --build --wait
docker compose exec api threatlens users create "your name" --role admin
```

</details>

<details>
<summary><b>Optional: Self-Hosted SonarQube (Code Quality / SAST)</b></summary>

Kept separate from the core compose file so it only uses RAM when you want it (~2 GB):

```bash
docker compose -f threatlens/docker-compose.sonar.yml up -d
# Add TL_SONAR_URL=http://sonarqube:9000, TL_SONAR_PROJECT_KEY, and TL_SONAR_TOKEN to threatlens/.env
# Then recreate api:
docker compose -f threatlens/docker-compose.yml up -d --no-deps --force-recreate api
```

View results directly inside **VAPT → SAST → Code quality (SAST)**.

</details>

<details>
<summary><b>Optional: Self-Hosted MISP v3.0 (Threat Sharing Hub)</b></summary>

Kept separate from the core compose file (~0.6–1.3 GB cap). Requires `MISP_DB_PASSWORD`, `MISP_DB_ROOT_PASSWORD`, `MISP_REDIS_PASSWORD`, `MISP_ADMIN_EMAIL`, `MISP_ADMIN_PASSPHRASE`, and `MISP_ADMIN_KEY` in `threatlens/.env` (no default secrets):

```bash
docker compose -f threatlens/docker-compose.misp.yml --env-file threatlens/.env up -d --wait
# Set in threatlens/.env:
#   TL_MISP_URL=http://misp-nginx:8080
#   TL_MISP_API_KEY=<same as MISP_ADMIN_KEY or a scoped automation key>
#   TL_MISP_ALLOW_INTERNAL=true
docker compose -f threatlens/docker-compose.yml up -d --no-deps --force-recreate api
```

Open **Threat Intel → Intelligence → MISP sharing** (`/app/misp`) to browse events, search IOCs, pull published `to_ids` attributes, and push scored indicators.

</details>

---

## Configuration

| What | Location | Notes |
|---|---|---|
| Secrets & API keys | `threatlens/.env` *(never committed)* | Template: [`.env.example`](threatlens/.env.example). Fail-closed startup — no hardcoded default credentials. |
| Organisation profile | [`threatlens/config/org_profile.yaml`](threatlens/config/org_profile.yaml) | Ships blank. Add your domains, IP ranges, brands, and tech stack for brand/CVE matching. |
| Intelligence requirements | [`threatlens/config/pirs.yaml`](threatlens/config/pirs.yaml) | Priority Intelligence Requirements surfaced on Threat landscape. |
| Scoring weights | [`threatlens/config/scoring.yaml`](threatlens/config/scoring.yaml) | Transparent weights behind every 0–100 indicator score and P1–P4 patch priority. |

---

## Security Model

- **SSRF defense everywhere:** Both Python (`SafeHttp` + `threatlens.net.guard`) and Go (`internal/netguard`) block private, loopback, link-local, and cloud-metadata addresses by default; redirects are re-checked per hop. Internal LAN destinations (e.g., local MISP) require explicit opt-in and still refuse link-local/metadata.
- **TLP 2.0 clearance enforcement:** Every indicator, event, case, and lookup carries a TLP marking. Readers only see data within their clearance; `TLP:RED` never leaves the platform or gets sent to third-party APIs.
- **Safe source staging for SAST:** ZIP uploads reject Zip Slip, symlinks, `>25 MB` compressed, `>100 MB` unpacked, and `>5,000` files. Git clones allow `https://` only, validate resolved public IPs, disable hooks, and enforce `--depth 1` + timeouts. Semgrep always runs with `--metrics=off`.
- **RBAC, 2FA & Auditability:** `viewer` / `analyst` / `admin` roles, TOTP 2FA, password-bound sessions, same-origin CSRF checks on state-changing routes, and append-only audit logs (`audit_log` is never auto-purged).
- **Hardened containers:** Non-root users, `read_only: true` root filesystems, `cap_drop: [ALL]`, `no-new-privileges:true`, internal Docker networks, and persistent `trivycache` volume kept off `tmpfs`/RAM.
- **Passive-first recon & safe blocking:** Active scanning requires `admin` + explicit authorisation logged in `audit_log`. Blocklists start in monitor mode, require a second admin to enforce, auto-expire, and never block your own assets.

---

## Tech Stack & Repository Map

| Path | Role | Stack |
|---|---|---|
| [`web/`](web/README.md) | Unified Argus SOC UI | React 18, TypeScript 5.6, Vite 5, Tailwind CSS 3, Recharts, Lucide |
| [`threatlens/`](threatlens/README.md) | API, worker, TIP, SIEM, SAST runner, CLI | Python 3.12, FastAPI, SQLAlchemy, Alembic, arq, Pydantic, Semgrep, Trivy |
| [`cmd/`, `internal/`, `pkg/`](docs/RECONX.md) | ReconX engine & standalone CLI | Go 1.26, Cobra, `miekg/dns`, chromedp, `netguard` |
| [`deploy/`](deploy/) | ReconX container build | Multi-stage Go 1.26 Dockerfile |
| [`.github/workflows/`](.github/workflows/) | CI pipelines | `build.yml`, `threatlens.yml`, `sonar.yml` |
| [`docs/`](docs/README.md) | Audits, architecture & specs | `SPEC.md`, `CONSTRAINTS.md`, `DESIGN.md`, `AUDIT_AND_GAP_REPORT.md` |

---

## Development & Quality Gates

```bash
# ThreatLens (Python): tests, lint, format, typecheck
cd threatlens
uv sync
uv run pytest -q
uv run ruff check src tests && uv run ruff format --check src tests && uv run mypy

# ReconX (Go)
go test ./...

# Argus Web UI (React / TypeScript)
cd web
npm ci
npm run typecheck && npm run build

# Secret scanning (before every commit)
gitleaks protect --staged --no-banner --redact
```

Tests run against synthetic fixtures in `threatlens/tests/fixtures/`, never against your real `config/`.

---

## Documentation

- **Architecture & Planning:** [docs/README.md](docs/README.md) · [SPEC](docs/architecture/SPEC.md) · [CONSTRAINTS](docs/architecture/CONSTRAINTS.md) · [DESIGN](docs/architecture/DESIGN.md) · [Audit & Gap Report](docs/AUDIT_AND_GAP_REPORT.md)
- **Components:** [ReconX](docs/RECONX.md) · [ThreatLens API & CLI](threatlens/README.md) · [Web UI](web/README.md)
- **Deep Dives:** [Data Sources](threatlens/docs/SOURCES.md) · [Data Model](threatlens/docs/DATA_MODEL.md) · [Threat Model](threatlens/docs/THREAT_MODEL.md) · [Integrations](threatlens/docs/INTEGRATIONS.md) · [ADRs](threatlens/docs/adr/)

---

<div align="center">

<sub><b>Argus</b> · Private project, actively developed. All rights reserved by the author.</sub>

</div>
