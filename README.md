<div align="center">

<a href="#start-in-2-minutes">
  <img src="docs/assets/argus-hero.svg" alt="Argus — Self-hosted VAPT, SAST, Threat Intel, MISP 3.0 and OCSF SIEM platform" width="100%" />
</a>

<br />

<p>
  <img src="https://img.shields.io/badge/Python-3.12-0F1824?style=for-the-badge&logo=python&logoColor=22D3EE&labelColor=080D14" alt="Python 3.12" />
  <img src="https://img.shields.io/badge/Go-1.26-0F1824?style=for-the-badge&logo=go&logoColor=10B981&labelColor=080D14" alt="Go 1.26" />
  <img src="https://img.shields.io/badge/React-18-0F1824?style=for-the-badge&logo=react&logoColor=67E8F9&labelColor=080D14" alt="React 18" />
  <img src="https://img.shields.io/badge/PostgreSQL-16-0F1824?style=for-the-badge&logo=postgresql&logoColor=60A5FA&labelColor=080D14" alt="PostgreSQL 16" />
  <img src="https://img.shields.io/badge/MISP-3.0-0F1824?style=for-the-badge&color=A78BFA&labelColor=080D14" alt="MISP 3.0" />
  <img src="https://img.shields.io/badge/Docker-Hardened-0F1824?style=for-the-badge&logo=docker&logoColor=34D399&labelColor=080D14" alt="Docker Hardened" />
</p>

<p>
  <a href="#how-argus-works"><strong>Workflow</strong></a> &nbsp;·&nbsp;
  <a href="#what-you-get"><strong>Capabilities</strong></a> &nbsp;·&nbsp;
  <a href="#architecture"><strong>Architecture</strong></a> &nbsp;·&nbsp;
  <a href="#start-in-2-minutes"><strong>Quick Start</strong></a> &nbsp;·&nbsp;
  <a href="#security-by-default"><strong>Security Model</strong></a> &nbsp;·&nbsp;
  <a href="#documentation"><strong>Docs</strong></a>
</p>

</div>

---

## How Argus works

<img src="docs/assets/argus-workflow.svg" alt="Argus 5-step workflow: Discover, Scan code, Enrich and share, Detect, Respond" width="100%" />

---

## What you get

<table>
  <tr>
    <td width="50%" valign="top">
      <h3>🟢 Attack surface (VAPT)</h3>
      Map domains, IPs, services, and lookalike domains passively using OSINT, track drift with scheduled monitors, and run authorised active scans only with explicit admin approval.
    </td>
    <td width="50%" valign="top">
      <h3>🔵 Unified SAST studio</h3>
      Run <b>Semgrep</b>, <b>Trivy</b>, and <b>SonarQube</b> together on a <code>.zip</code>, HTTPS Git repo, or Argus itself — with deduplication, <b>persistent scan history</b>, <b>baseline diff</b>, <b>SARIF 2.1.0 export</b>, and <b>CycloneDX SBOM</b>.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>🟣 Threat intel &amp; MISP v3.0</h3>
      Ingest 20+ feeds (CISA KEV, NVD, OSV, ATT&amp;CK, abuse.ch, OTX), score IOCs <b>0–100</b> with explainable reasons, and browse/pull/push directly with <b>MISP</b> and <b>TAXII 2.1</b>.
    </td>
    <td width="50%" valign="top">
      <h3>🟡 SIEM &amp; detections</h3>
      Normalize logs to <b>OCSF</b> with Syslog and DLQ support, run sliding-window alert correlation, and generate Sigma, Suricata, YARA, and Wazuh rules straight from your intel.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>🔴 Response &amp; blocklists</h3>
      Build evidence-backed cases (HTML, PDF, Markdown), route TLP-aware alerts to Slack/Teams/Telegram/email, and publish dual-admin firewall blocklists with automatic expiry.
    </td>
    <td width="50%" valign="top">
      <h3>⚡ One calm workspace</h3>
      Fast dark &amp; light Obsidian Slate &amp; Emerald UI, global search, threat map, 2FA (TOTP), role-based access, and zero mandatory SaaS lock-in.
    </td>
  </tr>
</table>

---

## Architecture

<img src="docs/assets/argus-architecture.svg" alt="Argus system architecture: core Docker stack and optional SonarQube and MISP overlays" width="100%" />

---

## Start in 2 minutes

> Binds to **`127.0.0.1` only**. Place a TLS reverse proxy in front before exposing Argus to a network.

<details open>
<summary><strong>🪟 Windows (PowerShell)</strong></summary>

```powershell
git clone https://github.com/chandureddy-sec/argus.git
cd argus\threatlens
.\tl up                       # creates .env, builds and starts Argus
.\tl user "your name" admin   # creates your admin login
```

Open **`http://127.0.0.1:8000/app/`** and enable 2FA under **Settings → Two-Factor & SSO**.

</details>

<details>
<summary><strong>🐧 Linux / macOS</strong></summary>

```bash
git clone https://github.com/chandureddy-sec/argus.git
cd argus/threatlens
cp .env.example .env
# Set POSTGRES_PASSWORD, REDIS_PASSWORD, RECONX_API_TOKEN, and TL_SECRET_KEY
docker compose up -d --build --wait
docker compose exec api threatlens users create "your name" --role admin
```

</details>

<details>
<summary><strong>➕ Optional: SonarQube &amp; self-hosted MISP v3.0</strong></summary>

Both run as isolated Compose overlays so they only consume RAM when you need them.

```bash
# SonarQube (in-app SAST code quality)
docker compose -f threatlens/docker-compose.sonar.yml up -d

# Self-hosted MISP v3.0 (requires MISP_* values in threatlens/.env)
docker compose -f threatlens/docker-compose.misp.yml --env-file threatlens/.env up -d --wait
```

Configure `TL_SONAR_*` and `TL_MISP_*` in `threatlens/.env`, then recreate `api`:

```bash
docker compose -f threatlens/docker-compose.yml up -d --no-deps --force-recreate api
```

</details>

---

## Security by default

| Control | Implementation |
|---|---|
| **SSRF protection** | Python (`SafeHttp`) and Go (`netguard`) block private, loopback, link-local, and cloud-metadata IPs |
| **TLP 2.0 everywhere** | Readers see only what their clearance permits; `TLP:RED` never leaves Argus |
| **Safe SAST staging** | ZIP uploads block Zip Slip and bombs; Git clones allow public `https://` IPs only; Semgrep runs `--metrics=off` |
| **Hardened runtime** | Non-root users, `read_only: true` containers, dropped capabilities, fail-closed secrets, dual-admin blocklists, append-only audit logs |

---

## Development

```bash
# Python API & worker          # Go ReconX engine          # React UI
cd threatlens                  go test ./...               cd web
uv run pytest -q                                           npm ci
uv run ruff check src tests                                npm run typecheck
uv run mypy                                                npm run build
```

Run `gitleaks protect --staged --no-banner --redact` before committing.

---

## Documentation

| Area | Links |
|---|---|
| **Architecture** | [Overview](docs/README.md) · [SPEC](docs/architecture/SPEC.md) · [CONSTRAINTS](docs/architecture/CONSTRAINTS.md) · [DESIGN](docs/architecture/DESIGN.md) |
| **Components** | [ReconX (Go)](docs/RECONX.md) · [ThreatLens (Python)](threatlens/README.md) · [Web UI (React)](web/README.md) |
| **Security & Data** | [Threat Model](threatlens/docs/THREAT_MODEL.md) · [Data Sources](threatlens/docs/SOURCES.md) · [Integrations](threatlens/docs/INTEGRATIONS.md) · [ADRs](threatlens/docs/adr/) |

---

<p align="center">
  <sub>Built by <a href="https://github.com/chandureddy-sec"><strong>E Chandu Reddy</strong></a> · <a href="https://chandureddy-sec.github.io">Portfolio</a> · <a href="https://www.linkedin.com/in/chandureddy-sec">LinkedIn</a></sub><br>
  <sub>Active development · All rights reserved by the author</sub>
</p>
