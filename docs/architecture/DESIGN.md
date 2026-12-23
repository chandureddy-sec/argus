# Argus — SOC UI Design System & Evidence Flow

Compares the **current** implemented UI (`web/src/index.css`, `Matte Rich`) against the **target** dark-mode SOC command center. Do **not** swap global theme tokens in app code until Phase 4 approval — keep the working light/dark theme intact during Phase 0–3.

---

## 1. Color Tokens: Current vs Target

| Role | Current (`Matte Rich` dark, `web/src/index.css`) | Target (`SOC Command Center`) | Usage Rule |
|---|---|---|---|
| **Canvas (`--bg`)** | `#1B1E26` (navy-charcoal) | `#080B09` (obsidian) | App shell background; reduces eye fatigue on 24/7 SOC displays |
| **Card / Surface (`--card`)** | `#252A34` | `#0F1411` | Primary panels, triage table, drawer |
| **Elevated / Head (`--card-2`)** | `#2D333E` | `#151C18` | Sticky table headers, popovers, inputs |
| **Hairline Border (`--line`)** | `#363C48` | `#1F2A24` | Subtle separation; avoid heavy drop shadows |
| **Primary Ink (`--ink`)** | `#ECE7DC` | `#E6EFE9` | Primary readable text (contrast ≥ 13:1 on `#080B09`) |
| **Muted Ink (`--ink-muted`)** | `#C2BEB3` | `#94A39A` | Labels, metadata, timestamps (contrast ≥ 6.5:1) |
| **Operational Accent (`--accent`)** | `#8F9A5B` (muted olive) | `#22C55E` (emerald green) | Restrained use: active nav, healthy feed, focus ring, primary action |
| **Selected Row Tint** | `rgb(143 154 91 / 0.14)` | `rgba(34, 197, 94, 0.10)` | Highlight active triage row + `2px` left bar |

### Semantic Severity Scale (Target)

Never rely on color alone — always pair with a short uppercase text badge + icon:

| Level | Hex | Background Tint | Label |
|---|---|---|---|
| **Critical** | `#EF4444` | `rgba(239, 68, 68, 0.14)` | `CRIT` |
| **High** | `#F97316` | `rgba(249, 115, 22, 0.14)` | `HIGH` |
| **Medium** | `#EAB308` | `rgba(234, 179, 8, 0.14)` | `MED` |
| **Low** | `#3B82F6` | `rgba(59, 130, 246, 0.14)` | `LOW` |
| **Info** | `#64748B` | `rgba(100, 116, 139, 0.16)` | `INFO` |
| **Benign / Clean** | `#22C55E` | `rgba(34, 197, 94, 0.14)` | `OK` |

---

## 2. Typography

- **UI Sans:** `Inter` (self-hosted `/app/fonts/inter-latin.woff2` — CSP `font-src 'self'` compliant).
- **Mono / Telemetry:** `JetBrains Mono` (self-hosted `/app/fonts/jetbrains-mono-latin.woff2`) for IOCs, hashes, IPs, ports, Sigma/KQL/SPL queries, raw JSON payloads, and CVE IDs.
- **Numeric Alignment:** `font-variant-numeric: tabular-nums` (`font-feature-settings: "tnum"`) mandatory on all scores, counts, latencies, ports, and UTC timestamps.
- **Scale:** Compact triage rows (`13px` primary, `12px` mono/secondary, `11px` uppercase tracked labels with ≥ 4.5:1 contrast).

---

## 3. Peak-Density Alert Triage & 1-Click Evidence Flow

```text
[ Filter Bar: Severity | Status | TLP | Source | Time Range | / Search ]
          │
          ▼
[ Virtualized Table (4,000+ rows, sticky header, compact 32px–36px row) ]
   j / k move  ·  Enter open drawer  ·  c create case  ·  v verdict  ·  b monitor-block
          │
          ▼  (1 click or Enter — no full page reload)
[ Slide-Over Evidence Drawer (JourneyDrawer.tsx) ]
   Tab 1: Overview & Score Breakdown (0–100 factors, TLP, ATT&CK badges)
   Tab 2: Timeline / Journey (feed → enrich → rule → alert → case/block)
   Tab 3: Raw Event / Payload (syntax-safe monospace JSON, copy, SHA-256 ref)
   Tab 4: Pivots (related actors, malware, assets, lookalikes, Sigma/KQL query)
```

---

## 4. Visualization Strategy

- **Current:** `Recharts 3.10` (`AreaChartCard`, `BarChartCard`, `DonutCard`, `CalendarCard`), custom SVG (`ThreatMap`, `InfraGraph`).
- **Target Upgrade (Phase 4):**
  - **Apache ECharts 6.x** for high-density event-rate timelines, ATT&CK coverage heatmaps, and brush-to-zoom time filtering.
  - **Cytoscape.js** for interactive attack-surface / IOC relationship graphs with pan/zoom, clustering, and node filtering.
- **Accessibility:** Keyboard navigable controls, `:focus-visible` `2px solid #22C55E` rings, WCAG AA contrast (≥ 4.5:1 text / ≥ 3:1 marks), and `@media (prefers-reduced-motion: reduce)` disabling non-essential transitions and skeleton pulses.
- **Security:** Never render untrusted logs, hostnames, or IOC strings via `dangerouslySetInnerHTML`; keep all assets self-hosted under CSP `script-src 'self'`.
