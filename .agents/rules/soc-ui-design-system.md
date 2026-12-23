---
trigger: glob
globs:
  - "web/**"
description: Dark-mode SOC command center design system, alert-triage density, visualization standards, and accessibility rules for the Argus React UI.
---

# SOC UI Design System & UX Rules

## Current vs Target Direction
- Current tokens live in `web/src/index.css` (`Matte Rich` dark/light CSS variables mapped in `web/tailwind.config.js`), using `Inter` + `JetBrains Mono` and `Recharts 3.10`.
- Target command-center evolution (see `docs/architecture/DESIGN.md` before migrating global tokens — do **not** break existing light/dark theme contrast without approval):
  - **Canvas:** `#080B09` (deep obsidian-slate) with restrained surface elevation (`#0F1411` cards, `#151C18` hover/head, `#1F2A24` hairline borders).
  - **Operational Accent:** `#22C55E` (used strictly for active/healthy state, primary focus, and selected triage row — never rainbow neon).
  - **Semantic Severity Tokens:** Critical `#EF4444`, High `#F97316`, Medium `#EAB308`, Low `#3B82F6`, Info `#64748B`, Benign/Clean `#22C55E`.

## Peak-Density Triage & Workflow Standards
1. **4,000-Alert Peak Density:** Virtualize or paginate large alert/indicator tables (`web/src/components/DataTable.tsx`); keep sticky headers, compact single-line rows, and `font-variant-numeric: tabular-nums` (`tnum`) on all timestamps, scores, counts, IPs, and ports.
2. **Keyboard Triage:** Support `j`/`k` row navigation, `Enter` open drawer, `Escape` close, `/` search focus, and single-key verdict/case actions with visible `:focus-visible` outlines.
3. **1-Click Evidence Pivot:** Every alert/indicator row pivots in 1 click to **Alert → Timeline/Journey → Raw Log / Enrichment Payload** (preserve `JourneyDrawer.tsx` pattern and expand it with raw payload inspection).
4. **Visualizations:** Preserve existing `Recharts` views during incremental fixes; target **Apache ECharts 6.x** for high-density time-series/heatmaps/brush-zoom and **Cytoscape.js** for interactive attack/infra graphs (replacing manual SVG layout in `InfraGraph.tsx` when scaling beyond small graphs).
5. **Security & Performance in UI:** Never inject untrusted log/IOC strings with `dangerouslySetInnerHTML`; keep CSP `script-src 'self'` compatible (self-hosted fonts/assets, no external CDNs); keep initial bundle lean with route-level `React.lazy`.
6. **Accessibility:** Maintain WCAG AA contrast (≥ 4.5:1 text, ≥ 3:1 controls/chart marks), never convey severity by color alone (pair icon/text badge), and respect `prefers-reduced-motion: reduce`.
