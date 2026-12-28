import {
  CheckSquare,
  Download,
  FileArchive,
  FileCode2,
  GitBranch,
  GitCompare,
  History,
  Layers,
  Loader2,
  Package,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  Square,
  Star,
  Trash2,
} from "lucide-react";
import { useRef, useState } from "react";
import { Empty, Failed, Skeleton } from "../components/states";
import { Card, CardHead } from "../components/ui";
import { get, useApi, type Me } from "../lib/api";
import { ago, dateTime } from "../lib/format";
import { usePage } from "../lib/page";

interface GateCond {
  metric: string;
  status: string;
  actual: string;
  threshold: string;
}

interface SonarMetrics {
  bugs: number | null;
  vulnerabilities: number | null;
  securityHotspots: number | null;
  codeSmells: number | null;
  coverage: number | null;
  duplicatedLinesDensity: number | null;
  reliabilityRating: string | null;
  securityRating: string | null;
  maintainabilityRating: string | null;
  ncloc: number | null;
}

interface SonarIssue {
  key: string;
  severity: string;
  type: string;
  rule: string;
  message: string;
  file: string;
  line: number | null;
  effort: string;
}

interface SonarSummary {
  configured: boolean;
  reachable: boolean;
  projectKey: string | null;
  qualityGate: { status: string | null; conditions: GateCond[] } | null;
  metrics: SonarMetrics | null;
  issues: SonarIssue[];
  issuesTotal?: number;
  error: string | null;
}

interface UnifiedFinding {
  id: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  category: string;
  title: string;
  message: string;
  file: string;
  line: number | null;
  cwe: string;
  cve: string;
  package: string;
  installedVersion: string;
  fixedVersion: string;
  detectedBy: string[];
  rules: string[];
  mergedCount: number;
}

interface ScannerRun {
  name: string;
  status: "ok" | "skipped" | "failed";
  rawCount: number;
  durationMs: number;
  error: string | null;
  detail: string | null;
}

interface DiffSummary {
  baselineId: number;
  newCount: number;
  resolvedCount: number;
  unchangedCount: number;
  newBySeverity: Record<string, number>;
  newIds: string[];
}

interface SastScanMeta {
  id: number;
  createdAt: string;
  actor: string;
  source: string;
  sourceKind: string;
  selectedScanners: string[];
  scanners: ScannerRun[];
  summary: {
    rawTotal: number;
    uniqueTotal: number;
    duplicatesRemoved: number;
    bySeverity: Record<string, number>;
  };
  hasSbom: boolean;
  sbomComponents: number;
  isBaseline: boolean;
  note: string;
}

interface UnifiedReport extends SastScanMeta {
  sbomNote?: string | null;
  baselineId?: number | null;
  diff?: DiffSummary | null;
  findings: UnifiedFinding[];
}

interface DiffDetail {
  scanId: number;
  baseline: SastScanMeta;
  newCount: number;
  resolvedCount: number;
  unchangedCount: number;
  newBySeverity: Record<string, number>;
  new: UnifiedFinding[];
  resolved: UnifiedFinding[];
}

const SEV_STYLE: Record<string, string> = {
  BLOCKER: "bg-down/20 text-down ring-down/40",
  CRITICAL: "bg-down/20 text-down ring-down/40",
  HIGH: "bg-down/12 text-down ring-down/25",
  MAJOR: "bg-warn/15 text-warn ring-warn/30",
  MEDIUM: "bg-warn/15 text-warn ring-warn/30",
  MINOR: "bg-info/12 text-info-soft ring-info/25",
  LOW: "bg-info/12 text-info-soft ring-info/25",
  INFO: "bg-chip text-chip-ink ring-line",
};

const SCANNER_META = [
  { id: "semgrep", label: "Semgrep", desc: "SAST & secrets (p/python, p/golang, p/typescript, p/secrets · metrics off)" },
  { id: "trivy", label: "Trivy", desc: "SCA CVEs, misconfigurations, secrets & CycloneDX SBOM" },
  { id: "sonarqube", label: "SonarQube", desc: "Configured project Quality Gate, vulnerabilities & bugs" },
] as const;

const RATING_STYLE: Record<string, string> = {
  A: "text-up",
  B: "text-up",
  C: "text-warn",
  D: "text-down",
  E: "text-down",
};

function MetricTile({ label, value, sub, tone }: { label: string; value: string; sub?: string; tone?: string }) {
  return (
    <div className="rounded-ctl border border-line bg-card-2/50 p-4">
      <p className="text-[11.5px] font-semibold uppercase tracking-wide text-ink-muted">{label}</p>
      <p className={`mt-1 text-2xl font-bold tabular-nums ${tone ?? "text-ink"}`}>{value}</p>
      {sub && <p className="mt-0.5 text-[12px] text-ink-faint">{sub}</p>}
    </div>
  );
}

export default function CodeQuality({ me }: { me?: Me }) {
  usePage("VAPT", "SAST", "Code quality");
  const { data, error, loading, reload } = useApi<SonarSummary>("sonar/summary");
  const history = useApi<{ items: SastScanMeta[] }>("sast/scans", { limit: 30 });
  const canEdit = me?.role === "admin" || me?.role === "analyst";
  const isAdmin = me?.role === "admin";

  const [view, setView] = useState<"scan" | "history" | "sonar">("scan");
  const [sourceKind, setSourceKind] = useState<"zip" | "git" | "current">("zip");
  const [zipFile, setZipFile] = useState<File | null>(null);
  const [gitUrl, setGitUrl] = useState("");
  const [note, setNote] = useState("");
  const [includeSbom, setIncludeSbom] = useState(true);
  const [scanners, setScanners] = useState<string[]>(["semgrep", "trivy", "sonarqube"]);
  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState<string>();
  const [notice, setNotice] = useState<string>();
  const [report, setReport] = useState<UnifiedReport | null>(null);
  const [diffView, setDiffView] = useState<DiffDetail | null>(null);
  const [sevFilter, setSevFilter] = useState("ALL");
  const [scannerFilter, setScannerFilter] = useState("ALL");
  const [newOnly, setNewOnly] = useState(false);
  const [expanded, setExpanded] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  const toggleScanner = (id: string) =>
    setScanners((cur) => (cur.includes(id) ? cur.filter((x) => x !== id) : [...cur, id]));

  const runSast = async () => {
    setScanError(undefined);
    setNotice(undefined);
    if (!scanners.length) {
      setScanError("Select at least one scanner (Semgrep, Trivy, or SonarQube).");
      return;
    }
    if (sourceKind === "zip" && !zipFile) {
      setScanError("Choose a .zip source archive from your device first.");
      return;
    }
    if (sourceKind === "git" && !gitUrl.trim()) {
      setScanError("Enter an https:// public Git repository URL.");
      return;
    }

    const fd = new FormData();
    fd.append("source_kind", sourceKind);
    fd.append("scanners", scanners.join(","));
    fd.append("include_sbom", includeSbom ? "true" : "false");
    if (note.trim()) fd.append("note", note.trim());
    if (sourceKind === "zip" && zipFile) fd.append("file", zipFile);
    if (sourceKind === "git") fd.append("git_url", gitUrl.trim());

    setScanning(true);
    try {
      const r = await fetch("/app/api/sast/scan", {
        method: "POST",
        credentials: "same-origin",
        body: fd,
      });
      if (!r.ok) {
        let msg = `${r.status} ${r.statusText}`;
        try {
          const j = (await r.json()) as { detail?: string };
          if (j.detail) msg = j.detail;
        } catch {
          /* keep status message */
        }
        throw new Error(msg);
      }
      const out = (await r.json()) as UnifiedReport;
      setReport(out);
      setSevFilter("ALL");
      setScannerFilter("ALL");
      setNewOnly(false);
      setExpanded(null);
      history.reload();
    } catch (e) {
      setScanError(e instanceof Error ? e.message : "SAST scan failed");
    } finally {
      setScanning(false);
    }
  };

  const openSaved = async (id: number) => {
    setScanError(undefined);
    try {
      const r = await get<UnifiedReport>(`sast/scans/${id}`);
      setReport(r);
      setSevFilter("ALL");
      setScannerFilter("ALL");
      setNewOnly(false);
      setExpanded(null);
      setView("scan");
    } catch (e) {
      setScanError(e instanceof Error ? e.message : "Failed to load saved scan");
    }
  };

  const markBaseline = async (id: number) => {
    setNotice(undefined);
    setScanError(undefined);
    try {
      const r = await fetch(`/app/api/sast/scans/${id}/baseline`, {
        method: "POST",
        credentials: "same-origin",
      });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      if (report?.id === id) setReport({ ...report, isBaseline: true });
      setNotice(`Scan #${id} is now the active baseline for its source.`);
      history.reload();
    } catch (e) {
      setScanError(e instanceof Error ? e.message : "Failed to set baseline");
    }
  };

  const openDiff = async (id: number) => {
    setScanError(undefined);
    try {
      const d = await get<DiffDetail>(`sast/scans/${id}/diff`);
      setDiffView(d);
    } catch (e) {
      setScanError(e instanceof Error ? e.message : "No baseline available for diff");
    }
  };

  const removeScan = async (id: number) => {
    if (!window.confirm(`Delete saved SAST scan #${id}?`)) return;
    setScanError(undefined);
    try {
      const r = await fetch(`/app/api/sast/scans/${id}`, {
        method: "DELETE",
        credentials: "same-origin",
      });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      if (report?.id === id) setReport(null);
      if (diffView?.scanId === id || diffView?.baseline.id === id) setDiffView(null);
      history.reload();
    } catch (e) {
      setScanError(e instanceof Error ? e.message : "Failed to delete scan");
    }
  };

  const downloadReport = () => {
    if (!report) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `argus-sast-${report.id ?? new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const newIdSet = new Set(report?.diff?.newIds ?? []);
  const filteredFindings = (report?.findings ?? []).filter((f) => {
    if (sevFilter !== "ALL" && f.severity !== sevFilter) return false;
    if (scannerFilter !== "ALL" && !f.detectedBy.includes(scannerFilter)) return false;
    if (newOnly && report?.diff && !newIdSet.has(f.id)) return false;
    return true;
  });

  const gateStatus = data?.qualityGate?.status;
  const GateIcon = gateStatus === "OK" ? ShieldCheck : gateStatus === "ERROR" ? ShieldX : ShieldAlert;
  const gateTone =
    gateStatus === "OK"
      ? "bg-up/12 text-up ring-up/25"
      : gateStatus === "ERROR"
        ? "bg-down/12 text-down ring-down/25"
        : "bg-chip text-chip-ink ring-line";
  const sonarIssues = (data?.issues ?? []).filter((it) => sevFilter === "ALL" || it.severity === sevFilter);

  return (
    <div className="mx-auto max-w-7xl space-y-6 p-5 sm:p-6">
      <Card>
        <CardHead
          title="SAST Scan Studio"
          sub="Run Semgrep, Trivy, and SonarQube together with history, baseline diffs, SARIF 2.1.0, and CycloneDX SBOMs"
        >
          <div className="flex flex-wrap gap-1.5">
            {(
              [
                ["scan", "Unified SAST scan"],
                ["history", "History & baselines"],
                ["sonar", "SonarQube overview"],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                onClick={() => setView(id)}
                className={`rounded-ctl px-3 py-1.5 text-[13px] font-medium transition-colors ${
                  view === id ? "bg-tint text-accent-soft ring-1 ring-accent/30" : "text-ink-muted hover:bg-card-2 hover:text-ink"
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </CardHead>

        {notice && (
          <div className="mb-4 rounded-ctl border border-up/30 bg-up/10 px-3.5 py-2 text-[13px] text-up">
            {notice}
          </div>
        )}
        {scanError && (
          <div className="mb-4 rounded-ctl border border-down/30 bg-down/10 px-3.5 py-2.5 text-[13px] text-down">
            {scanError}
          </div>
        )}

        {view === "scan" && (
          <div className="space-y-5">
            <div>
              <p className="mb-2 text-[11.5px] font-bold uppercase tracking-[0.06em] text-ink">
                1. Source code target
              </p>
              <div className="flex flex-wrap gap-2">
                {(
                  [
                    ["zip", "Upload from device (.zip)", FileArchive],
                    ["git", "Git repository (HTTPS)", GitBranch],
                    ["current", "Current Argus project", Layers],
                  ] as const
                ).map(([id, label, Icon]) => (
                  <button
                    key={id}
                    type="button"
                    onClick={() => setSourceKind(id)}
                    className={`inline-flex items-center gap-2 rounded-ctl border px-3.5 py-2 text-[13px] font-medium transition-colors ${
                      sourceKind === id
                        ? "border-accent/50 bg-tint text-ink"
                        : "border-line bg-card-2/40 text-ink-muted hover:border-ctl-line hover:text-ink"
                    }`}
                  >
                    <Icon className="h-4 w-4" />
                    {label}
                  </button>
                ))}
              </div>

              <div className="mt-3 rounded-ctl border border-line bg-card-2/40 p-4">
                {sourceKind === "zip" && (
                  <div className="flex flex-wrap items-center gap-3">
                    <input
                      ref={fileRef}
                      type="file"
                      accept=".zip,application/zip"
                      className="hidden"
                      onChange={(e) => setZipFile(e.target.files?.[0] ?? null)}
                    />
                    <button
                      type="button"
                      className="btn-ghost h-9 text-[13px]"
                      onClick={() => fileRef.current?.click()}
                    >
                      <FileArchive className="h-4 w-4" />
                      {zipFile ? "Change ZIP file" : "Select .zip file"}
                    </button>
                    <span className="text-[13px] text-ink-muted">
                      {zipFile
                        ? `${zipFile.name} (${(zipFile.size / 1024).toFixed(0)} KB)`
                        : "Max 25 MB compressed · Zip Slip, symlinks, and zip bombs blocked"}
                    </span>
                  </div>
                )}

                {sourceKind === "git" && (
                  <div className="space-y-1.5">
                    <input
                      type="url"
                      value={gitUrl}
                      onChange={(e) => setGitUrl(e.target.value)}
                      placeholder="https://github.com/org/repo.git"
                      className="ctl w-full font-mono text-[13px]"
                    />
                    <p className="text-[12px] text-ink-faint">
                      Public <code className="font-mono">https://</code> repositories only — shallow clone, hooks disabled, private IPs blocked.
                    </p>
                  </div>
                )}

                {sourceKind === "current" && (
                  <p className="text-[13px] text-ink-muted">
                    Runs Semgrep &amp; Trivy live against the mounted Argus workspace and pulls the latest results from your connected SonarQube project (
                    <code className="font-mono text-ink">{data?.projectKey ?? "unconfigured"}</code>).
                  </p>
                )}
              </div>
            </div>

            <div>
              <p className="mb-2 text-[11.5px] font-bold uppercase tracking-[0.06em] text-ink">
                2. Select scanners to run
              </p>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                {SCANNER_META.map((sc) => {
                  const active = scanners.includes(sc.id);
                  const CheckIcon = active ? CheckSquare : Square;
                  return (
                    <button
                      key={sc.id}
                      type="button"
                      onClick={() => toggleScanner(sc.id)}
                      className={`flex items-start gap-3 rounded-ctl border p-3.5 text-left transition-colors ${
                        active
                          ? "border-accent/50 bg-tint text-ink"
                          : "border-line bg-card-2/40 text-ink-muted hover:border-ctl-line hover:text-ink"
                      }`}
                    >
                      <CheckIcon className={`mt-0.5 h-4 w-4 shrink-0 ${active ? "text-accent-soft" : "text-ink-faint"}`} />
                      <span>
                        <span className="block text-[13.5px] font-semibold text-ink">{sc.label}</span>
                        <span className="mt-0.5 block text-[12px] text-ink-muted">{sc.desc}</span>
                      </span>
                    </button>
                  );
                })}
              </div>

              <div className="mt-3 flex flex-wrap items-center gap-4">
                <label className="inline-flex cursor-pointer items-center gap-2 text-[13px] text-ink-muted">
                  <input
                    type="checkbox"
                    checked={includeSbom}
                    onChange={(e) => setIncludeSbom(e.target.checked)}
                    disabled={!scanners.includes("trivy")}
                  />
                  Generate CycloneDX SBOM (via Trivy)
                </label>
                <input
                  value={note}
                  onChange={(e) => setNote(e.target.value)}
                  maxLength={300}
                  placeholder="Optional label / release note…"
                  className="ctl h-9 w-72 text-[13px]"
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2.5">
              <button
                type="button"
                className="btn-primary h-10 gap-2 px-5"
                onClick={() => void runSast()}
                disabled={scanning || !scanners.length}
              >
                {scanning ? <Loader2 className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />}
                {scanning ? "Running scans & deduplicating…" : `Run ${scanners.length} selected scan${scanners.length === 1 ? "" : "s"}`}
              </button>
              {report && (
                <>
                  <button type="button" className="btn-ghost h-10 gap-1.5" onClick={downloadReport}>
                    <Download className="h-4 w-4" />
                    JSON
                  </button>
                  {report.id != null && (
                    <a
                      href={`/app/api/sast/scans/${report.id}/sarif`}
                      className="btn-ghost inline-flex h-10 items-center gap-1.5"
                    >
                      <FileCode2 className="h-4 w-4" />
                      SARIF 2.1.0
                    </a>
                  )}
                  {report.id != null && report.hasSbom && (
                    <a
                      href={`/app/api/sast/scans/${report.id}/sbom`}
                      className="btn-ghost inline-flex h-10 items-center gap-1.5"
                    >
                      <Package className="h-4 w-4" />
                      SBOM ({report.sbomComponents})
                    </a>
                  )}
                  {canEdit && report.id != null && !report.isBaseline && (
                    <button type="button" className="btn-ghost h-10 gap-1.5" onClick={() => void markBaseline(report.id)}>
                      <Star className="h-4 w-4" />
                      Set as baseline
                    </button>
                  )}
                </>
              )}
            </div>
          </div>
        )}

        {view === "history" && (
          <div className="space-y-4">
            <div className="flex items-center justify-between">
              <p className="flex items-center gap-2 text-[13px] text-ink-muted">
                <History className="h-4 w-4 text-accent" />
                Saved scans persisted in Postgres with baseline comparison, SARIF 2.1.0, and CycloneDX SBOM downloads.
              </p>
              <button type="button" className="btn-ghost h-8 gap-1.5 text-[13px]" onClick={history.reload}>
                <RefreshCw className="h-3.5 w-3.5" />
                Refresh
              </button>
            </div>
            {history.error && !history.data && <Failed error={history.error} onRetry={history.reload} />}
            {!history.data && !history.error && <Skeleton className="h-28 w-full" />}
            {history.data && !history.data.items.length && (
              <Empty>No saved SAST scans yet. Run a scan from the Unified SAST scan tab.</Empty>
            )}
            {history.data && history.data.items.length > 0 && (
              <div className="overflow-x-auto rounded-ctl border border-line">
                <table className="w-full min-w-[820px] text-left text-[13px]">
                  <thead className="border-b border-line bg-card-2/50 text-[11.5px] uppercase tracking-wide text-ink-muted">
                    <tr>
                      <th className="py-2.5 pl-4">Scan</th>
                      <th className="py-2.5">Source</th>
                      <th className="py-2.5">Scanners</th>
                      <th className="py-2.5">Unique / Crit / High</th>
                      <th className="py-2.5">SBOM</th>
                      <th className="py-2.5 pr-4 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line/60">
                    {history.data.items.map((row) => (
                      <tr key={row.id} className="hover:bg-row-hover">
                        <td className="py-2.5 pl-4">
                          <div className="flex items-center gap-2">
                            <span className="font-mono font-semibold text-ink">#{row.id}</span>
                            {row.isBaseline && (
                              <span className="rounded-full bg-accent/15 px-2 py-0.5 text-[10.5px] font-semibold text-accent-soft ring-1 ring-accent/30">
                                Baseline
                              </span>
                            )}
                          </div>
                          <p className="text-[11.5px] text-ink-faint" title={dateTime(row.createdAt)}>
                            {ago(row.createdAt)} · {row.actor}
                          </p>
                        </td>
                        <td className="py-2.5 pr-3">
                          <p className="max-w-[260px] truncate font-mono text-[12px] text-ink">{row.source}</p>
                          {row.note && <p className="text-[11.5px] text-ink-faint">{row.note}</p>}
                        </td>
                        <td className="py-2.5 text-[12px] capitalize text-ink-muted">
                          {row.selectedScanners.join(", ")}
                        </td>
                        <td className="py-2.5 tabular-nums text-ink-muted">
                          <span className="font-semibold text-ink">{row.summary.uniqueTotal ?? 0}</span>
                          {" · "}
                          <span className="text-down">{row.summary.bySeverity?.CRITICAL ?? 0}C</span>
                          {" / "}
                          <span className="text-warn">{row.summary.bySeverity?.HIGH ?? 0}H</span>
                        </td>
                        <td className="py-2.5 tabular-nums text-[12px] text-ink-muted">
                          {row.hasSbom ? `${row.sbomComponents} pkgs` : "–"}
                        </td>
                        <td className="py-2.5 pr-4">
                          <div className="flex justify-end gap-1">
                            <button type="button" className="btn-ghost h-7 px-2 text-[12px]" onClick={() => void openSaved(row.id)}>
                              Open
                            </button>
                            <button type="button" className="btn-ghost h-7 px-2 text-[12px]" onClick={() => void openDiff(row.id)} title="Diff vs baseline">
                              <GitCompare className="h-3.5 w-3.5" />
                            </button>
                            {canEdit && !row.isBaseline && (
                              <button type="button" className="btn-ghost h-7 px-2 text-[12px]" onClick={() => void markBaseline(row.id)} title="Set as baseline">
                                <Star className="h-3.5 w-3.5" />
                              </button>
                            )}
                            <a href={`/app/api/sast/scans/${row.id}/sarif`} className="btn-ghost inline-flex h-7 items-center px-2 text-[12px]" title="Download SARIF 2.1.0">
                              <FileCode2 className="h-3.5 w-3.5" />
                            </a>
                            {row.hasSbom && (
                              <a href={`/app/api/sast/scans/${row.id}/sbom`} className="btn-ghost inline-flex h-7 items-center px-2 text-[12px]" title="Download CycloneDX SBOM">
                                <Package className="h-3.5 w-3.5" />
                              </a>
                            )}
                            {isAdmin && (
                              <button type="button" className="btn-ghost h-7 px-2 text-down hover:bg-down/10" onClick={() => void removeScan(row.id)} title="Delete scan">
                                <Trash2 className="h-3.5 w-3.5" />
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {diffView && (
              <div className="rounded-ctl border border-line bg-card-2/40 p-4">
                <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                  <p className="text-[13.5px] font-semibold text-ink">
                    Diff: scan #{diffView.scanId} vs baseline #{diffView.baseline.id} —{" "}
                    <span className="text-down">+{diffView.newCount} new</span> ·{" "}
                    <span className="text-up">−{diffView.resolvedCount} resolved</span> ·{" "}
                    <span className="text-ink-muted">{diffView.unchangedCount} unchanged</span>
                  </p>
                  <button type="button" className="btn-ghost h-7 px-2 text-[12px]" onClick={() => setDiffView(null)}>
                    Close
                  </button>
                </div>
                <div className="grid gap-4 md:grid-cols-2">
                  <div>
                    <p className="mb-1.5 text-[11.5px] font-bold uppercase tracking-wide text-down">New findings ({diffView.newCount})</p>
                    {!diffView.new.length ? (
                      <p className="text-[12.5px] text-ink-faint">No new regressions introduced.</p>
                    ) : (
                      <ul className="space-y-1.5 text-[12.5px]">
                        {diffView.new.map((f) => (
                          <li key={f.id} className="rounded border border-down/25 bg-down/5 px-2.5 py-1.5">
                            <span className="font-semibold text-ink">{f.severity}</span> · {f.title}{" "}
                            <span className="font-mono text-[11px] text-ink-muted">({f.file}{f.line ? `:${f.line}` : ""})</span>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                  <div>
                    <p className="mb-1.5 text-[11.5px] font-bold uppercase tracking-wide text-up">Resolved ({diffView.resolvedCount})</p>
                    {!diffView.resolved.length ? (
                      <p className="text-[12.5px] text-ink-faint">No baseline findings resolved yet.</p>
                    ) : (
                      <ul className="space-y-1.5 text-[12.5px]">
                        {diffView.resolved.map((f) => (
                          <li key={f.id} className="rounded border border-up/25 bg-up/5 px-2.5 py-1.5">
                            <span className="font-semibold text-ink">{f.severity}</span> · {f.title}{" "}
                            <span className="font-mono text-[11px] text-ink-muted">({f.file}{f.line ? `:${f.line}` : ""})</span>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                </div>
              </div>
            )}
          </div>
        )}

        {view === "sonar" && (
          <div className="space-y-4">
            <div className="flex justify-end">
              <button type="button" className="btn-ghost h-8 gap-1.5 text-[13px]" onClick={reload} disabled={loading}>
                <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
                Refresh
              </button>
            </div>
            {error && !data && <Failed error={error} onRetry={reload} />}
            {!data && !error && <Skeleton className="h-28 w-full" />}
            {data && !data.configured && (
              <div className="rounded-ctl border border-line bg-card-2/50 p-4 text-[13.5px] text-ink-muted">
                Configure <code className="font-mono text-ink">TL_SONAR_URL</code>, <code className="font-mono text-ink">TL_SONAR_TOKEN</code>, and{" "}
                <code className="font-mono text-ink">TL_SONAR_PROJECT_KEY</code> in <code className="font-mono text-ink">threatlens/.env</code>.
              </div>
            )}
            {data && data.configured && !data.reachable && (
              <div className="rounded-ctl border border-down/30 bg-down/10 p-4 text-[13.5px] text-down">
                {data.error ?? "Unable to reach SonarQube."}
              </div>
            )}
            {data && data.configured && data.reachable && data.metrics && (
              <div className="space-y-5">
                <div className="flex flex-wrap items-center gap-3">
                  <span className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-[13px] font-semibold ring-1 ${gateTone}`}>
                    <GateIcon className="h-4 w-4" />
                    Quality Gate: {gateStatus ?? "UNKNOWN"}
                  </span>
                  {data.metrics.ncloc !== null && (
                    <span className="text-[13px] text-ink-muted tabular-nums">
                      {data.metrics.ncloc.toLocaleString()} lines of code
                    </span>
                  )}
                  {typeof data.issuesTotal === "number" && (
                    <span className="text-[13px] text-ink-muted tabular-nums">
                      {data.issuesTotal.toLocaleString()} open issues
                    </span>
                  )}
                </div>

                <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
                  <MetricTile label="Vulnerabilities" value={String(data.metrics.vulnerabilities ?? "–")} sub={data.metrics.securityRating ? `Security ${data.metrics.securityRating}` : undefined} tone={RATING_STYLE[data.metrics.securityRating ?? ""]} />
                  <MetricTile label="Hotspots" value={String(data.metrics.securityHotspots ?? "–")} />
                  <MetricTile label="Bugs" value={String(data.metrics.bugs ?? "–")} sub={data.metrics.reliabilityRating ? `Reliability ${data.metrics.reliabilityRating}` : undefined} tone={RATING_STYLE[data.metrics.reliabilityRating ?? ""]} />
                  <MetricTile label="Code smells" value={String(data.metrics.codeSmells ?? "–")} sub={data.metrics.maintainabilityRating ? `Maintain. ${data.metrics.maintainabilityRating}` : undefined} tone={RATING_STYLE[data.metrics.maintainabilityRating ?? ""]} />
                  <MetricTile label="Coverage" value={data.metrics.coverage !== null ? `${data.metrics.coverage.toFixed(1)}%` : "–"} />
                  <MetricTile label="Duplication" value={data.metrics.duplicatedLinesDensity !== null ? `${data.metrics.duplicatedLinesDensity.toFixed(1)}%` : "–"} />
                </div>
              </div>
            )}
          </div>
        )}
      </Card>

      {view === "scan" && report && (
        <>
          <Card>
            <CardHead
              title={`Final deduplicated SAST report${report.id ? ` (#${report.id})` : ""}`}
              sub={`Source: ${report.source} · ${report.summary.rawTotal} raw finding(s) merged into ${report.summary.uniqueTotal} unique (${report.summary.duplicatesRemoved} duplicate(s) removed)${report.isBaseline ? " · Active baseline" : ""}`}
            />
            {report.diff && (
              <div className="mb-4 flex flex-wrap items-center justify-between gap-2 rounded-ctl border border-line bg-card-2/50 px-3.5 py-2 text-[13px]">
                <span>
                  Compared to baseline <b>#{report.diff.baselineId}</b>:{" "}
                  <span className="font-semibold text-down">+{report.diff.newCount} new</span> ·{" "}
                  <span className="font-semibold text-up">−{report.diff.resolvedCount} resolved</span> ·{" "}
                  <span className="text-ink-muted">{report.diff.unchangedCount} unchanged</span>
                </span>
                <button
                  type="button"
                  onClick={() => setNewOnly((v) => !v)}
                  className={`rounded-full px-2.5 py-0.5 text-[11.5px] font-medium ${
                    newOnly ? "bg-down/20 text-down ring-1 ring-down/30" : "bg-chip text-chip-ink hover:text-ink"
                  }`}
                >
                  {newOnly ? "Showing new only" : "Filter new only"}
                </button>
              </div>
            )}
            {report.sbomNote && !report.hasSbom && (
              <p className="mb-3 text-[12px] text-ink-faint">SBOM note: {report.sbomNote}</p>
            )}
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 lg:grid-cols-8">
              <MetricTile label="Raw" value={String(report.summary.rawTotal)} />
              <MetricTile label="Duplicates" value={String(report.summary.duplicatesRemoved)} tone="text-accent-soft" />
              <MetricTile label="Unique" value={String(report.summary.uniqueTotal)} />
              {(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] as const).map((sev) => (
                <MetricTile
                  key={sev}
                  label={sev}
                  value={String(report.summary.bySeverity[sev] ?? 0)}
                  tone={sev === "CRITICAL" || sev === "HIGH" ? "text-down" : sev === "MEDIUM" ? "text-warn" : "text-ink-muted"}
                />
              ))}
            </div>

            <div className="mt-4 grid grid-cols-1 gap-2.5 sm:grid-cols-3">
              {report.scanners.map((st) => (
                <div key={st.name} className="rounded-ctl border border-line bg-card-2/40 p-3 text-[12.5px]">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold capitalize text-ink">{st.name}</span>
                    <span
                      className={`rounded-full px-2 py-0.5 text-[11px] font-semibold ring-1 ${
                        st.status === "ok"
                          ? "bg-up/12 text-up ring-up/25"
                          : st.status === "skipped"
                            ? "bg-chip text-chip-ink ring-line"
                            : "bg-down/12 text-down ring-down/25"
                      }`}
                    >
                      {st.status}
                    </span>
                  </div>
                  <p className="mt-1 text-ink-muted tabular-nums">
                    {st.rawCount} finding(s) · {st.durationMs} ms
                  </p>
                  {(st.error || st.detail) && <p className="mt-0.5 text-ink-faint">{st.error ?? st.detail}</p>}
                </div>
              ))}
            </div>
          </Card>

          <Card className="!p-0">
            <div className="flex flex-wrap items-center justify-between gap-3 p-5 pb-3">
              <div className="flex flex-wrap gap-1.5">
                {["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].map((sev) => (
                  <button
                    key={sev}
                    type="button"
                    onClick={() => setSevFilter(sev)}
                    className={`rounded-full px-2.5 py-1 text-[11.5px] font-medium ${
                      sevFilter === sev ? "bg-accent text-on-accent" : "bg-chip text-chip-ink hover:text-ink"
                    }`}
                  >
                    {sev}
                  </button>
                ))}
              </div>
              <div className="flex flex-wrap gap-1.5">
                {["ALL", "semgrep", "trivy", "sonarqube"].map((sc) => (
                  <button
                    key={sc}
                    type="button"
                    onClick={() => setScannerFilter(sc)}
                    className={`rounded-full px-2.5 py-1 text-[11.5px] font-medium capitalize ${
                      scannerFilter === sc ? "bg-tint text-accent-soft ring-1 ring-accent/30" : "bg-chip text-chip-ink hover:text-ink"
                    }`}
                  >
                    {sc}
                  </button>
                ))}
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full min-w-[820px] text-left text-[13px]">
                <thead className="thead-sticky">
                  <tr className="border-y border-line text-[11.5px] uppercase tracking-wide text-ink-muted">
                    <th className="py-2.5 pl-5">Severity</th>
                    <th className="py-2.5">Finding</th>
                    <th className="py-2.5">Location</th>
                    <th className="py-2.5">Detected by</th>
                    <th className="py-2.5 pr-5">CVE / CWE / Fix</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredFindings.map((f) => (
                    <tr
                      key={f.id}
                      onClick={() => setExpanded(expanded === f.id ? null : f.id)}
                      className={`cursor-pointer border-b border-line/70 odd:bg-zebra hover:bg-row-hover ${
                        expanded === f.id ? "bg-tint" : ""
                      }`}
                    >
                      <td className="py-2.5 pl-5">
                        <span className={`inline-flex rounded-full px-2 py-0.5 text-[11px] font-semibold ring-1 ${SEV_STYLE[f.severity] ?? SEV_STYLE.INFO}`}>
                          {f.severity}
                        </span>
                      </td>
                      <td className="py-2.5 pr-4">
                        <p className="flex flex-wrap items-center gap-1.5 font-medium text-ink">
                          <span>{f.title}</span>
                          {report.diff && newIdSet.has(f.id) && (
                            <span className="rounded bg-down/15 px-1.5 py-0.5 text-[10px] font-semibold text-down">NEW</span>
                          )}
                        </p>
                        {expanded === f.id && <p className="mt-1 text-[12px] text-ink-muted">{f.message}</p>}
                        <p className="font-mono text-[11px] text-ink-faint">{f.rules.join(", ")}</p>
                      </td>
                      <td className="py-2.5 pr-4 font-mono text-[12px] text-ink-muted">
                        {f.file || "–"}
                        {f.line ? `:${f.line}` : ""}
                      </td>
                      <td className="py-2.5 pr-4">
                        <div className="flex flex-wrap gap-1">
                          {f.detectedBy.map((d) => (
                            <span key={d} className="rounded-full bg-accent/12 px-2 py-0.5 text-[11px] font-medium capitalize text-accent-soft ring-1 ring-accent/25">
                              {d}
                            </span>
                          ))}
                          {f.mergedCount > 1 && (
                            <span className="text-[11px] text-ink-faint tabular-nums">({f.mergedCount} merged)</span>
                          )}
                        </div>
                      </td>
                      <td className="whitespace-nowrap py-2.5 pr-5 font-mono text-[11.5px] text-ink-muted">
                        {[f.cve, f.cwe, f.fixedVersion ? `fix ${f.fixedVersion}` : ""].filter(Boolean).join(" · ") || "–"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {!filteredFindings.length && <Empty>No findings match these filters.</Empty>}
            </div>
          </Card>
        </>
      )}

      {view === "sonar" && data && data.reachable && (
        <Card className="!p-0">
          <div className="flex flex-wrap items-center justify-between gap-3 p-5 pb-3">
            <h2 className="text-[15px] font-semibold text-ink">Top open issues</h2>
            <div className="flex flex-wrap gap-1.5">
              {["ALL", "BLOCKER", "CRITICAL", "MAJOR", "MINOR", "INFO"].map((sev) => (
                <button
                  key={sev}
                  type="button"
                  onClick={() => setSevFilter(sev)}
                  className={`rounded-full px-2.5 py-1 text-[11.5px] font-medium ${
                    sevFilter === sev ? "bg-accent text-on-accent" : "bg-chip text-chip-ink hover:text-ink"
                  }`}
                >
                  {sev}
                </button>
              ))}
            </div>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full min-w-[780px] text-left text-[13px]">
              <thead className="thead-sticky">
                <tr className="border-y border-line text-[11.5px] uppercase tracking-wide text-ink-muted">
                  <th className="py-2.5 pl-5 font-medium">Severity</th>
                  <th className="py-2.5 font-medium">Type</th>
                  <th className="py-2.5 font-medium">Message &amp; rule</th>
                  <th className="py-2.5 font-medium">Location</th>
                  <th className="py-2.5 pr-5 text-right font-medium">Effort</th>
                </tr>
              </thead>
              <tbody>
                {sonarIssues.map((it) => (
                  <tr key={it.key} className="border-b border-line/70 odd:bg-zebra hover:bg-row-hover">
                    <td className="py-2.5 pl-5">
                      <span className={`inline-flex rounded-full px-2 py-0.5 text-[11px] font-medium ring-1 ${SEV_STYLE[it.severity] ?? SEV_STYLE.INFO}`}>
                        {it.severity}
                      </span>
                    </td>
                    <td className="whitespace-nowrap py-2.5 text-ink-muted">{it.type.replace(/_/g, " ")}</td>
                    <td className="py-2.5 pr-4">
                      <p className="text-ink">{it.message}</p>
                      <p className="font-mono text-[11.5px] text-ink-faint">{it.rule}</p>
                    </td>
                    <td className="py-2.5 pr-4 font-mono text-[12px] text-ink-muted">
                      {it.file}
                      {it.line ? `:${it.line}` : ""}
                    </td>
                    <td className="whitespace-nowrap py-2.5 pr-5 text-right text-ink-muted tabular-nums">
                      {it.effort || "–"}
                    </td>
                  </tr>
                ))}
                {!sonarIssues.length && <Empty>No open issues match this filter.</Empty>}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </div>
  );
}
