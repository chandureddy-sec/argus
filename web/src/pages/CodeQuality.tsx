import {
  CheckSquare,
  Download,
  FileArchive,
  GitBranch,
  Layers,
  Loader2,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  Square,
} from "lucide-react";
import { useRef, useState } from "react";
import { Empty, Failed, Skeleton } from "../components/states";
import { Card, CardHead } from "../components/ui";
import { useApi } from "../lib/api";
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

interface UnifiedReport {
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
  findings: UnifiedFinding[];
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
  { id: "trivy", label: "Trivy", desc: "SCA CVEs, misconfigurations & exposed secrets" },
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

export default function CodeQuality() {
  usePage("SAST & Code quality", "VAPT", "SAST", "Code quality");
  const { data, error, loading, reload } = useApi<SonarSummary>("sonar/summary");

  const [view, setView] = useState<"scan" | "sonar">("scan");
  const [sourceKind, setSourceKind] = useState<"zip" | "git" | "current">("zip");
  const [zipFile, setZipFile] = useState<File | null>(null);
  const [gitUrl, setGitUrl] = useState("");
  const [scanners, setScanners] = useState<string[]>(["semgrep", "trivy", "sonarqube"]);
  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState<string>();
  const [report, setReport] = useState<UnifiedReport | null>(null);
  const [sevFilter, setSevFilter] = useState("ALL");
  const [scannerFilter, setScannerFilter] = useState("ALL");
  const [expanded, setExpanded] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  const toggleScanner = (id: string) =>
    setScanners((cur) => (cur.includes(id) ? cur.filter((x) => x !== id) : [...cur, id]));

  const runSast = async () => {
    setScanError(undefined);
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
      setExpanded(null);
    } catch (e) {
      setScanError(e instanceof Error ? e.message : "SAST scan failed");
    } finally {
      setScanning(false);
    }
  };

  const downloadReport = () => {
    if (!report) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `argus-sast-report-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const filteredFindings = (report?.findings ?? []).filter((f) => {
    if (sevFilter !== "ALL" && f.severity !== sevFilter) return false;
    if (scannerFilter !== "ALL" && !f.detectedBy.includes(scannerFilter)) return false;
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
          sub="Run Semgrep, Trivy, and SonarQube on one source target and get a single deduplicated report"
        >
          <div className="flex gap-1.5">
            <button
              type="button"
              onClick={() => setView("scan")}
              className={`rounded-ctl px-3 py-1.5 text-[13px] font-medium transition-colors ${
                view === "scan" ? "bg-tint text-accent-soft ring-1 ring-accent/30" : "text-ink-muted hover:bg-card-2 hover:text-ink"
              }`}
            >
              Unified SAST scan
            </button>
            <button
              type="button"
              onClick={() => setView("sonar")}
              className={`rounded-ctl px-3 py-1.5 text-[13px] font-medium transition-colors ${
                view === "sonar" ? "bg-tint text-accent-soft ring-1 ring-accent/30" : "text-ink-muted hover:bg-card-2 hover:text-ink"
              }`}
            >
              SonarQube overview
            </button>
          </div>
        </CardHead>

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
                    Pulls the latest scanned results from your connected SonarQube project (
                    <code className="font-mono text-ink">{data?.projectKey ?? "unconfigured"}</code>). Upload a ZIP or give a Git URL to run Semgrep &amp; Trivy live on source files.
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
            </div>

            {scanError && (
              <div className="rounded-ctl border border-down/30 bg-down/10 px-3.5 py-2.5 text-[13px] text-down">
                {scanError}
              </div>
            )}

            <div className="flex flex-wrap items-center gap-3">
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
                <button type="button" className="btn-ghost h-10 gap-1.5" onClick={downloadReport}>
                  <Download className="h-4 w-4" />
                  Download JSON report
                </button>
              )}
            </div>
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
              title="Final deduplicated SAST report"
              sub={`Source: ${report.source} · ${report.summary.rawTotal} raw finding(s) merged into ${report.summary.uniqueTotal} unique (${report.summary.duplicatesRemoved} duplicate(s) removed)`}
            />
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
                        <p className="font-medium text-ink">{f.title}</p>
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
