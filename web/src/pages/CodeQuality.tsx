import { RefreshCw, ShieldAlert, ShieldCheck, ShieldX } from "lucide-react";
import { useState } from "react";
import { Failed, Skeleton } from "../components/states";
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

const SEV_STYLE: Record<string, string> = {
  BLOCKER: "bg-down/15 text-down ring-down/30",
  CRITICAL: "bg-down/15 text-down ring-down/30",
  MAJOR: "bg-warn/15 text-warn ring-warn/30",
  MINOR: "bg-info/15 text-info-soft ring-info/30",
  INFO: "bg-chip text-chip-ink ring-line",
};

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
      <p className="text-[12px] uppercase tracking-wide text-ink-muted">{label}</p>
      <p className={`mt-1 text-2xl font-semibold tabular-nums ${tone ?? "text-ink"}`}>{value}</p>
      {sub && <p className="mt-0.5 text-[12px] text-ink-faint">{sub}</p>}
    </div>
  );
}

export default function CodeQuality() {
  usePage("Code quality (SAST)", "VAPT", "SAST", "Code quality");
  const { data, error, loading, reload } = useApi<SonarSummary>("sonar/summary");
  const [sevFilter, setSevFilter] = useState("ALL");

  const gateStatus = data?.qualityGate?.status;
  const GateIcon = gateStatus === "OK" ? ShieldCheck : gateStatus === "ERROR" ? ShieldX : ShieldAlert;
  const gateTone =
    gateStatus === "OK"
      ? "bg-up/12 text-up ring-up/25"
      : gateStatus === "ERROR"
        ? "bg-down/12 text-down ring-down/25"
        : "bg-chip text-chip-ink ring-line";

  const issues = (data?.issues ?? []).filter((it) => sevFilter === "ALL" || it.severity === sevFilter);

  return (
    <div className="mx-auto max-w-7xl space-y-6 p-5 sm:p-6">
      <Card>
        <CardHead
          title="Code quality (SonarQube)"
          sub={
            data?.projectKey
              ? `Project ${data.projectKey} — Quality Gate, SAST issues, coverage & debt inside Argus`
              : "Connect SonarQube or SonarCloud to view Quality Gate, SAST issues, and coverage here"
          }
        >
          <button type="button" className="btn-ghost h-8 gap-1.5 text-[13px]" onClick={reload} disabled={loading}>
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>
        </CardHead>

        {error && !data && <Failed error={error} onRetry={reload} />}
        {!data && !error && <Skeleton className="h-28 w-full" />}

        {data && !data.configured && (
          <div className="space-y-3 rounded-ctl border border-line bg-card-2/50 p-5 text-[13.5px]">
            <div className="flex items-center gap-2 font-medium text-ink">
              <ShieldAlert className="h-4 w-4 text-warn" />
              SonarQube is not connected yet
            </div>
            <p className="text-ink-muted">
              Add these variables to <code className="font-mono text-ink">threatlens/.env</code> and restart{" "}
              <code className="font-mono text-ink">api</code>:
            </p>
            <pre className="overflow-x-auto rounded-ctl border border-line bg-bg p-3 font-mono text-[12px] text-ink">
{`TL_SONAR_URL=http://sonarqube:9000
TL_SONAR_TOKEN=<your-sonarqube-token>
TL_SONAR_PROJECT_KEY=chandureddy-sec_argus`}
            </pre>
            <p className="text-[12.5px] text-ink-faint">
              Optional local server: <code className="font-mono">docker compose -f threatlens/docker-compose.sonar.yml up -d</code>{" "}
              (or point <code className="font-mono">TL_SONAR_URL</code> at <code className="font-mono">https://sonarcloud.io</code>).
            </p>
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
              <MetricTile
                label="Vulnerabilities"
                value={String(data.metrics.vulnerabilities ?? "–")}
                sub={data.metrics.securityRating ? `Security ${data.metrics.securityRating}` : undefined}
                tone={RATING_STYLE[data.metrics.securityRating ?? ""]}
              />
              <MetricTile
                label="Hotspots"
                value={String(data.metrics.securityHotspots ?? "–")}
              />
              <MetricTile
                label="Bugs"
                value={String(data.metrics.bugs ?? "–")}
                sub={data.metrics.reliabilityRating ? `Reliability ${data.metrics.reliabilityRating}` : undefined}
                tone={RATING_STYLE[data.metrics.reliabilityRating ?? ""]}
              />
              <MetricTile
                label="Code smells"
                value={String(data.metrics.codeSmells ?? "–")}
                sub={data.metrics.maintainabilityRating ? `Maintain. ${data.metrics.maintainabilityRating}` : undefined}
                tone={RATING_STYLE[data.metrics.maintainabilityRating ?? ""]}
              />
              <MetricTile
                label="Coverage"
                value={data.metrics.coverage !== null ? `${data.metrics.coverage.toFixed(1)}%` : "–"}
              />
              <MetricTile
                label="Duplication"
                value={
                  data.metrics.duplicatedLinesDensity !== null
                    ? `${data.metrics.duplicatedLinesDensity.toFixed(1)}%`
                    : "–"
                }
              />
            </div>

            {data.qualityGate && data.qualityGate.conditions.length > 0 && (
              <div className="flex flex-wrap gap-2">
                {data.qualityGate.conditions.map((c) => (
                  <span
                    key={c.metric}
                    className={`rounded-full px-2.5 py-0.5 font-mono text-[11.5px] ring-1 ${
                      c.status === "OK" ? "bg-up/10 text-up ring-up/25" : "bg-down/10 text-down ring-down/25"
                    }`}
                  >
                    {c.metric}: {c.actual} (limit {c.threshold})
                  </span>
                ))}
              </div>
            )}
          </div>
        )}
      </Card>

      {data && data.reachable && (
        <Card className="!p-0">
          <div className="flex flex-wrap items-center justify-between gap-3 p-5 pb-3">
            <h2 className="text-[15px] font-semibold text-ink">Top open issues</h2>
            <div className="flex flex-wrap gap-1.5">
              {["ALL", "BLOCKER", "CRITICAL", "MAJOR", "MINOR", "INFO"].map((sev) => (
                <button
                  key={sev}
                  type="button"
                  onClick={() => setSevFilter(sev)}
                  className={`rounded-full px-2.5 py-1 text-[11.5px] font-medium transition-colors ${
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
              <thead>
                <tr className="border-y border-line bg-card-2/70 text-[11.5px] uppercase tracking-wide text-ink-muted">
                  <th className="py-2.5 pl-5 font-medium">Severity</th>
                  <th className="py-2.5 font-medium">Type</th>
                  <th className="py-2.5 font-medium">Message & rule</th>
                  <th className="py-2.5 font-medium">Location</th>
                  <th className="py-2.5 pr-5 text-right font-medium">Effort</th>
                </tr>
              </thead>
              <tbody>
                {issues.map((it) => (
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
                {!issues.length && (
                  <tr>
                    <td colSpan={5} className="px-5 py-8 text-center text-ink-muted">
                      No open issues match this filter.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </div>
  );
}
