import { Activity, AlertTriangle, Play, RefreshCw, Upload } from "lucide-react";
import { useEffect, useState } from "react";
import { Empty, Failed, Skeleton } from "../components/states";
import { Card, CardHead } from "../components/ui";
import VirtualTriage from "../components/VirtualTriage";
import { get, post, useApi, type Me } from "../lib/api";
import { usePage } from "../lib/page";

interface SiemEvent {
  id: number;
  eventUid: string;
  classUid: number;
  severityId: number;
  eventTs: string;
  source: string;
  tlp: string;
  message: string;
  payload: Record<string, unknown>;
  rawSha256: string;
}

interface EventsResp {
  summary: { total: number; highCritical: number; dlqOpen: number };
  items: SiemEvent[];
}

interface DlqItem {
  id: number;
  source: string;
  receivedAt: string;
  reason: string;
  detail: string;
  rawSha256: string;
  status: string;
}

interface CorrelationHit {
  dedupKey: string;
  ruleId: string;
  title: string;
  tactic: string;
  technique: string;
  groupKey: string;
  groupValue: string;
  hitCount: number;
  tlp: string;
  firstSeen: string;
  lastSeen: string;
  eventUids: string[];
}

const SEV_MAP: Record<number, [string, string]> = {
  0: ["UNK", "bg-chip text-chip-ink ring-line"],
  1: ["INFO", "bg-info/12 text-info-soft ring-info/25"],
  2: ["LOW", "bg-info/12 text-info-soft ring-info/25"],
  3: ["MED", "bg-warn/12 text-warn ring-warn/25"],
  4: ["HIGH", "bg-down/12 text-down ring-down/25"],
  5: ["CRIT", "bg-down/20 text-down ring-down/40"],
  6: ["FATAL", "bg-down/25 text-down ring-down/50"],
};

const CLASS_LABEL: Record<number, string> = {
  1007: "Process",
  2001: "Security finding",
  2004: "Detection finding",
  3002: "Authentication",
  4001: "Network",
  4002: "HTTP",
  4003: "DNS",
  6003: "API",
};

const SAMPLE_JSON = JSON.stringify(
  [
    {
      class_uid: 3002,
      severity_id: 3,
      event_ts: new Date().toISOString(),
      tlp: "TLP:GREEN",
      message: "Failed SSH login attempt",
      payload: { src_ip: "198.51.100.42", user: "admin" },
    },
    {
      class_uid: 3002,
      severity_id: 3,
      event_ts: new Date().toISOString(),
      tlp: "TLP:GREEN",
      message: "Failed SSH login attempt",
      payload: { src_ip: "198.51.100.42", user: "root" },
    },
    {
      class_uid: 3002,
      severity_id: 4,
      event_ts: new Date().toISOString(),
      tlp: "TLP:GREEN",
      message: "Failed SSH login attempt (burst)",
      payload: { src_ip: "198.51.100.42", user: "ubuntu" },
    },
  ],
  null,
  2,
);

type Tab = "events" | "dlq" | "correlate" | "ingest";

export default function Events({ me }: { me?: Me }) {
  usePage("Event stream (OCSF)", "SIEM & Detections", "Event stream");
  const canEdit = me?.role === "analyst" || me?.role === "admin";
  const [tab, setTab] = useState<Tab>("events");
  const [selected, setSelected] = useState<SiemEvent | null>(null);
  const [compact, setCompact] = useState(false);
  const [activeIdx, setActiveIdx] = useState(-1);
  const [hits, setHits] = useState<CorrelationHit[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string>();
  const [rawJson, setRawJson] = useState(SAMPLE_JSON);

  const { data, error, loading, reload } = useApi<EventsResp>("siem/events");
  const [dlqItems, setDlqItems] = useState<DlqItem[]>([]);
  const loadDlq = () => {
    if (!canEdit) return;
    get<{ items: DlqItem[] }>("siem/dlq")
      .then((r) => setDlqItems(r.items))
      .catch(() => setDlqItems([]));
  };
  useEffect(() => {
    if (tab === "dlq" && canEdit) loadDlq();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab, canEdit]);

  useEffect(() => {
    if (tab !== "events") return;
    const onKey = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      const typing = target?.tagName === "INPUT" || target?.tagName === "TEXTAREA" || target?.tagName === "SELECT";
      const items = data?.items ?? [];
      if (typing || !items.length) return;
      if (e.key === "j") {
        setActiveIdx((i) => Math.min(items.length - 1, i + 1));
      } else if (e.key === "k") {
        setActiveIdx((i) => Math.max(0, i - 1));
      } else if (e.key === "Enter" && activeIdx >= 0 && items[activeIdx]) {
        const ev = items[activeIdx];
        setSelected((cur) => (cur?.id === ev.id ? null : ev));
      } else if (e.key === "Escape") {
        setSelected(null);
        setActiveIdx(-1);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [tab, data, activeIdx]);

  const runCorrelation = async () => {
    setBusy(true);
    setStatusMsg(undefined);
    try {
      const res = await post<{ rulesChecked: number; persisted?: number; hits: CorrelationHit[] }>("siem/correlate", {
        hours: 168,
        persist: true,
      });
      setHits(res.hits);
      const savedNote = res.persisted ? ` (${res.persisted} saved to Alerts)` : "";
      setStatusMsg(`Checked ${res.rulesChecked} correlation rules — ${res.hits.length} alert(s) triggered${savedNote}.`);
      setTab("correlate");
    } catch (e) {
      setStatusMsg(e instanceof Error ? e.message : "Correlation failed");
    } finally {
      setBusy(false);
    }
  };

  const submitIngest = async () => {
    setBusy(true);
    setStatusMsg(undefined);
    try {
      const parsed: unknown = JSON.parse(rawJson);
      const events = Array.isArray(parsed) ? parsed : [parsed];
      const res = await post<{ received: number; accepted: number; duplicates: number; rejected: number }>(
        "siem/ingest",
        { source: "argus_ui", events },
      );
      setStatusMsg(`Received ${res.received}: ${res.accepted} accepted, ${res.duplicates} duplicate, ${res.rejected} sent to DLQ.`);
      reload();
      if (canEdit) loadDlq();
    } catch (e) {
      setStatusMsg(e instanceof Error ? e.message : "Invalid JSON or ingest failed");
    } finally {
      setBusy(false);
    }
  };

  const summary = data?.summary;

  return (
    <div className="mx-auto max-w-7xl space-y-6 p-5 sm:p-6">
      <Card>
        <CardHead
          title="SIEM event stream (OCSF)"
          sub="Normalized OCSF v1.x telemetry, dead-letter queue, and sliding-window ATT&CK correlation"
        >
          {canEdit && (
            <button type="button" className="btn-primary h-8 gap-1.5 text-[13px]" onClick={runCorrelation} disabled={busy}>
              <Play className="h-3.5 w-3.5" />
              Run correlation
            </button>
          )}
          <button type="button" className="btn-ghost h-8 px-2.5 text-[12px]" onClick={() => setCompact((v) => !v)}>
            {compact ? "Comfy" : "Compact"}
          </button>
          <button type="button" className="btn-ghost h-8 gap-1.5 text-[13px]" onClick={reload} disabled={loading}>
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>
        </CardHead>

        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <div className="rounded-ctl border border-line bg-card-2/50 p-4">
            <p className="text-[11.5px] font-semibold uppercase tracking-wide text-ink-muted">Events stored</p>
            <p className="mt-1 text-2xl font-bold tabular-nums text-ink">{summary ? summary.total.toLocaleString() : "–"}</p>
          </div>
          <div className="rounded-ctl border border-line bg-card-2/50 p-4">
            <p className="text-[11.5px] font-semibold uppercase tracking-wide text-ink-muted">High / Critical</p>
            <p className="mt-1 text-2xl font-bold tabular-nums text-down">{summary ? summary.highCritical.toLocaleString() : "–"}</p>
          </div>
          <div className="rounded-ctl border border-line bg-card-2/50 p-4">
            <p className="text-[11.5px] font-semibold uppercase tracking-wide text-ink-muted">Open DLQ</p>
            <p className="mt-1 text-2xl font-bold tabular-nums text-warn">{summary ? summary.dlqOpen.toLocaleString() : "–"}</p>
          </div>
          <div className="rounded-ctl border border-line bg-card-2/50 p-4">
            <p className="text-[11.5px] font-semibold uppercase tracking-wide text-ink-muted">Correlated hits</p>
            <p className="mt-1 text-2xl font-bold tabular-nums text-accent-soft">{hits ? hits.length : "–"}</p>
          </div>
        </div>

        {statusMsg && (
          <p className="mt-4 rounded-ctl border border-line bg-card-2/70 px-3.5 py-2 text-[13px] text-ink">{statusMsg}</p>
        )}

        <div className="mt-5 flex flex-wrap gap-1.5 border-b border-line pb-3">
          {(
            [
              ["events", "Events (OCSF)"],
              ...(canEdit
                ? [
                    ["correlate", "Correlation"],
                    ["dlq", "Dead-letter queue"],
                    ["ingest", "Ingest JSON"],
                  ]
                : []),
            ] as [Tab, string][]
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => setTab(id)}
              className={`rounded-ctl px-3 py-1.5 text-[13px] font-medium transition-colors ${
                tab === id ? "bg-tint text-accent-soft ring-1 ring-accent/30" : "text-ink-muted hover:bg-card-2 hover:text-ink"
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </Card>

      {tab === "events" && (
        <Card className="!p-0">
          {error && !data && <Failed error={error} onRetry={reload} />}
          {!data && !error && (
            <div className="p-5">
              <Skeleton className="h-24 w-full" />
            </div>
          )}
          {data && (
            <div className="overflow-x-auto">
              {data.items.length > 80 ? (
                <div className="min-w-[760px]">
                  <div className="grid grid-cols-[88px_168px_136px_120px_1fr_110px] border-b border-line bg-card-2/50 px-5 py-2.5 text-[11.5px] font-semibold uppercase tracking-wide text-ink-muted">
                    <span>Severity</span>
                    <span>Time (UTC)</span>
                    <span>Class</span>
                    <span>Source</span>
                    <span>Message</span>
                    <span>TLP</span>
                  </div>
                  <VirtualTriage
                    items={data.items}
                    rowHeight={compact ? 36 : 44}
                    height={560}
                    getKey={(ev) => ev.id}
                    renderRow={(ev, idx) => {
                      const [sevLabel, sevCls] = SEV_MAP[ev.severityId] ?? SEV_MAP[0];
                      const active = selected?.id === ev.id || activeIdx === idx;
                      return (
                        <button
                          type="button"
                          onClick={() => {
                            setActiveIdx(idx);
                            setSelected(selected?.id === ev.id ? null : ev);
                          }}
                          className={`grid h-full w-full grid-cols-[88px_168px_136px_120px_1fr_110px] items-center px-5 text-left text-[13px] transition-colors hover:bg-row-hover ${active ? "bg-tint" : idx % 2 ? "bg-zebra" : ""}`}
                        >
                          <span>
                            <span className={`inline-flex rounded-full px-2 py-0.5 text-[11px] font-semibold ring-1 ${sevCls}`}>{sevLabel}</span>
                          </span>
                          <span className="font-mono text-[12px] text-ink-muted tabular-nums">{ev.eventTs.replace("T", " ").slice(0, 19)}Z</span>
                          <span className="truncate pr-2 text-ink">{CLASS_LABEL[ev.classUid] ?? `Class ${ev.classUid}`}</span>
                          <span className="truncate pr-2 font-mono text-[12px] text-ink-muted">{ev.source}</span>
                          <span className="truncate pr-3 text-ink">{ev.message || "–"}</span>
                          <span className="truncate text-[12px] text-ink-muted">{ev.tlp}</span>
                        </button>
                      );
                    }}
                  />
                </div>
              ) : (
                <table className="w-full min-w-[760px] text-left text-[13px]">
                  <thead className="thead-sticky">
                    <tr className="border-b border-line text-[11.5px] uppercase tracking-wide text-ink-muted">
                      <th className="py-2.5 pl-5">Severity</th>
                      <th className="py-2.5">Time (UTC)</th>
                      <th className="py-2.5">Class</th>
                      <th className="py-2.5">Source</th>
                      <th className="py-2.5">Message</th>
                      <th className="py-2.5 pr-5">TLP</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.items.map((ev, idx) => {
                      const [sevLabel, sevCls] = SEV_MAP[ev.severityId] ?? SEV_MAP[0];
                      const active = selected?.id === ev.id || activeIdx === idx;
                      const pad = compact ? "py-1.5" : "py-2.5";
                      return (
                        <tr
                          key={ev.id}
                          onClick={() => {
                            setActiveIdx(idx);
                            setSelected(selected?.id === ev.id ? null : ev);
                          }}
                          className={`cursor-pointer border-b border-line/70 odd:bg-zebra hover:bg-row-hover ${active ? "bg-tint" : ""}`}
                        >
                          <td className={`${pad} pl-5`}>
                            <span className={`inline-flex rounded-full px-2 py-0.5 text-[11px] font-semibold ring-1 ${sevCls}`}>{sevLabel}</span>
                          </td>
                          <td className={`whitespace-nowrap ${pad} font-mono text-[12px] text-ink-muted tabular-nums`}>
                            {ev.eventTs.replace("T", " ").slice(0, 19)}Z
                          </td>
                          <td className={`whitespace-nowrap ${pad} text-ink`}>{CLASS_LABEL[ev.classUid] ?? `Class ${ev.classUid}`}</td>
                          <td className={`${pad} font-mono text-[12px] text-ink-muted`}>{ev.source}</td>
                          <td className={`${pad} pr-4 text-ink`}>{ev.message || "–"}</td>
                          <td className={`${pad} pr-5 text-[12px] text-ink-muted`}>{ev.tlp}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              )}
              {!data.items.length && (
                <Empty>
                  No OCSF events ingested yet.{canEdit ? " Open the Ingest JSON tab to test with sample telemetry." : ""}
                </Empty>
              )}
            </div>
          )}
          {selected && (
            <div className="border-t border-line bg-bg/60 p-5">
              <div className="mb-2 flex items-center justify-between">
                <p className="font-mono text-[12px] font-semibold text-accent-soft">
                  {selected.eventUid} · sha256 {selected.rawSha256.slice(0, 16)}…
                </p>
                <button type="button" className="btn-ghost h-7 px-2 text-[12px]" onClick={() => setSelected(null)}>
                  Close
                </button>
              </div>
              <pre className="overflow-x-auto rounded-ctl border border-line bg-card p-3 font-mono text-[12px] text-ink">
                {JSON.stringify(selected.payload, null, 2)}
              </pre>
            </div>
          )}
        </Card>
      )}

      {tab === "correlate" && (
        <Card>
          <CardHead title="Sliding-window correlation alerts" sub="Deterministic ATT&CK-mapped correlation over the past 7 days of OCSF events" />
          {!hits && <Empty>Click “Run correlation” to evaluate built-in detection rules.</Empty>}
          {hits && !hits.length && <Empty>No correlation thresholds were crossed.</Empty>}
          {hits && hits.length > 0 && (
            <div className="space-y-3">
              {hits.map((h) => (
                <div key={h.dedupKey} className="rounded-ctl border border-line bg-card-2/50 p-4">
                  <div className="flex flex-wrap items-center gap-2">
                    <AlertTriangle className="h-4 w-4 text-warn" />
                    <span className="font-semibold text-ink">{h.title}</span>
                    <span className="rounded-full bg-accent/12 px-2 py-0.5 font-mono text-[11px] font-semibold text-accent-soft ring-1 ring-accent/25">
                      {h.technique}
                    </span>
                    <span className="ml-auto text-[12px] text-ink-muted tabular-nums">
                      {h.hitCount} events · {h.tlp}
                    </span>
                  </div>
                  <p className="mt-1.5 font-mono text-[12px] text-ink-muted">
                    {h.groupKey}={h.groupValue} · window {h.firstSeen.slice(0, 19)}Z → {h.lastSeen.slice(0, 19)}Z
                  </p>
                </div>
              ))}
            </div>
          )}
        </Card>
      )}

      {tab === "dlq" && (
        <Card className="!p-0">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[680px] text-left text-[13px]">
              <thead className="thead-sticky">
                <tr className="border-b border-line text-[11.5px] uppercase tracking-wide text-ink-muted">
                  <th className="py-2.5 pl-5">Reason</th>
                  <th className="py-2.5">Detail</th>
                  <th className="py-2.5">Source</th>
                  <th className="py-2.5">Received</th>
                  <th className="py-2.5 pr-5">Status</th>
                </tr>
              </thead>
              <tbody>
                {dlqItems.map((d) => (
                  <tr key={d.id} className="border-b border-line/70 odd:bg-zebra">
                    <td className="py-2.5 pl-5 font-mono text-[12px] text-warn">{d.reason}</td>
                    <td className="py-2.5 pr-4 text-ink">{d.detail || "–"}</td>
                    <td className="py-2.5 font-mono text-[12px] text-ink-muted">{d.source}</td>
                    <td className="whitespace-nowrap py-2.5 font-mono text-[12px] text-ink-muted tabular-nums">
                      {d.receivedAt.replace("T", " ").slice(0, 19)}Z
                    </td>
                    <td className="py-2.5 pr-5 text-[12px] text-ink-muted">{d.status}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {!dlqItems.length && <Empty>Dead-letter queue is empty.</Empty>}
          </div>
        </Card>
      )}

      {tab === "ingest" && canEdit && (
        <Card>
          <CardHead title="Ingest OCSF JSON events" sub="Validate, normalize, archive, and route malformed items to the DLQ">
            <button type="button" className="btn-primary h-8 gap-1.5 text-[13px]" onClick={submitIngest} disabled={busy}>
              <Upload className="h-3.5 w-3.5" />
              Ingest batch
            </button>
          </CardHead>
          <textarea
            value={rawJson}
            onChange={(e) => setRawJson(e.target.value)}
            rows={14}
            className="w-full rounded-ctl border border-ctl-line bg-bg p-3 font-mono text-[12.5px] text-ink outline-none focus:border-accent"
            aria-label="OCSF JSON events"
          />
          <p className="mt-2 flex items-center gap-1.5 text-[12px] text-ink-faint">
            <Activity className="h-3.5 w-3.5" />
            Tip: ingest the sample SSH burst above, then click <strong className="text-ink">Run correlation</strong> to trigger T1110 live.
          </p>
        </Card>
      )}
    </div>
  );
}
