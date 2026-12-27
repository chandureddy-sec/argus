import {
  Bug,
  ChevronLeft,
  ChevronRight,
  FileCode2,
  GitBranch,
  Globe,
  Link2,
  Mail,
  Search,
  Server,
  Shapes,
  type LucideIcon,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useApi, useDebounced, type Family, type Indicator, type IndicatorRow, type Page } from "../lib/api";
import { refang } from "../lib/ioc";
import JourneyDrawer from "./JourneyDrawer";
import { Empty, Failed, Skeleton } from "./states";
import { Card, CardHead, Select } from "./ui";

const ICON: Partial<Record<Family, LucideIcon>> = { ip: Server, domain: Globe, url: Link2, hash: FileCode2, cve: Bug, email: Mail };
const TYPES: [string, string][] = [["All types", ""], ["IP addresses", "ip"], ["Domains", "domain"], ["URLs", "url"], ["File hashes", "hash"], ["CVEs", "cve"]];
const STATUSES: [string, string][] = [["All statuses", ""], ["Active", "active"], ["Expired", "expired"], ["Not malicious", "false_positive"], ["Revoked", "revoked"]];
const PILL: Record<IndicatorRow["status"], [string, string]> = {
  active: ["Active", "bg-up/10 text-up ring-up/20"],
  new: ["New", "bg-info/10 text-info-soft ring-info/20"],
  expired: ["Expired", "bg-down/10 text-down ring-down/20"],
  false_positive: ["Not malicious", "bg-chip text-chip-ink ring-line"],
  revoked: ["Revoked", "bg-chip text-chip-ink ring-line"],
};
const SIZE = 8;
const DATE = new Intl.DateTimeFormat("en", { month: "short", day: "2-digit", year: "numeric" });

function Ioc({ value }: { value: string }) {
  return <span className="break-all font-mono text-[13px] text-ink">{refang(value)}</span>;
}

function Score({ n }: { n: number | null }) {
  if (n === null) return <span className="block text-right text-ink-faint">–</span>;
  const tone = n >= 60 ? "text-down" : n >= 30 ? "text-warn" : "text-ink-muted";
  return (
    <div className="flex items-center justify-end gap-2.5">
      <div className="hidden h-1.5 w-16 overflow-hidden rounded-full bg-line md:block">
        <div className={`h-full rounded-full ${n >= 60 ? "bg-down" : n >= 30 ? "bg-warn" : "bg-ink-faint"}`} style={{ width: `${n}%` }} />
      </div>
      <span className={`w-7 text-right font-semibold tabular-nums ${tone}`}>{n}</span>
    </div>
  );
}

function toDrawerIndicator(r: IndicatorRow): Indicator {
  return {
    id: r.id,
    type: r.type,
    value: r.value,
    defanged: r.value,
    status: r.status,
    confidence: r.score ?? 0,
    tlp: r.tlp,
    labels: [],
    first_seen: r.firstSeen,
    last_seen: r.lastSeen ?? r.firstSeen,
    sources: r.sources,
    priority_score: r.score,
    verdict: null,
    valid_until: null,
    analyst_verdict: null,
  };
}

export default function DataTable() {
  const [q, setQ] = useState("");
  const [status, setStatus] = useState("All statuses");
  const [type, setType] = useState("All types");
  const [page, setPage] = useState(1);
  const [compact, setCompact] = useState(false);
  const [activeIdx, setActiveIdx] = useState(-1);
  const [pivot, setPivot] = useState<Indicator | null>(null);
  const filterRef = useRef<HTMLInputElement>(null);
  const navigate = useNavigate();
  const search = useDebounced(q);
  const params = {
    q: search,
    status: STATUSES.find(([l]) => l === status)?.[1],
    type: TYPES.find(([l]) => l === type)?.[1],
    page,
    size: SIZE,
  };
  const { data, error, loading, reload } = useApi<Page<IndicatorRow>>("indicators", params);
  const pages = Math.max(1, Math.ceil((data?.total ?? 0) / SIZE));
  const rowPad = compact ? "py-1.5" : "py-3.5";
  const reset = (set: (v: string) => void) => (v: string) => {
    set(v);
    setPage(1);
    setActiveIdx(-1);
  };

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      const typing = target?.tagName === "INPUT" || target?.tagName === "TEXTAREA" || target?.tagName === "SELECT" || target?.isContentEditable;
      if (e.key === "/" && !typing) {
        e.preventDefault();
        filterRef.current?.focus();
        return;
      }
      if (typing || !data?.items.length) return;
      if (e.key === "j") {
        setActiveIdx((i) => Math.min(data.items.length - 1, i + 1));
      } else if (e.key === "k") {
        setActiveIdx((i) => Math.max(0, i - 1));
      } else if (e.key === "Enter" && activeIdx >= 0 && data.items[activeIdx]) {
        void navigate(`/indicators/${data.items[activeIdx].id}`);
      } else if (e.key === "p" && activeIdx >= 0 && data.items[activeIdx]) {
        setPivot(toDrawerIndicator(data.items[activeIdx]));
      } else if (e.key === "Escape") {
        setPivot(null);
        setActiveIdx(-1);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [data, activeIdx, navigate]);

  return (
    <Card delay={280} className="!p-0">
      <div className="p-5 pb-0 sm:p-6 sm:pb-0">
        <CardHead title="Latest indicators" sub="Known-bad values from your feeds, newest first, scored 0–100 and matched locally">
          <a className="btn-ghost h-8 text-[13px]" href="/app/indicators">
            Open all
          </a>
        </CardHead>
        <div className="mb-4 flex flex-col gap-2 sm:flex-row sm:items-center">
          <label className="relative flex-1 sm:max-w-xs">
            <span className="sr-only">Filter indicators</span>
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-ink-faint" />
            <input ref={filterRef} value={q} onChange={(e) => reset(setQ)(e.target.value)} className="ctl h-8 w-full pl-9 text-[13px]" placeholder="Filter by value (press / to focus)" />
          </label>
          <div className="flex gap-2">
            <Select value={status} options={STATUSES.map(([l]) => l)} onChange={reset(setStatus)} label="Status" />
            <Select value={type} options={TYPES.map(([l]) => l)} onChange={reset(setType)} label="Type" />
            <button type="button" className="btn-ghost h-8 px-2.5 text-[12px]" onClick={() => setCompact((v) => !v)} title="Toggle compact triage density">
              {compact ? "Comfy" : "Compact"}
            </button>
          </div>
        </div>
      </div>

      <div className={`overflow-x-auto transition-opacity ${loading && data ? "opacity-60" : ""}`}>
        <table className="w-full min-w-[860px] text-left text-[13.5px]">
          <thead>
            <tr className="border-y border-line bg-card-2/70 text-[12px] uppercase tracking-wide text-ink-muted">
              <th className="w-14 py-3 pl-6 font-medium">#</th>
              <th className="py-3 font-medium">Indicator</th>
              <th className="py-3 font-medium">Source</th>
              <th className="py-3 font-medium">First seen</th>
              <th className="py-3 font-medium">Location</th>
              <th className="py-3 font-medium">Status</th>
              <th className="py-3 pr-6 text-right font-medium">Score</th>
            </tr>
          </thead>
          <tbody>
            {!data && !error &&
              Array.from({ length: SIZE }, (_, i) => (
                <tr key={i} className="border-b border-line/70">
                  <td colSpan={7} className="px-6 py-3.5">
                    <Skeleton className="h-6 w-full" />
                  </td>
                </tr>
              ))}
            {data?.items.map((r, i) => {
              const Icon = ICON[r.type] ?? Shapes;
              const [label, pill] = PILL[r.status] ?? PILL.active;
              const selected = i === activeIdx;
              return (
                <tr key={r.id} onClick={() => setActiveIdx(i)} className={`group border-b border-line/70 transition-colors odd:bg-zebra hover:bg-row-hover ${selected ? "bg-tint" : ""}`}>
                  <td className={`relative ${rowPad} pl-6 text-ink-faint tabular-nums before:absolute before:left-0 before:top-0 before:h-full before:w-[2px] before:bg-accent before:transition-opacity ${selected ? "before:opacity-100" : "before:opacity-0 group-hover:before:opacity-100"}`}>
                    {(page - 1) * SIZE + i + 1}
                  </td>
                  <td className={`${rowPad} pr-4`}>
                    <a href={`/app/indicators/${r.id}`} className="flex items-center gap-3">
                      <span className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-accent/10 text-accent-soft ring-1 ring-accent/20" title={r.typeLabel}>
                        <Icon className="h-4 w-4" />
                      </span>
                      <span className="min-w-0">
                        <Ioc value={r.value.length > 72 ? `${r.value.slice(0, 70)}…` : r.value} />
                        <span className="block text-[12px] text-ink-faint group-hover:text-accent-soft">
                          {r.typeLabel} · {r.tlp}
                        </span>
                      </span>
                    </a>
                  </td>
                  <td className={`${rowPad} text-ink-muted`}>{r.sources.join(", ") || "–"}</td>
                  <td className={`whitespace-nowrap ${rowPad} text-ink-muted tabular-nums`}>{DATE.format(new Date(r.firstSeen))}</td>
                  <td className={`${rowPad} text-ink-muted`}>{r.country ?? "–"}</td>
                  <td className={rowPad}>
                    <span className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-full px-2.5 py-0.5 text-[12px] font-medium ring-1 ${pill}`}>
                      <span className="h-1.5 w-1.5 rounded-full bg-current" />
                      {label}
                    </span>
                  </td>
                  <td className={`${rowPad} pr-6`}>
                    <div className="flex items-center justify-end gap-2">
                      <Score n={r.score} />
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          setPivot(toDrawerIndicator(r));
                        }}
                        className="btn-ghost h-7 w-7 shrink-0 !px-0 opacity-70 hover:opacity-100"
                        title="Pivot: threat journey & evidence (p)"
                        aria-label={`Open threat journey for ${r.value}`}
                      >
                        <GitBranch className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {error && !data && <Failed error={error} onRetry={reload} />}
        {data && !data.items.length && <Empty>Nothing matches these filters.</Empty>}
      </div>

      <footer className="flex items-center justify-between gap-3 px-6 py-4 text-[13px] text-ink-muted">
        <span>
          {data ? (
            <>
              Showing <b className="text-ink">{data.total ? (page - 1) * SIZE + 1 : 0}</b>–<b className="text-ink">{Math.min(data.total, page * SIZE)}</b> of{" "}
              <b className="text-ink">{data.total.toLocaleString()}</b>
              <span className="ml-3 hidden text-[11.5px] text-ink-faint md:inline">Keys: j/k move · p pivot · Enter open · / filter</span>
            </>
          ) : (
            "Loading…"
          )}
        </span>
        <div className="flex items-center gap-1.5">
          <button className="btn-ghost h-8 w-8 !px-0 disabled:opacity-40" disabled={page === 1} onClick={() => setPage(page - 1)} aria-label="Previous page">
            <ChevronLeft className="h-4 w-4" />
          </button>
          <span className="px-2 tabular-nums">
            {page.toLocaleString()} / {pages.toLocaleString()}
          </span>
          <button className="btn-ghost h-8 w-8 !px-0 disabled:opacity-40" disabled={page >= pages} onClick={() => setPage(page + 1)} aria-label="Next page">
            <ChevronRight className="h-4 w-4" />
          </button>
        </div>
      </footer>
      {pivot && <JourneyDrawer ind={pivot} onClose={() => setPivot(null)} />}
    </Card>
  );
}
