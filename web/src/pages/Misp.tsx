import {
  AlertTriangle,
  ArrowDownToLine,
  ArrowUpFromLine,
  CheckCircle2,
  ExternalLink,
  RefreshCw,
  Search,
  Share2,
  Shield,
  X,
} from "lucide-react";
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Card, CardHead } from "../components/ui";
import { get, type Me } from "../lib/api";
import { usePage } from "../lib/page";

interface MispStatus {
  configured: boolean;
  reachable: boolean;
  url: string | null;
  version: string | null;
  eventCount?: number | null;
  allowInternal: boolean;
  error: string | null;
}

interface MispEvent {
  id: string;
  uuid: string;
  info: string;
  date: string;
  org: string;
  threatLevel: string;
  analysis: string;
  published: boolean;
  attributeCount: number;
  tlp: string;
  tags: string[];
}

interface MispAttribute {
  id: string;
  type: string;
  category: string;
  value: string;
  toIds: boolean;
  comment?: string;
  tlp: string;
  eventId?: string;
  eventInfo?: string;
  timestamp?: string;
}

interface MispEventDetail extends MispEvent {
  attributes: MispAttribute[];
}

const TLP_STYLE: Record<string, string> = {
  "TLP:CLEAR": "bg-card-2 text-ink-muted ring-1 ring-line",
  "TLP:GREEN": "bg-up/15 text-up ring-1 ring-up/30",
  "TLP:AMBER": "bg-amber-500/15 text-amber-400 ring-1 ring-amber-500/30",
  "TLP:AMBER+STRICT": "bg-orange-500/15 text-orange-400 ring-1 ring-orange-500/30",
  "TLP:RED": "bg-down/15 text-down ring-1 ring-down/30",
};

const THREAT_STYLE: Record<string, string> = {
  High: "text-down",
  Medium: "text-amber-400",
  Low: "text-up",
  Undefined: "text-ink-muted",
};

function TlpBadge({ tlp }: { tlp: string }) {
  return (
    <span className={`inline-flex rounded px-1.5 py-0.5 text-[11px] font-semibold ${TLP_STYLE[tlp] ?? TLP_STYLE["TLP:CLEAR"]}`}>
      {tlp}
    </span>
  );
}

async function postJson<T>(path: string, body?: Record<string, unknown>): Promise<T> {
  const r = await fetch(`/app/api/${path}`, {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: body ? JSON.stringify(body) : "{}",
  });
  const data = (await r.json().catch(() => ({}))) as T & { detail?: string };
  if (!r.ok) {
    throw new Error(data.detail || `${r.status} ${r.statusText || "error"}`);
  }
  return data;
}

export default function Misp({ me }: { me?: Me }) {
  usePage("Threat Intel", "MISP sharing");
  const canEdit = me?.role === "admin" || me?.role === "analyst";

  const [tab, setTab] = useState<"events" | "search">("events");
  const [status, setStatus] = useState<MispStatus | null>(null);
  const [statusLoading, setStatusLoading] = useState(true);

  const [events, setEvents] = useState<MispEvent[]>([]);
  const [eventsHidden, setEventsHidden] = useState(0);
  const [eventsQuery, setEventsQuery] = useState("");
  const [eventsLoading, setEventsLoading] = useState(false);
  const [eventsError, setEventsError] = useState<string | null>(null);

  const [selectedEvent, setSelectedEvent] = useState<MispEventDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);

  const [searchQ, setSearchQ] = useState("");
  const [searchRows, setSearchRows] = useState<MispAttribute[]>([]);
  const [searchHidden, setSearchHidden] = useState(0);
  const [searchLoading, setSearchLoading] = useState(false);
  const [searchError, setSearchError] = useState<string | null>(null);
  const [lastSearchQ, setLastSearchQ] = useState<string | null>(null);

  const [syncMsg, setSyncMsg] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [busyPull, setBusyPull] = useState(false);
  const [showPush, setShowPush] = useState(false);
  const [pushScore, setPushScore] = useState(60);
  const [pushTlp, setPushTlp] = useState("TLP:GREEN");
  const [pushDist, setPushDist] = useState(0);
  const [pushPublish, setPushPublish] = useState(false);
  const [busyPush, setBusyPush] = useState(false);

  const loadStatus = async () => {
    setStatusLoading(true);
    try {
      const s = await get<MispStatus>("misp/status");
      setStatus(s);
      if (s.configured && s.reachable) {
        await loadEvents("");
      }
    } catch (e) {
      setStatus({
        configured: false,
        reachable: false,
        url: null,
        version: null,
        allowInternal: false,
        error: e instanceof Error ? e.message : "Failed to load MISP status",
      });
    } finally {
      setStatusLoading(false);
    }
  };

  const loadEvents = async (q: string) => {
    setEventsLoading(true);
    setEventsError(null);
    try {
      const res = await get<{ items: MispEvent[]; hiddenByTlp: number }>("misp/events", { q: q.trim() || undefined, limit: 30 });
      setEvents(res.items);
      setEventsHidden(res.hiddenByTlp);
    } catch (e) {
      setEventsError(e instanceof Error ? e.message : "Could not load MISP events");
    } finally {
      setEventsLoading(false);
    }
  };

  const openEvent = async (id: string) => {
    setDetailLoading(true);
    setSelectedEvent(null);
    try {
      const detail = await get<MispEventDetail>(`misp/events/${id}`);
      setSelectedEvent(detail);
    } catch (e) {
      setSyncMsg({ kind: "err", text: e instanceof Error ? e.message : "Failed to load event" });
    } finally {
      setDetailLoading(false);
    }
  };

  const runSearch = async () => {
    const trimmed = searchQ.trim();
    if (trimmed.length < 2) {
      setSearchError("Enter at least 2 characters to search.");
      return;
    }
    setSearchLoading(true);
    setSearchError(null);
    setLastSearchQ(trimmed);
    try {
      const res = await get<{ items: MispAttribute[]; hiddenByTlp: number }>("misp/search", { q: trimmed, limit: 50 });
      setSearchRows(res.items);
      setSearchHidden(res.hiddenByTlp);
    } catch (e) {
      setSearchError(e instanceof Error ? e.message : "MISP search failed");
    } finally {
      setSearchLoading(false);
    }
  };

  const runPull = async () => {
    setBusyPull(true);
    setSyncMsg(null);
    try {
      const r = await postJson<{ fetched: number; imported: number; updated: number; skipped: number }>("misp/pull");
      setSyncMsg({
        kind: "ok",
        text: `Pulled ${r.fetched} attribute(s): ${r.imported} new indicator(s), ${r.updated} updated, ${r.skipped} skipped.`,
      });
    } catch (e) {
      setSyncMsg({ kind: "err", text: e instanceof Error ? e.message : "MISP pull failed" });
    } finally {
      setBusyPull(false);
    }
  };

  const runPush = async () => {
    setBusyPush(true);
    setSyncMsg(null);
    try {
      const r = await postJson<{ sent: number; heldBack: number; events: string[] }>("misp/push", {
        min_score: pushScore,
        max_tlp: pushTlp,
        distribution: pushDist,
        publish: pushPublish,
      });
      setShowPush(false);
      setSyncMsg({
        kind: "ok",
        text: `Pushed ${r.sent} indicator(s) into ${r.events.length} MISP event(s) (${r.heldBack} held back by policy).`,
      });
    } catch (e) {
      setSyncMsg({ kind: "err", text: e instanceof Error ? e.message : "MISP push failed" });
    } finally {
      setBusyPush(false);
    }
  };

  useEffect(() => {
    void loadStatus();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const ready = Boolean(status?.configured && status?.reachable);

  return (
    <div className="mx-auto max-w-[1400px] space-y-6 px-4 py-6 sm:px-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="flex items-center gap-2.5 text-[22px] font-bold tracking-[-0.02em] text-ink">
            <Share2 className="h-5 w-5 text-accent" />
            MISP Threat Sharing
          </h1>
          <p className="mt-1 text-[13.5px] text-ink-muted">
            Browse TLP-filtered MISP events, search IOC attributes, pull published <code className="text-[12px]">to_ids</code> indicators into Argus, and push scored intelligence back.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => void loadStatus()}
            className="btn-ghost inline-flex items-center gap-1.5 text-[13px]"
            disabled={statusLoading}
          >
            <RefreshCw className={`h-4 w-4 ${statusLoading ? "animate-spin" : ""}`} />
            Refresh
          </button>
          {ready && canEdit && (
            <>
              <button
                type="button"
                onClick={() => void runPull()}
                disabled={busyPull}
                className="btn-ghost inline-flex items-center gap-1.5 text-[13px]"
              >
                <ArrowDownToLine className={`h-4 w-4 ${busyPull ? "animate-pulse" : ""}`} />
                {busyPull ? "Pulling..." : "Pull IOCs"}
              </button>
              <button
                type="button"
                onClick={() => setShowPush(true)}
                className="btn-primary inline-flex items-center gap-1.5 text-[13px]"
              >
                <ArrowUpFromLine className="h-4 w-4" />
                Push indicators
              </button>
            </>
          )}
        </div>
      </div>

      {/* Connection status bar */}
      <Card>
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            {statusLoading ? (
              <RefreshCw className="h-5 w-5 animate-spin text-ink-muted" />
            ) : ready ? (
              <CheckCircle2 className="h-5 w-5 text-up" />
            ) : (
              <AlertTriangle className="h-5 w-5 text-amber-400" />
            )}
            <div>
              <p className="text-[14px] font-semibold text-ink">
                {statusLoading
                  ? "Checking MISP connection..."
                  : ready
                    ? `Connected to MISP${status?.version ? ` v${status.version}` : ""}`
                    : status?.configured
                      ? "MISP configured but unreachable"
                      : "MISP direct hub not configured"}
              </p>
              <p className="text-[12.5px] text-ink-muted">
                {status?.url ?? "Set TL_MISP_URL and TL_MISP_API_KEY in threatlens/.env to enable live browsing and one-click sync."}
                {ready && status?.eventCount != null ? ` · ${status.eventCount}${status.eventCount >= 100 ? "+" : ""} event(s) in MISP` : ""}
                {status?.error ? ` · ${status.error}` : ""}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-[12.5px]">
            <Link to="/feeds" className="btn-ghost inline-flex items-center gap-1.5">
              Scheduled feeds
              <ExternalLink className="h-3.5 w-3.5" />
            </Link>
            <Link to="/integrations" className="btn-ghost inline-flex items-center gap-1.5">
              Outbound integrations
              <ExternalLink className="h-3.5 w-3.5" />
            </Link>
          </div>
        </div>
      </Card>

      {syncMsg && (
        <div
          className={`flex items-center justify-between rounded-card border px-4 py-3 text-[13px] ${
            syncMsg.kind === "ok"
              ? "border-up/30 bg-up/10 text-up"
              : "border-down/30 bg-down/10 text-down"
          }`}
        >
          <span>{syncMsg.text}</span>
          <button type="button" onClick={() => setSyncMsg(null)} aria-label="Dismiss notice">
            <X className="h-4 w-4" />
          </button>
        </div>
      )}

      {/* Setup guide when not configured */}
      {!statusLoading && !status?.configured && (
        <Card>
          <CardHead
            title="Connect a MISP instance"
            sub="Use an existing organizational MISP server or launch the optional local stack."
          />
          <div className="grid gap-4 md:grid-cols-2">
            <div className="rounded-ctl border border-line bg-card-2/60 p-4">
              <p className="text-[13px] font-semibold text-ink">1. Connect external or LAN MISP</p>
              <p className="mt-1.5 text-[12.5px] text-ink-muted">
                Add these variables to <code className="text-ink">threatlens/.env</code> and restart <code className="text-ink">api</code>:
              </p>
              <pre className="mt-3 overflow-x-auto rounded bg-canvas p-3 text-[12px] text-ink-muted">
{`TL_MISP_URL=https://misp.your-org.tld
TL_MISP_API_KEY=<your-misp-automation-key>
TL_MISP_ALLOW_INTERNAL=false`}
              </pre>
            </div>
            <div className="rounded-ctl border border-line bg-card-2/60 p-4">
              <p className="text-[13px] font-semibold text-ink">2. Or run optional self-hosted MISP</p>
              <p className="mt-1.5 text-[12.5px] text-ink-muted">
                Kept in a separate overlay so it doesn't consume ~1.5-2 GB RAM unless started:
              </p>
              <pre className="mt-3 overflow-x-auto rounded bg-canvas p-3 text-[12px] text-ink-muted">
{`docker compose -f threatlens/docker-compose.misp.yml up -d
# Then set TL_MISP_URL=http://misp-nginx:8080
# and TL_MISP_ALLOW_INTERNAL=true`}
              </pre>
            </div>
          </div>
          <p className="mt-4 flex items-center gap-2 text-[12.5px] text-ink-muted">
            <Shield className="h-4 w-4 text-accent" />
            All MISP requests enforce SSRF protection (link-local & cloud metadata always blocked) and TLP clearance filtering.
            Scheduled MISP feed pulls and automated event pushes are also available under Platform → Feed catalog and Integrations.
          </p>
        </Card>
      )}

      {/* Main browser */}
      {ready && (
        <>
          <div className="flex items-center gap-1 rounded-ctl border border-line bg-card p-1 w-fit">
            {(["events", "search"] as const).map((t) => (
              <button
                key={t}
                type="button"
                onClick={() => setTab(t)}
                className={`rounded-ctl px-3.5 py-1.5 text-[13px] font-medium transition-colors ${
                  tab === t ? "bg-accent text-white" : "text-ink-muted hover:text-ink"
                }`}
              >
                {t === "events" ? "Events" : "Attribute search"}
              </button>
            ))}
          </div>

          {tab === "events" ? (
            <Card>
              <CardHead
                title="Recent MISP events"
                sub={
                  eventsHidden > 0
                    ? `${events.length} visible · ${eventsHidden} hidden by your TLP clearance`
                    : `${events.length} event(s)`
                }
                filters={
                  <form
                    className="flex flex-wrap items-center gap-2"
                    onSubmit={(e) => {
                      e.preventDefault();
                      void loadEvents(eventsQuery);
                    }}
                  >
                    <input
                      value={eventsQuery}
                      onChange={(e) => setEventsQuery(e.target.value)}
                      placeholder="Filter by event info..."
                      className="input h-9 w-64 text-[13px]"
                    />
                    <button type="submit" className="btn-ghost h-9 text-[13px]" disabled={eventsLoading}>
                      Filter
                    </button>
                  </form>
                }
              />
              {eventsError && <p className="mb-3 text-[13px] text-down">{eventsError}</p>}
              <div className="overflow-x-auto">
                <table className="w-full text-left text-[13px]">
                  <thead className="border-b border-line text-[11.5px] font-semibold uppercase tracking-wide text-ink-muted">
                    <tr>
                      <th className="py-2 pr-3">ID</th>
                      <th className="py-2 pr-3">Event</th>
                      <th className="py-2 pr-3">Org</th>
                      <th className="py-2 pr-3">Threat</th>
                      <th className="py-2 pr-3">Attrs</th>
                      <th className="py-2 pr-3">TLP</th>
                      <th className="py-2 pr-3">Date</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line/60">
                    {events.map((ev) => (
                      <tr
                        key={ev.id}
                        onClick={() => void openEvent(ev.id)}
                        className="cursor-pointer hover:bg-card-2/60"
                      >
                        <td className="py-2.5 pr-3 tabular-nums text-ink-muted">#{ev.id}</td>
                        <td className="py-2.5 pr-3 font-medium text-ink">
                          {ev.info || "(untitled)"}
                          {!ev.published && (
                            <span className="ml-2 rounded bg-card-2 px-1.5 py-0.5 text-[10.5px] text-ink-muted">
                              draft
                            </span>
                          )}
                        </td>
                        <td className="py-2.5 pr-3 text-ink-muted">{ev.org || "-"}</td>
                        <td className={`py-2.5 pr-3 font-medium ${THREAT_STYLE[ev.threatLevel] ?? "text-ink-muted"}`}>
                          {ev.threatLevel}
                        </td>
                        <td className="py-2.5 pr-3 tabular-nums text-ink-muted">{ev.attributeCount}</td>
                        <td className="py-2.5 pr-3">
                          <TlpBadge tlp={ev.tlp} />
                        </td>
                        <td className="py-2.5 pr-3 tabular-nums text-ink-muted">{ev.date}</td>
                      </tr>
                    ))}
                    {!eventsLoading && events.length === 0 && (
                      <tr>
                        <td colSpan={7} className="py-8 text-center text-ink-muted">
                          No MISP events match this filter or clearance.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </Card>
          ) : (
            <Card>
              <CardHead
                title="Live attribute search"
                sub={
                  searchHidden > 0
                    ? `${searchRows.length} match(es) · ${searchHidden} hidden by your TLP clearance`
                    : "Query IPs, domains, URLs, or file hashes directly against MISP"
                }
                filters={
                  <form
                    className="flex flex-wrap items-center gap-2"
                    onSubmit={(e) => {
                      e.preventDefault();
                      void runSearch();
                    }}
                  >
                    <input
                      value={searchQ}
                      onChange={(e) => setSearchQ(e.target.value)}
                      placeholder="e.g. 1.2.3.4, example.com, sha256..."
                      className="input h-9 w-80 text-[13px]"
                    />
                    <button type="submit" className="btn-primary h-9 inline-flex items-center gap-1.5 text-[13px]" disabled={searchLoading}>
                      <Search className="h-3.5 w-3.5" />
                      {searchLoading ? "Searching..." : "Search"}
                    </button>
                  </form>
                }
              />
              {searchError && <p className="mb-3 text-[13px] text-down">{searchError}</p>}
              <div className="overflow-x-auto">
                <table className="w-full text-left text-[13px]">
                  <thead className="border-b border-line text-[11.5px] font-semibold uppercase tracking-wide text-ink-muted">
                    <tr>
                      <th className="py-2 pr-3">Type</th>
                      <th className="py-2 pr-3">Value</th>
                      <th className="py-2 pr-3">Category</th>
                      <th className="py-2 pr-3">IDS</th>
                      <th className="py-2 pr-3">Event</th>
                      <th className="py-2 pr-3">TLP</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line/60">
                    {searchRows.map((a) => (
                      <tr key={a.id} className="hover:bg-card-2/40">
                        <td className="py-2 pr-3 font-mono text-[12px] text-accent">{a.type}</td>
                        <td className="py-2 pr-3 font-mono text-[12.5px] text-ink">{a.value}</td>
                        <td className="py-2 pr-3 text-ink-muted">{a.category}</td>
                        <td className="py-2 pr-3 text-ink-muted">{a.toIds ? "yes" : "no"}</td>
                        <td className="py-2 pr-3 text-ink-muted">
                          {a.eventId ? (
                            <button
                              type="button"
                              className="underline decoration-line hover:text-ink"
                              onClick={() => void openEvent(a.eventId!)}
                            >
                              #{a.eventId} {a.eventInfo}
                            </button>
                          ) : (
                            "-"
                          )}
                        </td>
                        <td className="py-2 pr-3">
                          <TlpBadge tlp={a.tlp} />
                        </td>
                      </tr>
                    ))}
                    {!searchLoading && searchRows.length === 0 && (
                      <tr>
                        <td colSpan={6} className="py-8 text-center text-ink-muted">
                          {lastSearchQ
                            ? `No MISP attributes matched "${lastSearchQ}".${
                                status?.eventCount === 0
                                  ? " This MISP instance currently has 0 events — push indicators from Argus or enable feeds inside MISP."
                                  : ""
                              }`
                            : "Enter at least 2 characters to search MISP attributes."}
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </Card>
          )}
        </>
      )}

      {/* Event detail drawer */}
      {(detailLoading || selectedEvent) && (
        <div className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-[1px]">
          <div className="flex h-full w-full max-w-2xl flex-col border-l border-line bg-card shadow-2xl">
            <div className="flex items-start justify-between gap-3 border-b border-line p-5">
              <div>
                <h2 className="text-[16px] font-semibold text-ink">
                  {detailLoading ? "Loading event..." : `Event #${selectedEvent?.id}: ${selectedEvent?.info}`}
                </h2>
                {selectedEvent && (
                  <div className="mt-1.5 flex flex-wrap items-center gap-2 text-[12px] text-ink-muted">
                    <TlpBadge tlp={selectedEvent.tlp} />
                    <span>{selectedEvent.org}</span>
                    <span>·</span>
                    <span>{selectedEvent.threatLevel}</span>
                    <span>·</span>
                    <span>{selectedEvent.analysis}</span>
                  </div>
                )}
              </div>
              <button type="button" onClick={() => setSelectedEvent(null)} aria-label="Close detail">
                <X className="h-5 w-5 text-ink-muted hover:text-ink" />
              </button>
            </div>
            <div className="flex-1 overflow-y-auto p-5">
              {selectedEvent && selectedEvent.tags.length > 0 && (
                <div className="mb-4 flex flex-wrap gap-1.5">
                  {selectedEvent.tags.map((t) => (
                    <span key={t} className="rounded bg-card-2 px-2 py-0.5 text-[11px] text-ink-muted">
                      {t}
                    </span>
                  ))}
                </div>
              )}
              {selectedEvent && (
                <table className="w-full text-left text-[12.5px]">
                  <thead className="border-b border-line text-[11px] uppercase text-ink-muted">
                    <tr>
                      <th className="py-1.5 pr-2">Type</th>
                      <th className="py-1.5 pr-2">Value</th>
                      <th className="py-1.5 pr-2">IDS</th>
                      <th className="py-1.5">TLP</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line/60">
                    {selectedEvent.attributes.map((a) => (
                      <tr key={a.id}>
                        <td className="py-1.5 pr-2 font-mono text-accent">{a.type}</td>
                        <td className="py-1.5 pr-2 font-mono text-ink break-all">{a.value}</td>
                        <td className="py-1.5 pr-2 text-ink-muted">{a.toIds ? "yes" : "no"}</td>
                        <td className="py-1.5">
                          <TlpBadge tlp={a.tlp} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Push modal */}
      {showPush && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-[1px]">
          <div className="w-full max-w-md rounded-card border border-line bg-card p-6 shadow-2xl">
            <div className="flex items-center justify-between">
              <h2 className="text-[16px] font-semibold text-ink">Push indicators to MISP</h2>
              <button type="button" onClick={() => setShowPush(false)} aria-label="Close modal">
                <X className="h-5 w-5 text-ink-muted hover:text-ink" />
              </button>
            </div>
            <p className="mt-1 text-[12.5px] text-ink-muted">
              Only redistributable or analyst-authored indicators meeting your policy leave Argus. TLP:RED is never pushed.
            </p>
            <div className="mt-4 space-y-3 text-[13px]">
              <label className="block">
                <span className="text-ink-muted">Minimum priority score (0-100)</span>
                <input
                  type="number"
                  min={0}
                  max={100}
                  value={pushScore}
                  onChange={(e) => setPushScore(Number(e.target.value))}
                  className="input mt-1 w-full"
                />
              </label>
              <label className="block">
                <span className="text-ink-muted">Maximum TLP</span>
                <select value={pushTlp} onChange={(e) => setPushTlp(e.target.value)} className="input mt-1 w-full">
                  <option value="TLP:CLEAR">TLP:CLEAR</option>
                  <option value="TLP:GREEN">TLP:GREEN</option>
                  <option value="TLP:AMBER">TLP:AMBER</option>
                  <option value="TLP:AMBER+STRICT">TLP:AMBER+STRICT</option>
                </select>
              </label>
              <label className="block">
                <span className="text-ink-muted">Distribution</span>
                <select value={pushDist} onChange={(e) => setPushDist(Number(e.target.value))} className="input mt-1 w-full">
                  <option value={0}>0 — Your organization only</option>
                  <option value={1}>1 — This community only</option>
                  <option value={2}>2 — Connected communities</option>
                  <option value={3}>3 — All communities</option>
                </select>
              </label>
              <label className="flex items-center gap-2 text-ink-muted">
                <input
                  type="checkbox"
                  checked={pushPublish}
                  onChange={(e) => setPushPublish(e.target.checked)}
                />
                Publish created events immediately
              </label>
            </div>
            <div className="mt-5 flex justify-end gap-2">
              <button type="button" className="btn-ghost" onClick={() => setShowPush(false)}>
                Cancel
              </button>
              <button type="button" className="btn-primary" disabled={busyPush} onClick={() => void runPush()}>
                {busyPush ? "Pushing..." : "Push now"}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
