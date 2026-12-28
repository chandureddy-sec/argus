import { lazy, Suspense, useEffect, useState } from "react";
import { BrowserRouter, Link, Route, Routes, useLocation } from "react-router-dom";
import Sidebar from "./components/Sidebar";
import Topbar from "./components/Topbar";
import { useApi, type Me } from "./lib/api";
import { CrumbsProvider, usePage } from "./lib/page";
import { ThemeProvider } from "./lib/theme";
import Login from "./pages/Login";
import Reports from "./pages/Reports";

// Route-level code splitting: keeps the initial bundle lean (docs/architecture/CONSTRAINTS.md).
const Assets = lazy(() => import("./pages/Assets"));
const Attack = lazy(() => import("./pages/Attack"));
const EntityView = lazy(() => import("./pages/EntityView"));
const Landscape = lazy(() => import("./pages/Landscape"));
const SearchPage = lazy(() => import("./pages/SearchPage"));
const VulnView = lazy(() => import("./pages/VulnView"));
const Vulnerabilities = lazy(() => import("./pages/Vulnerabilities"));
const Blocklist = lazy(() => import("./pages/Blocklist"));
const Alerts = lazy(() => import("./pages/Alerts"));
const Detections = lazy(() => import("./pages/Detections"));
const Endpoints = lazy(() => import("./pages/Endpoints"));
const Events = lazy(() => import("./pages/Events"));
const Integrations = lazy(() => import("./pages/Integrations"));
const BulkCheck = lazy(() => import("./pages/BulkCheck"));
const Cases = lazy(() => import("./pages/Cases"));
const CaseView = lazy(() => import("./pages/CaseView"));
const Compare = lazy(() => import("./pages/Compare"));
const FeedForm = lazy(() => import("./pages/FeedForm"));
const Feeds = lazy(() => import("./pages/Feeds"));
const FeedView = lazy(() => import("./pages/FeedView"));
const Indicators = lazy(() => import("./pages/Indicators"));
const IndicatorView = lazy(() => import("./pages/IndicatorView"));
const Job = lazy(() => import("./pages/Job"));
const Monitors = lazy(() => import("./pages/Monitors"));
const NewScan = lazy(() => import("./pages/NewScan"));
const ScanView = lazy(() => import("./pages/ScanView"));
const Scans = lazy(() => import("./pages/Scans"));
const Settings = lazy(() => import("./pages/Settings"));
const Verify = lazy(() => import("./pages/Verify"));
const Assistant = lazy(() => import("./pages/Assistant"));
const CodeQuality = lazy(() => import("./pages/CodeQuality"));
const Misp = lazy(() => import("./pages/Misp"));
const Lookalikes = lazy(() => import("./pages/Lookalikes"));
const Products = lazy(() => import("./pages/Products"));

function NotFound() {
  usePage("Not found");
  return (
    <div className="mx-auto max-w-lg px-6 py-24 text-center">
      <p className="text-[56px] font-bold text-ink-faint">404</p>
      <p className="mt-2 text-ink-muted">This page doesn't exist.</p>
      <Link to="/" className="btn-primary mt-6">
        Back to the dashboard
      </Link>
    </div>
  );
}

const COLLAPSE_KEY = "argus.sidebar.collapsed";

function Shell() {
  const [menu, setMenu] = useState(false);
  // Desktop sidebar collapse: a compact icon rail vs the full labelled sidebar.
  // Persisted locally; only affects the lg layout (the mobile drawer is unaffected).
  const [collapsed, setCollapsed] = useState(() => {
    try {
      return localStorage.getItem(COLLAPSE_KEY) === "1";
    } catch {
      return false;
    }
  });
  const [crumbs, setCrumbs] = useState<string[]>(["Overview"]);
  const me = useApi<Me>("me").data;
  const loc = useLocation();
  useEffect(() => setMenu(false), [loc.pathname]); // close the phone menu after navigating
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && setMenu(false);
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
  const toggleCollapsed = () =>
    setCollapsed((c) => {
      const next = !c;
      try {
        localStorage.setItem(COLLAPSE_KEY, next ? "1" : "0");
      } catch {
        /* storage unavailable (private mode) — collapse still works for the session */
      }
      return next;
    });
  return (
    <CrumbsProvider set={setCrumbs}>
      <div className="min-h-full">
        <Sidebar open={menu} onClose={() => setMenu(false)} me={me} collapsed={collapsed} onToggle={toggleCollapsed} />
        <div className={`flex min-h-full flex-col transition-[padding] duration-200 ${collapsed ? "lg:pl-[64px]" : "lg:pl-[240px]"}`}>
          <Topbar onMenu={() => setMenu(true)} me={me} crumbs={crumbs} />
          <main className="flex-1">
            <Suspense fallback={null}>
              <Routes>
                <Route path="/" element={<Reports />} />
                <Route path="/scans" element={<Scans me={me} />} />
                <Route path="/scans/new" element={<NewScan me={me} />} />
                <Route path="/scans/job/:id" element={<Job me={me} />} />
                <Route path="/scans/view/:ref" element={<ScanView me={me} />} />
                <Route path="/scans/compare" element={<Compare />} />
                <Route path="/monitors" element={<Monitors me={me} />} />
                <Route path="/assets" element={<Assets />} />
                <Route path="/verify" element={<Verify me={me} />} />
                <Route path="/bulk" element={<BulkCheck me={me} />} />
                <Route path="/indicators" element={<Indicators />} />
                <Route path="/indicators/:id" element={<IndicatorView me={me} />} />
                <Route path="/blocklist" element={<Blocklist me={me} />} />
                <Route path="/alerts" element={<Alerts me={me} />} />
                <Route path="/endpoints" element={<Endpoints me={me} />} />
                <Route path="/integrations" element={<Integrations me={me} />} />
                <Route path="/cases" element={<Cases me={me} />} />
                <Route path="/cases/:id" element={<CaseView me={me} />} />
                <Route path="/feeds" element={<Feeds me={me} />} />
                <Route path="/feeds/new" element={<FeedForm me={me} />} />
                <Route path="/feeds/:name" element={<FeedView me={me} />} />
                <Route path="/feeds/:name/edit" element={<FeedForm me={me} />} />
                <Route path="/settings" element={<Settings />} />
                <Route path="/audit" element={<Settings initialTab="audit" />} />
                <Route path="/code-quality" element={<CodeQuality me={me} />} />
                <Route path="/landscape" element={<Landscape />} />
                <Route path="/vulnerabilities" element={<Vulnerabilities />} />
                <Route path="/vulnerabilities/:cve" element={<VulnView me={me} />} />
                <Route path="/attack" element={<Attack />} />
                <Route path="/misp" element={<Misp me={me} />} />
                <Route path="/detections" element={<Detections me={me} />} />
                <Route path="/events" element={<Events me={me} />} />
                <Route path="/products" element={<Products me={me} />} />
                <Route path="/lookalikes" element={<Lookalikes me={me} />} />
                <Route path="/assistant" element={<Assistant me={me} />} />
                <Route path="/entities/:ref" element={<EntityView />} />
                <Route path="/search" element={<SearchPage />} />
                <Route path="*" element={<NotFound />} />
              </Routes>
            </Suspense>
          </main>
        </div>
      </div>
    </CrumbsProvider>
  );
}

export default function App() {
  return (
    <ThemeProvider>
      <BrowserRouter basename="/app">
        <Routes>
          <Route path="/login" element={<Login />} />
          <Route path="*" element={<Shell />} />
        </Routes>
      </BrowserRouter>
    </ThemeProvider>
  );
}
