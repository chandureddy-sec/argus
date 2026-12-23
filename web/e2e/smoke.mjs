// Lightweight live smoke verification for Argus (zero extra package.json deps).
// Run against a running stack:  npx --yes playwright test web/e2e/smoke.mjs
// or directly via Node if playwright is installed globally:  node web/e2e/smoke.mjs
import { chromium } from "playwright";

const BASE = process.env.ARGUS_URL || "http://127.0.0.1:8000";
const ROUTES = ["/app/login", "/app/", "/app/scans/new", "/app/code-quality", "/app/events", "/app/alerts"];

const browser = await chromium.launch({ headless: true });
const page = await browser.newPage();
const consoleErrors = [];
const pageErrors = [];

page.on("console", (msg) => {
  if (msg.type() === "error") consoleErrors.push(msg.text());
});
page.on("pageerror", (err) => pageErrors.push(String(err)));

try {
  // Unauthenticated /readyz health check
  const ready = await page.request.get(`${BASE}/readyz`);
  if (ready.status() !== 200) throw new Error(`/readyz returned ${ready.status()}`);

  for (const r of ROUTES) {
    const resp = await page.goto(`${BASE}${r}`, { waitUntil: "networkidle" });
    if (!resp || resp.status() >= 400) {
      throw new Error(`Route ${r} returned ${resp ? resp.status() : "no response"}`);
    }
    const bg = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
    console.log(`OK ${r} -> ${page.url()} (status=${resp.status()}, bg=${bg})`);
  }

  if (consoleErrors.length) throw new Error(`Console errors: ${consoleErrors.join(" | ")}`);
  if (pageErrors.length) throw new Error(`Page errors: ${pageErrors.join(" | ")}`);
  console.log("PLAYWRIGHT_SMOKE=OK");
} finally {
  await browser.close();
}
