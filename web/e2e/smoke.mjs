// Live smoke & E2E verification for Argus (zero extra package.json deps).
// Run against a running stack:  node web/e2e/smoke.mjs
// Optional authenticated checks: ARGUS_USER=admin ARGUS_PASS=... node web/e2e/smoke.mjs
import { chromium } from "playwright";

const BASE = process.env.ARGUS_URL || "http://127.0.0.1:8000";
const USER = process.env.ARGUS_USER || "";
const PASS = process.env.ARGUS_PASS || "";
const ROUTES = [
  "/app/login",
  "/app/",
  "/app/scans/new",
  "/app/code-quality",
  "/app/misp",
  "/app/events",
  "/app/alerts",
  "/app/indicators",
];

function parseRgb(str) {
  const m = str.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)/);
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
}

function luminance([r, g, b]) {
  const f = (c) => {
    const x = c / 255;
    return x <= 0.03928 ? x / 12.92 : Math.pow((x + 0.055) / 1.055, 2.4);
  };
  return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
}

function contrastRatio(c1, c2) {
  const l1 = luminance(c1);
  const l2 = luminance(c2);
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}

const browser = await chromium.launch({ headless: true });
const page = await browser.newPage();
const consoleErrors = [];
const pageErrors = [];

page.on("console", (msg) => {
  if (msg.type() === "error") consoleErrors.push(msg.text());
});
page.on("pageerror", (err) => pageErrors.push(String(err)));

try {
  const ready = await page.request.get(`${BASE}/readyz`);
  if (ready.status() !== 200) throw new Error(`/readyz returned ${ready.status()}`);

  if (USER && PASS) {
    await page.goto(`${BASE}/app/login`, { waitUntil: "networkidle" });
    await page.locator('input[type="text"], input[name="username"]').first().fill(USER);
    await page.locator('input[type="password"]').first().fill(PASS);
    await page.locator('button[type="submit"]').first().click();
    await page.waitForURL((u) => !u.pathname.endsWith("/login"), { timeout: 10000 });
    console.log("AUTH_LOGIN=OK");
  }

  for (const r of ROUTES) {
    const resp = await page.goto(`${BASE}${r}`, { waitUntil: "networkidle" });
    if (!resp || resp.status() >= 400) {
      throw new Error(`Route ${r} returned ${resp ? resp.status() : "no response"}`);
    }
    const colors = await page.evaluate(() => ({
      bg: getComputedStyle(document.body).backgroundColor,
      fg: getComputedStyle(document.body).color,
    }));
    const bg = parseRgb(colors.bg);
    const fg = parseRgb(colors.fg);
    const ratio = bg && fg ? contrastRatio(bg, fg) : null;
    if (ratio !== null && ratio < 4.5) {
      throw new Error(`WCAG AA contrast failed on ${r}: ${ratio.toFixed(2)}:1`);
    }
    console.log(
      `OK ${r} -> ${page.url()} (status=${resp.status()}, contrast=${ratio ? ratio.toFixed(2) : "n/a"}:1)`,
    );
  }

  if (USER && PASS) {
    // Keyboard triage check on Dashboard DataTable
    await page.goto(`${BASE}/app/`, { waitUntil: "networkidle" });
    await page.keyboard.press("/");
    const focusedTag = await page.evaluate(() => document.activeElement?.tagName);
    if (focusedTag !== "INPUT") {
      throw new Error(`Expected '/' to focus filter input, got ${focusedTag}`);
    }
    await page.keyboard.press("Escape");
    await page.keyboard.press("j");
    console.log("KEYBOARD_TRIAGE=OK");
  }

  if (consoleErrors.length) throw new Error(`Console errors: ${consoleErrors.join(" | ")}`);
  if (pageErrors.length) throw new Error(`Page errors: ${pageErrors.join(" | ")}`);
  console.log("PLAYWRIGHT_SMOKE=OK");
} finally {
  await browser.close();
}
