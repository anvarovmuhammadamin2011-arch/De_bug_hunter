/**
 * Records a real 60-second-style walkthrough video of DebugHunter:
 * landing -> register (+ free trial key) -> generate key -> live demo scan
 * -> AI report -> JWT finding. Writes the raw WebM + a timestamps JSON so
 * the middle "waiting for scan" segment can be cut out with ffmpeg.
 *
 * Usage: node scripts/record-demo.mjs
 * Prereqs: backend on :4100 (npm run server), frontend on :5173 (npm run dev),
 *          backend .env has GEMINI_API_KEY for Gemini-branded reports.
 */
import { chromium } from "playwright-core";
import { mkdirSync, writeFileSync, existsSync, readdirSync } from "node:fs";
import { join } from "node:path";

const OUT_DIR = join(process.env.TEMP || ".", "dh-recording");
mkdirSync(OUT_DIR, { recursive: true });
const MARKS = [];
const t0 = Date.now();
const mark = (name) => { const s = (Date.now() - t0) / 1000; MARKS.push({ name, at: Math.round(s * 10) / 10 }); console.log(`[${s.toFixed(1)}s] ${name}`); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const exe = process.env.PLAYWRIGHT_CHROMIUM_PATH || [
  join(process.env.LOCALAPPDATA || "", "ms-playwright", "chromium-1254", "chrome-win64", "chrome.exe"),
  join(process.env.LOCALAPPDATA || "", "ms-playwright", "chromium-1234", "chrome-win64", "chrome.exe"),
].find((p) => existsSync(p));

const browser = await chromium.launch({ executablePath: exe, headless: true });
const context = await browser.newContext({
  viewport: { width: 1280, height: 720 },
  recordVideo: { dir: OUT_DIR, size: { width: 1280, height: 720 } },
});
const page = await context.newPage();
mark("start");

// 1) Landing + hero demo card
await page.goto("http://127.0.0.1:5173/", { waitUntil: "domcontentloaded" });
await sleep(2500);
await page.evaluate(() => document.querySelector("#demo")?.scrollIntoView({ behavior: "smooth", block: "center" }));
await sleep(2500);
mark("landing-shown");

// 2) Register -> free trial key screen
await page.goto("http://127.0.0.1:5173/register", { waitUntil: "domcontentloaded" });
await sleep(1200);
const email = `video${Date.now()}@t.local`;
await page.getByPlaceholder("Your name").fill("Demo Viewer");
await page.locator('input[type="email"]').fill(email);
await page.locator('input[type="password"]').fill("password123");
await page.getByRole("checkbox").check();
await page.getByRole("button", { name: /Create Account/i }).click();
await page.getByText(/free trial key is ready/i).waitFor({ timeout: 15000 });
mark("trial-key-shown");
await sleep(3500);
await page.getByRole("button", { name: /Continue to Dashboard/i }).click();
await page.waitForTimeout(1500);
mark("dashboard");

// 3) Generate a key
await page.getByRole("button", { name: /Generate One-Time API Key/i }).click();
await page.getByText(/READY TO CONNECT/i).waitFor({ timeout: 15000 }).catch(() => {});
mark("key-generated");
await sleep(2000);

// 4) Run the real demo scan (live monitor)
await page.getByRole("button", { name: /Run Real Scan on Demo App/i }).click();
mark("scan-clicked");
await page.getByText(/brute-force probe/i).waitFor({ timeout: 30000 }).catch(() => {});
await sleep(9000); // logs streaming on camera
mark("scan-running-shown");

// wait for completion (this idle part gets CUT in post-production)
await page.getByRole("button", { name: /View AI Security Report/i }).first().waitFor({ timeout: 240000 });
mark("scan-complete");

// 5) Report + JWT finding
await page.getByRole("button", { name: /View AI Security Report/i }).first().click();
await page.getByText(/Vulnerability Explorer/i).waitFor({ timeout: 20000 });
await sleep(2500);
mark("report-open");
const jwtBtn = page.getByRole("button", { name: /Weak JWT|Forged JWT|JWT/i }).first();
await jwtBtn.scrollIntoViewIfNeeded().catch(() => {});
await jwtBtn.click().catch(() => {});
await sleep(3000);
await page.evaluate(() => window.scrollBy(0, 320));
await sleep(2500);
mark("jwt-finding-shown");

await context.close();
await browser.close();
writeFileSync(join(OUT_DIR, "marks.json"), JSON.stringify(MARKS, null, 2));
const video = readdirSync(OUT_DIR).find((f) => f.endsWith(".webm"));
console.log("VIDEO:", video ? join(OUT_DIR, video) : "none found");
console.log("MARKS:", JSON.stringify(MARKS));
