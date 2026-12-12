import cors from "cors";
import express, { type NextFunction, type Request, type Response } from "express";
import { spawn, type ChildProcess } from "node:child_process";
import { existsSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { analyzeWithAI } from "./ai.js";
import {
  generateAuditKey, getKeyById, getKeyBySecret, getReportByKeyId, listKeys,
  maskHint, maskKey, newId, saveReport, setKeyStatus,
} from "./db.js";
import { passiveHeaderAudit } from "./passive.js";
import { runScanner } from "./scanner.js";
import { envAllowsPrivateTargets } from "./ssrf.js";
import type {
  HandshakeBody, KeyStatus, ScanLog, ScanReportData, ScanState, ScanStep,
} from "./types.js";

// Load .env (GEMINI_API_KEY, SERVER_PORT, …) when present. No-op if missing.
try { process.loadEnvFile(); } catch { /* .env optional */ }

const PORT = Number(process.env.SERVER_PORT || process.env.PORT || 4000);
const app = express();

app.use(cors({
  origin: (origin, cb) => {
    if (!origin || /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin)) return cb(null, true);
    return cb(null, true); // local-dev tool: allow any origin, target apps are local too
  },
}));
app.use(express.json({ limit: "1mb" }));

const scans = new Map<string, ScanState>();
const demoChildren = new Map<string, ChildProcess>();

const STEP_DEFS = [
  { id: "handshake", label: "Handshake & Key Validation" },
  { id: "mapping", label: "Endpoint Mapping" },
  { id: "auth_probe", label: "Auth & Rate-Limit Probe" },
  { id: "access_probe", label: "Unauthenticated Access Check" },
  { id: "injection_probe", label: "Header & Injection Check" },
  { id: "ai_synthesis", label: "AI Patch Synthesis" },
  { id: "completed", label: "Completed" },
];

function freshSteps(): ScanStep[] {
  return STEP_DEFS.map((s) => ({ id: s.id, label: s.label, status: "pending" as const }));
}

function logOf(scan: ScanState) {
  return (level: ScanLog["level"], text: string) => {
    scan.logs.push({ ts: new Date().toLocaleTimeString("en-GB", { hour12: false }), level, text });
    console.log(`[scan ${scan.keyId.slice(0, 8)}] ${text}`);
  };
}

function setStep(scan: ScanState, id: string, detail?: string) {
  for (const s of scan.steps) {
    if (s.id === id) { s.status = "running"; if (detail) s.detail = detail; }
    else if (s.status === "running") s.status = "done";
  }
}
function completeStep(scan: ScanState, id: string, detail?: string) {
  const s = scan.steps.find((x) => x.id === id);
  if (s) { s.status = "done"; if (detail) s.detail = detail; }
}

async function runScanForKey(keyId: string, body: HandshakeBody): Promise<void> {
  const scan = scans.get(keyId);
  if (!scan) return;
  const log = logOf(scan);
  const progress = { setStep: (id: string, detail?: string) => setStep(scan, id, detail), log };
  try {
    setStep(scan, "handshake");
    log("ok", `key validated · target ${body.baseUrl}`);
    completeStep(scan, "handshake", "one-time key accepted, locked to SCANNING");
    setStep(scan, "mapping");
    const routes = (body.routes ?? []).map((r) => ({
      method: String(r.method || "GET").toUpperCase(),
      path: String(r.path || "/"),
      middlewares: Array.isArray(r.middlewares) ? r.middlewares.map(String) : [],
    }));
    log("info", `SDK reported ${routes.length} routes: ${routes.slice(0, 6).map((r) => `${r.method} ${r.path}`).join(", ")}${routes.length > 6 ? " …" : ""}`);
    completeStep(scan, "mapping", `${routes.length} routes received`);

    // SSRF policy: private targets only when explicitly enabled (local dev)
    // or when this backend spawned the demo target itself (loopback child).
    const allowPrivate = envAllowsPrivateTargets() || demoChildren.has(keyId);
    const result = await runScanner(body.baseUrl, routes, progress, { allowPrivate });
    completeStep(scan, "auth_probe"); completeStep(scan, "access_probe"); completeStep(scan, "injection_probe"); completeStep(scan, "headers_probe");

    setStep(scan, "ai_synthesis");
    log("info", `probe phase done: ${result.findings.length} raw finding(s), ${result.checksRun} checks run — handing off to AI analyst`);
    const ai = await analyzeWithAI(result.findings);
    log(ai.aiProvider.startsWith("gemini") ? "ok" : "warn", `AI analyst finished (${ai.aiProvider}) · score ${ai.securityScore}/100`);

    const report: ScanReportData = {
      id: newId(),
      auditKeyId: keyId,
      targetUrl: body.baseUrl,
      securityScore: ai.securityScore,
      discoveredEndpoints: routes,
      vulnerabilities: ai.vulnerabilities,
      executiveSummary: ai.executiveSummary,
      attackChain: ai.attackChain,
      remediationOrder: ai.remediationOrder,
      passedChecks: result.passedChecks,
      checksRun: result.checksRun,
      aiProvider: ai.aiProvider,
      createdAt: new Date().toISOString(),
    };
    saveReport(report);
    // Self-destruct: burn the key the moment the report is sealed.
    setKeyStatus(keyId, "EXPIRED", new Date().toISOString());
    scan.status = "EXPIRED";
    scan.report = report;
    completeStep(scan, "ai_synthesis", `${ai.vulnerabilities.length} finding(s) with patches`);
    setStep(scan, "completed");
    completeStep(scan, "completed", `score ${ai.securityScore}/100 · key burned`);
    log("crit", "report sealed · one-time key permanently EXPIRED (burned)");
    killDemoChild(keyId);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    scan.error = msg;
    scan.status = "READY"; // scan never produced a report — key stays reusable for a retry
    setKeyStatus(keyId, "READY");
    for (const s of scan.steps) if (s.status === "running") s.status = "error";
    log("crit", `scan failed: ${msg} — key returned to READY for retry`);
    killDemoChild(keyId);
  }
}

function killDemoChild(keyId: string): void {
  const child = demoChildren.get(keyId);
  if (child && !child.killed) {
    try { child.kill(); } catch { /* already gone */ }
    demoChildren.delete(keyId);
  }
}

/* ------------------------------- routes ------------------------------- */

app.get("/health", (_req, res) => {
  res.json({
    ok: true,
    service: "debughunter-backend",
    ai: process.env.GEMINI_API_KEY || process.env.GOOGLE_API_KEY ? "gemini" : "local-fallback",
    model: process.env.GEMINI_MODEL || "gemini-2.5-flash",
    time: new Date().toISOString(),
  });
});

app.post("/api/keys/generate", (req, res) => {
  const projectName = typeof req.body?.projectName === "string" ? req.body.projectName : "unnamed-project";
  const { auditKey: row, secret } = generateAuditKey(projectName);
  const serverUrl = `http://127.0.0.1:${PORT}`;
  res.status(201).json({
    id: row.id,
    key: secret,
    status: row.status,
    projectName: row.projectName,
    createdAt: row.createdAt,
    integration: {
      install: "npm install @debughunter/agent  # in this repo: use the local path below",
      code: `import express from "express";\nimport { debugHunterMiddleware } from "../sdk/debughunter-agent.js";\n\nconst app = express();\napp.use(debugHunterMiddleware({\n  apiKey: "${secret}",\n  serverUrl: "${serverUrl}",\n}));\napp.use(express.json());\n// …your routes…\napp.listen(3000); // handshake fires automatically`,
      note: "Run your app once — the SDK handshakes, the scan runs, and this key burns itself when the report seals.",
    },
  });
});

app.get("/api/keys", (_req, res) => {
  res.json({ keys: listKeys() });
});

app.post("/api/agent/handshake", (req, res) => {
  const secret = req.header("x-debughunter-key") || "";
  const row = secret ? getKeyBySecret(secret) : null;
  if (!row || row.status !== "READY") {
    return res.status(403).json({ error: "API Key invalid or already expired" });
  }
  const body = req.body as HandshakeBody;
  if (!body?.baseUrl || typeof body.baseUrl !== "string") {
    return res.status(400).json({ error: "Missing baseUrl" });
  }
  // Lock immediately so the key cannot be used concurrently.
  setKeyStatus(row.id, "SCANNING");
  const scan: ScanState = {
    keyId: row.id, status: "SCANNING", steps: freshSteps(), logs: [], report: null,
  };
  scans.set(row.id, scan);
  void runScanForKey(row.id, body);
  return res.status(202).json({ scanId: row.id, keyId: row.id, status: "SCANNING" as KeyStatus });
});

app.get("/api/scans/:keyId/status", (req, res) => {
  const keyId = req.params.keyId;
  const row = getKeyById(keyId);
  if (!row) return res.status(404).json({ error: "Key not found" });
  const live = scans.get(keyId);
  const report = getReportByKeyId(keyId);
  if (live) {
    return res.json({
      keyId, status: row.status, keyMasked: maskHint(row.keyHint), projectName: row.projectName,
      steps: live.steps, logs: live.logs, report: live.report ?? report, error: live.error ?? null,
    });
  }
  // No in-memory scan (server restarted) — derive from persisted state.
  const steps: ScanStep[] = freshSteps().map((s) =>
    report ? { ...s, status: "done" as const } : { ...s, status: row.status === "SCANNING" ? "pending" as const : "pending" as const },
  );
  return res.json({
    keyId, status: row.status, keyMasked: maskHint(row.keyHint), projectName: row.projectName,
    steps, logs: [] as ScanLog[],
    report, error: row.status === "SCANNING" ? "Scan state lost on server restart; key was returned to READY." : null,
  });
});

app.get("/api/reports/:reportId", (req, res) => {
  // reportId may be a report id or a key id (frontend routes use keyId)
  const byKey = getReportByKeyId(req.params.reportId);
  if (byKey) return res.json({ report: byKey });
  return res.status(404).json({ error: "Report not found" });
});

async function runPassiveScanForKey(keyId: string, targetUrl: string): Promise<void> {
  const scan = scans.get(keyId);
  if (!scan) return;
  const log = logOf(scan);
  try {
    setStep(scan, "handshake");
    log("ok", `passive audit requested for ${targetUrl} — single GET only, no active probes`);
    completeStep(scan, "handshake", "passive mode (no SDK handshake needed)");
    setStep(scan, "mapping");
    log("info", "skipping route discovery in passive mode (would enumerate a third-party site)");
    completeStep(scan, "mapping", "skipped — passive mode");
    setStep(scan, "auth_probe");
    completeStep(scan, "auth_probe", "skipped — passive mode");
    setStep(scan, "access_probe");
    completeStep(scan, "access_probe", "skipped — passive mode");
    setStep(scan, "injection_probe");
    completeStep(scan, "injection_probe", "headers only");
    log("info", "fetching target homepage and inspecting response headers (cookies, CSP, HSTS, frame options)…");
    const result = await passiveHeaderAudit(targetUrl, envAllowsPrivateTargets());
    log(result.vulnerabilities.length ? "warn" : "ok", `header audit done: ${result.vulnerabilities.length} finding(s), ${result.checksRun} checks`);
    setStep(scan, "ai_synthesis");
    const report: ScanReportData = {
      id: newId(),
      auditKeyId: keyId,
      targetUrl,
      securityScore: result.securityScore,
      discoveredEndpoints: [{ method: "GET", path: "/", middlewares: [] }],
      vulnerabilities: result.vulnerabilities,
      passedChecks: result.passedChecks,
      checksRun: result.checksRun,
      aiProvider: "passive headers-only audit (single GET — no active probes sent)",
      createdAt: new Date().toISOString(),
    };
    saveReport(report);
    setKeyStatus(keyId, "EXPIRED", new Date().toISOString());
    scan.status = "EXPIRED";
    scan.report = report;
    completeStep(scan, "ai_synthesis", `${result.vulnerabilities.length} header finding(s)`);
    setStep(scan, "completed");
    completeStep(scan, "completed", `header score ${result.securityScore}/100 · key burned`);
    log("warn", `passive report sealed · score ${result.securityScore}/100 (headers only) · key burned`);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    scan.error = msg;
    scan.status = "READY";
    setKeyStatus(keyId, "READY");
    log("crit", `passive audit failed: ${msg}`);
  }
}

/**
 * Passive header audit for ANY public URL: mints a one-time key internally,
 * makes exactly one GET request, scores response headers/cookies only.
 * No brute-force, injection or access-control probes are ever sent here.
 */
app.post("/api/scans/passive", (req, res) => {
  const targetUrl = typeof req.body?.targetUrl === "string" ? req.body.targetUrl.trim() : "";
  let parsed: URL;
  try { parsed = new URL(targetUrl); } catch { return res.status(400).json({ error: "Invalid targetUrl" }); }
  if (!["http:", "https:"].includes(parsed.protocol)) return res.status(400).json({ error: "Only http/https URLs are supported" });
  const projectName = typeof req.body?.projectName === "string" && req.body.projectName.trim()
    ? req.body.projectName : `${parsed.hostname} (passive audit)`;
  const { auditKey: row, secret } = generateAuditKey(projectName);
  setKeyStatus(row.id, "SCANNING");
  scans.set(row.id, { keyId: row.id, status: "SCANNING", steps: freshSteps(), logs: [], report: null });
  void runPassiveScanForKey(row.id, parsed.toString());
  return res.status(202).json({ keyId: row.id, key: secret, keyMasked: maskKey(secret), status: "SCANNING" as KeyStatus, targetUrl: parsed.toString() });
});

/**
 * One-click real demo: mint a key, spawn the vulnerable demo app with the SDK
 * attached, and let the real handshake + scanner run. The demo child is killed
 * automatically when its scan completes.
 */
app.post("/api/demo/run-scan", async (req, res) => {
  const projectName = typeof req.body?.projectName === "string" && req.body.projectName.trim()
    ? req.body.projectName : "demo-vulnerable-app";
  const { auditKey: row, secret } = generateAuditKey(projectName);
  const port = await findFreePort(Math.max(4200, PORT + 100));
  const here = dirname(fileURLToPath(import.meta.url));
  const root = join(here, "..", "..");
  const demoEntry = join(root, "demo-vulnerable-app", "server.ts");

  const env = {
    ...process.env,
    DH_API_KEY: secret,
    DH_SERVER_URL: `http://127.0.0.1:${PORT}`,
    DEMO_PORT: String(port),
  };
  console.log(`[demo] spawning vulnerable app on :${port} with key ${maskKey(secret)}`);
  // Shell-free spawn via node --import tsx: robust on paths containing spaces (e.g. "Ai bug hunter").
  const child = spawn(process.execPath, ["--import", "tsx", demoEntry], {
    cwd: root, env, stdio: ["ignore", "pipe", "pipe"],
  });
  demoChildren.set(row.id, child);
  child.stdout?.on("data", (d: Buffer) => process.stdout.write(`[demo-app] ${d}`));
  child.stderr?.on("data", (d: Buffer) => process.stderr.write(`[demo-app] ${d}`));
  child.on("exit", (code) => {
    demoChildren.delete(row.id);
    if (code !== null && code !== 0) console.error(`[demo] app exited early (code ${code}) for key ${row.id}`);
  });

  const healthy = await waitForHealth(port, 20000);
  if (!healthy) {
    killDemoChild(row.id);
    return res.status(500).json({ error: `Demo app did not become healthy on port ${port}. Check backend logs.` });
  }
  return res.status(202).json({
    keyId: row.id, key: secret, keyMasked: maskKey(secret),
    baseUrl: `http://127.0.0.1:${port}`, demoPort: port, status: "SCANNING" as KeyStatus,
    note: "Demo app is starting; its SDK will handshake in ~2s, then the real scanner probes it. Poll /api/scans/:keyId/status.",
  });
});

// Single-service production mode (e.g. Render): serve the built frontend
// from dist/ when present. API routes above take precedence; unknown /api
// paths still get JSON 404, everything else falls back to the SPA index.
const distDir = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "dist");
if (existsSync(join(distDir, "index.html"))) {
  app.use(express.static(distDir));
  app.use((req, res, next) => {
    if (req.method !== "GET" || req.path.startsWith("/api/")) return next();
    return res.sendFile(join(distDir, "index.html"));
  });
  console.log(`[debughunter-backend] serving frontend from ${distDir}`);
}

app.use((_req, res) => res.status(404).json({ error: "Not found" }));
// eslint-disable-next-line @typescript-eslint/no-unused-vars
app.use((err: Error, _req: Request, res: Response, _next: NextFunction) => {
  console.error("[backend]", err);
  res.status(500).json({ error: "Internal server error" });
});

async function findFreePort(start: number): Promise<number> {
  const net = await import("node:net");
  for (let port = start; port < start + 50; port++) {
    const free = await new Promise<boolean>((resolve) => {
      const srv = net.createServer();
      srv.once("error", () => resolve(false));
      srv.listen(port, "127.0.0.1", () => srv.close(() => resolve(true)));
    });
    if (free) return port;
  }
  return start;
}

async function waitForHealth(port: number, timeoutMs: number): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const r = await fetch(`http://127.0.0.1:${port}/health`);
      if (r.ok) {
        const body = await r.json().catch(() => ({})) as { app?: string };
        if (body.app === "demo-vulnerable-app") return true;
      }
    } catch { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 400));
  }
  return false;
}

app.listen(PORT, () => {
  console.log(`[debughunter-backend] listening on http://127.0.0.1:${PORT}`);
  console.log(`[debughunter-backend] AI engine: ${process.env.GEMINI_API_KEY || process.env.GOOGLE_API_KEY ? `Gemini (${process.env.GEMINI_MODEL || "gemini-2.5-flash"})` : "local fallback — set GEMINI_API_KEY to enable Gemini patches"}`);
  console.log(`[debughunter-backend] scan id example: ${randomUUID().slice(0, 8)}…`);
});

export { maskKey };
