import cors from "cors";
import express, { type NextFunction, type Request, type Response } from "express";
import { spawn, type ChildProcess } from "node:child_process";
import { existsSync } from "node:fs";
import { createHmac, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { analyzeWithAI } from "./ai.js";
import {
  claimPaymentEvent, createUser, deleteKeyForUser, deleteKeyInternal, generateAuditKey, getKeyById, getKeyBySecret, getKeyByVerifyOf,
  getReportByKeyId, getUserByEmail, getUserById, hashKey, initDb, listKeysForUser, mintTrialKeyIfNone,
  maskHint, maskKey, newId, saveReport, setKeyStatus, setUserCiTokenHash, updateUserOAuth,
} from "./db.js";
import { crawlTarget } from "./crawler.js";
import { assertPublicTarget, pinnedFetch } from "./ssrf.js";
import { decryptSecret, encryptSecret, exchangeOAuthCode, getBearerUserId, hashPassword, oauthConfigured, oauthStartUrl, requireAuth, signToken, verifyPassword, type AuthenticatedRequest, type OAuthProvider } from "./auth.js";
import { passiveHeaderAudit } from "./passive.js";
import { scanGitHubRepo } from "./repo-scanner.js";
import { runScanner } from "./scanner.js";
import type { UrlFinding, UrlScanJob } from "./url-scanner.js";
import { matchScope } from "./scope.js";
import { enqueueScan, liveJob, queueFull } from "./scan-queue.js";
import { renderReportMarkdown } from "./scan-report.js";
import { createDomain, getDomainByUserHost, getDomainForUser, listDomainsForUser, markDomainVerified, hasVerifiedDomain, insertUrlScan, countActiveUrlScans, getUrlScan, listUrlScansForUser, failInterruptedUrlScans, type DomainRow, type UrlScanRow } from "./db.js";
import { ATTACK_CATALOG, catalogCoverage } from "./attack-catalog.js";
import { envAllowsPrivateTargets } from "./ssrf.js";
import type {
  DiscoveredRoute, HandshakeBody, KeyStatus, RawFinding, ScanLog, ScanReportData, ScanState, ScanStep,
} from "./types.js";

// Load .env (GEMINI_API_KEY, SERVER_PORT, …) when present. No-op if missing.
try { process.loadEnvFile(); } catch { /* .env optional */ }

const PORT = Number(process.env.SERVER_PORT || process.env.PORT || 4000);
const app = express();

app.set("trust proxy", 1);

// CORS: localhost dev origins + FRONTEND_ORIGIN only. Same-origin requests
// (Render single-service mode) don't need CORS at all.
const extraOrigin = process.env.FRONTEND_ORIGIN;
app.use(cors({
  origin: (origin, cb) => {
    if (!origin) return cb(null, true);
    if (/^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin)) return cb(null, true);
    if (extraOrigin && origin === extraOrigin) return cb(null, true);
    return cb(null, false);
  },
}));

// Security headers on every response (self-audit: our own surface should pass).
app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  if (req.path.startsWith("/api/")) {
    res.setHeader("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'");
    res.setHeader("X-Frame-Options", "DENY");
  } else {
    res.setHeader("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; img-src 'self' data:; font-src 'self' data: https://fonts.gstatic.com; connect-src 'self'; frame-ancestors 'none'");
    res.setHeader("X-Frame-Options", "DENY");
  }
  if (req.secure || req.header("x-forwarded-proto") === "https") {
    res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  }
  next();
});

// Capture raw body for webhook HMAC verification.
app.use(express.json({ limit: "1mb", verify: (req, _res, buf) => { (req as AuthenticatedRequest & { rawBody?: Buffer }).rawBody = buf; } }));

/** Minimal in-memory sliding-window rate limiter (per IP). */
function rateLimit(max: number, windowMs = 60_000) {
  const hits = new Map<string, number[]>();
  return (req: Request, res: Response, next: NextFunction) => {
    const key = req.ip || req.socket.remoteAddress || "unknown";
    const now = Date.now();
    const recent = (hits.get(key) ?? []).filter((t) => now - t < windowMs);
    recent.push(now);
    hits.set(key, recent);
    if (recent.length > max) {
      res.setHeader("Retry-After", String(Math.ceil(windowMs / 1000)));
      return res.status(429).json({ error: "Too many requests — slow down and retry shortly" });
    }
    return next();
  };
}

const scans = new Map<string, ScanState>();
const demoChildren = new Map<string, ChildProcess>();

/* Scan queue: at most DH_MAX_CONCURRENT_SCANS (default 3) active scans;
   the rest wait FIFO instead of stampeding the server. */
const MAX_CONCURRENT_SCANS = Math.max(1, Number(process.env.DH_MAX_CONCURRENT_SCANS || 3));
let activeScans = 0;
const scanWaiters: Array<() => void> = [];
async function withScanSlot<T>(scan: ScanState | undefined, fn: () => Promise<T>): Promise<T> {
  if (activeScans >= MAX_CONCURRENT_SCANS) {
    scan?.logs.push({ ts: new Date().toLocaleTimeString("en-GB", { hour12: false }), level: "info", text: `queued — waiting for a free scan slot (max ${MAX_CONCURRENT_SCANS} concurrent)` });
    await new Promise<void>((resolve) => scanWaiters.push(resolve));
  }
  activeScans++;
  try { return await fn(); } finally {
    activeScans--;
    scanWaiters.shift()?.();
  }
}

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
      attackCoverage: result.attackCoverage,
      aiProvider: ai.aiProvider,
      createdAt: new Date().toISOString(),
    };
    await saveReport(report);
    // Self-destruct: burn the key the moment the report is sealed.
    await setKeyStatus(keyId, "EXPIRED", new Date().toISOString());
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
    await setKeyStatus(keyId, "READY");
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

/** 120-technique attack catalog (which vectors auto-probe, which are manual-only). */
app.get("/api/attacks/catalog", (_req, res) => {
  res.json({ ...catalogCoverage(), attacks: ATTACK_CATALOG });
});

/* ------------------------------- auth ------------------------------- */
app.post("/api/auth/register", rateLimit(10), async (req, res) => {
  const email = typeof req.body?.email === "string" ? req.body.email.trim().toLowerCase() : "";
  const password = typeof req.body?.password === "string" ? req.body.password : "";
  const name = typeof req.body?.name === "string" && req.body.name.trim() ? req.body.name.trim().slice(0, 80) : null;
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ error: "Valid email is required" });
  if (password.length < 8) return res.status(400).json({ error: "Password must be at least 8 characters" });
  if (req.body?.acceptTerms !== true) return res.status(400).json({ error: "You must accept the Terms (confirm you only scan systems you own or have written permission to test)" });
  if (await getUserByEmail(email)) return res.status(409).json({ error: "An account with this email already exists — sign in instead" });
  const user = await createUser(email, name, hashPassword(password), true);
  // Free trial: exactly ONE trial key per account (abuse-guarded).
  const trial = await mintTrialKeyIfNone(user.id);
  return res.status(201).json({
    token: signToken(user),
    user: { id: user.id, email: user.email, name: user.name },
    ...(trial ? { trialKey: { id: trial.auditKey.id, key: trial.secret, keyMasked: maskKey(trial.secret) } } : {}),
  });
});

app.post("/api/auth/login", rateLimit(10), async (req, res) => {
  const email = typeof req.body?.email === "string" ? req.body.email.trim().toLowerCase() : "";
  const password = typeof req.body?.password === "string" ? req.body.password : "";
  const user = await getUserByEmail(email);
  if (!user || !verifyPassword(password, user.passwordHash)) return res.status(401).json({ error: "Invalid email or password" });
  return res.json({ token: signToken(user), user: { id: user.id, email: user.email, name: user.name } });
});

/* OAuth (GitHub / Google) — active only when client id+secret env vars are set. */
app.get("/api/auth/oauth/status", (_req, res) => {
  res.json({ github: oauthConfigured("github"), google: oauthConfigured("google") });
});
const oauthStates = new Map<string, number>();
function oauthStartHandler(provider: OAuthProvider) {
  return (req: AuthenticatedRequest, res: Response) => {
    if (!oauthConfigured(provider)) return res.status(503).json({ error: `OAuth is not configured — set ${provider === "github" ? "GITHUB_CLIENT_ID/GITHUB_CLIENT_SECRET" : "GOOGLE_CLIENT_ID/GOOGLE_CLIENT_SECRET"} on the server` });
    const state = randomUUID();
    oauthStates.set(state, Date.now() + 10 * 60 * 1000);
    // Canonical callback URL (register THIS in the OAuth app settings):
    const redirectUri = `${req.protocol}://${req.get("host")}/api/auth/${provider}/callback`;
    return res.redirect(oauthStartUrl(provider, redirectUri, state));
  };
}

function oauthCallbackHandler(provider: OAuthProvider) {
  return async (req: AuthenticatedRequest, res: Response) => {
    const frontendBase = process.env.FRONTEND_ORIGIN || `${req.protocol}://${req.get("host")}`;
    const fail = (msg: string) => res.redirect(`${frontendBase}/login?error=${encodeURIComponent(msg)}`);
    if (!oauthConfigured(provider)) return fail("OAuth is not configured on this server yet");
    const code = typeof req.query.code === "string" ? req.query.code : "";
    const state = typeof req.query.state === "string" ? req.query.state : "";
    const expires = oauthStates.get(state);
    oauthStates.delete(state);
    if (!code || !expires || expires < Date.now()) return fail("OAuth state expired — please try signing in again");
    try {
      const redirectUri = `${req.protocol}://${req.get("host")}/api/auth/${provider}/callback`;
      const identity = await exchangeOAuthCode(provider, code, redirectUri);
      let user = await getUserByEmail(identity.email);
      const isNewUser = !user;
      if (!user) {
        user = await createUser(identity.email, identity.name, hashPassword(randomUUID() + randomUUID()), true);
      }
      // Persist provider identity; store the GitHub access token ENCRYPTED so
      // "Create Fix PR" works later without re-pasting a PAT.
      await updateUserOAuth(
        user.id, provider, identity.providerUserId,
        provider === "github" && identity.accessToken ? encryptSecret(identity.accessToken) : null,
      );
      if (isNewUser) await mintTrialKeyIfNone(user.id);
      const params = new URLSearchParams({ token: signToken(user) });
      if (provider === "github" && identity.accessToken) params.set("gh_token", identity.accessToken);
      return res.redirect(`${frontendBase}/dashboard?${params.toString()}`);
    } catch (e) {
      console.error("[oauth]", provider, e instanceof Error ? e.message : e);
      return fail("OAuth sign-in failed — please try again");
    }
  };
}

// Canonical routes (register these callback URLs in the OAuth apps):
//   https://<your-domain>/api/auth/github/callback
//   https://<your-domain>/api/auth/google/callback
app.get("/api/auth/github", oauthStartHandler("github"));
app.get("/api/auth/google", oauthStartHandler("google"));
app.get("/api/auth/github/callback", oauthCallbackHandler("github"));
app.get("/api/auth/google/callback", oauthCallbackHandler("google"));
// Legacy aliases kept working:
app.get("/api/auth/oauth/:provider/start", (req, res) => {
  const p = String(req.params.provider);
  if (p !== "github" && p !== "google") return res.status(404).json({ error: "Unknown provider" });
  return oauthStartHandler(p)(req as AuthenticatedRequest, res);
});
app.get("/api/auth/oauth/:provider/callback", (req, res) => {
  const p = String(req.params.provider);
  if (p !== "github" && p !== "google") return res.status(404).json({ error: "Unknown provider" });
  return oauthCallbackHandler(p)(req as AuthenticatedRequest, res);
});

app.get("/api/auth/me", requireAuth, async (req: AuthenticatedRequest, res) => {
  const user = await getUserByEmail(req.userEmail ?? "");
  return res.json({ user: user ? { id: user.id, email: user.email, name: user.name, githubConnected: Boolean(user.githubAccessTokenEnc), ciTokenSet: Boolean(user.ciTokenHash) } : null });
});

/* --------------------------- CI integration --------------------------- */
/** Generate (or rotate) the caller's personal CI token. Plaintext shown ONCE; only its hash is stored. */
app.post("/api/ci/token", requireAuth, async (req: AuthenticatedRequest, res) => {
  const token = `dhci_${randomBytes(24).toString("hex")}`;
  await setUserCiTokenHash(req.userId ?? "", hashKey(token));
  return res.status(201).json({ token, note: "Store as a CI secret (DEBUGHUNTER_CI_TOKEN). It acts as Authorization: Bearer <token> or x-debughunter-token." });
});

app.delete("/api/ci/token", requireAuth, async (req: AuthenticatedRequest, res) => {
  await setUserCiTokenHash(req.userId ?? "", null);
  return res.json({ revoked: true });
});

/**
 * CI entry point: mint a READY key (SDK-in-CI mode) or start an external
 * scan of `targetUrl` (poll GET /api/scans/:keyId/status with the same token).
 * Auth: user JWT, personal CI token (Authorization: Bearer dhci_…), or the
 * machine token header x-debughunter-token — all via requireAuth.
 */
app.post("/api/ci/scan", requireAuth, rateLimit(20), async (req: AuthenticatedRequest, res) => {
  const projectName = typeof req.body?.projectName === "string" && req.body.projectName.trim() ? req.body.projectName : "ci-scan";
  const targetUrl = typeof req.body?.targetUrl === "string" ? req.body.targetUrl.trim() : "";
  if (targetUrl) {
    let parsed: URL;
    try { parsed = new URL(targetUrl); } catch { return res.status(400).json({ error: "Invalid targetUrl" }); }
    try { await assertPublicTarget(parsed.toString(), envAllowsPrivateTargets()); }
    catch (e) { return res.status(403).json({ error: e instanceof Error ? e.message : "Target blocked by SSRF guard" }); }
    const { auditKey: row, secret } = await generateAuditKey(projectName, req.userId ?? null);
    await setKeyStatus(row.id, "SCANNING");
    scans.set(row.id, { keyId: row.id, status: "SCANNING", steps: freshSteps(), logs: [], report: null });
    void withScanSlot(scans.get(row.id), () => runExternalScan(row.id, parsed.toString(), {}));
    return res.status(202).json({ keyId: row.id, key: secret, statusUrl: `/api/scans/${row.id}/status` });
  }
  const { auditKey: row, secret } = await generateAuditKey(projectName, req.userId ?? null);
  return res.status(201).json({ keyId: row.id, key: secret, status: row.status, note: "Start your app with this key via the SDK; poll statusUrl with your CI token." });
});

/* ------------------------------- keys ------------------------------- */
app.post("/api/keys/generate", requireAuth, rateLimit(20), async (req: AuthenticatedRequest, res) => {
  const projectName = typeof req.body?.projectName === "string" ? req.body.projectName : "unnamed-project";
  const { auditKey: row, secret } = await generateAuditKey(projectName, req.userId ?? null);
  // Public base URL of THIS backend (what the user's app must reach for handshake).
  // Behind a proxy (Render) trust-proxy gives the https origin; override with PUBLIC_BASE_URL.
  const serverUrl = (process.env.PUBLIC_BASE_URL || `${req.protocol}://${req.get("host")}`).replace(/\/$/, "");
  res.status(201).json({
    id: row.id,
    key: secret,
    status: row.status,
    projectName: row.projectName,
    createdAt: row.createdAt,
    integration: {
      install: "npm install @debughunter/agent  # in this repo: use the local path below",
      code: `import express from "express";\nimport { debugHunterMiddleware } from "@debughunter/agent";\n\nconst app = express();\napp.use(debugHunterMiddleware({\n  apiKey: "${secret}",\n  serverUrl: "${serverUrl}",\n  mode: "local", // localhost app → SDK probes locally; omit for public/staging URL\n}));\napp.use(express.json());\n// …your routes…\napp.listen(3000); // handshake fires automatically`,
      note: "Run your app once — the SDK handshakes, the scan runs, and this key burns itself when the report seals.",
    },
  });
});

app.get("/api/keys", requireAuth, async (req: AuthenticatedRequest, res) => {
  res.json({ keys: await listKeysForUser(req.userId ?? null) });
});

app.delete("/api/keys/:keyId", requireAuth, async (req: AuthenticatedRequest, res) => {
  const ok = await deleteKeyForUser(String(req.params.keyId), req.userId ?? "");
  if (!ok) return res.status(404).json({ error: "Key not found (or not yours to delete)" });
  return res.json({ deleted: true });
});

app.post("/api/agent/handshake", async (req, res) => {
  const secret = req.header("x-debughunter-key") || "";
  const row = secret ? await getKeyBySecret(secret) : null;
  if (!row || row.status !== "READY") {
    return res.status(403).json({ error: "API Key invalid or already expired" });
  }
  const body = req.body as HandshakeBody;
  if (!body?.baseUrl || typeof body.baseUrl !== "string") {
    return res.status(400).json({ error: "Missing baseUrl" });
  }
  // Lock immediately so the key cannot be used concurrently.
  await setKeyStatus(row.id, "SCANNING");
  const scan: ScanState = {
    keyId: row.id, status: "SCANNING", steps: freshSteps(), logs: [], report: null,
  };
  scans.set(row.id, scan);
  void withScanSlot(scan, () => runScanForKey(row.id, body));
  return res.status(202).json({ scanId: row.id, keyId: row.id, status: "SCANNING" as KeyStatus });
});

/**
 * Local Mode: the SDK ran the probes on the customer's own machine (target
 * was localhost, unreachable from here) and ships the raw findings. We never
 * fetch the target — we only run AI analysis over the supplied evidence,
 * seal the report, and burn the key.
 */
app.post("/api/agent/local-results", async (req, res) => {
  const secret = req.header("x-debughunter-key") || "";
  const row = secret ? await getKeyBySecret(secret) : null;
  if (!row || row.status !== "READY") {
    return res.status(403).json({ error: "API Key invalid or already expired" });
  }
  const body = req.body as { baseUrl?: unknown; routes?: unknown; findings?: unknown; passedChecks?: unknown; checksRun?: unknown; logs?: unknown };
  if (typeof body?.baseUrl !== "string" || !Array.isArray(body.findings)) {
    return res.status(400).json({ error: "Expected { baseUrl, routes, findings[], passedChecks[], checksRun }" });
  }
  const allowedTypes = new Set(["rate-limit", "broken-access", "sqli", "headers", "cors", "hsts", "discovery", "xss", "error-leak", "jwt", "cookie", "fingerprint", "ssrf", "attack"]);
  const allowedSev = new Set(["CRITICAL", "HIGH", "MEDIUM", "LOW"]);
  const findings = (body.findings as Record<string, unknown>[]).slice(0, 50).map((f, i) => ({
    ref: typeof f.ref === "string" ? f.ref.slice(0, 40) : `local-${i}`,
    type: allowedTypes.has(String(f.type)) ? (f.type as string) : "headers",
    ...(typeof f.attackId === "number" && f.attackId >= 1 && f.attackId <= 120 ? { attackId: f.attackId } : {}),
    ...(typeof f.cwe === "string" ? { cwe: f.cwe.slice(0, 30) } : {}),
    ...((f.confidence === "confirmed" || f.confidence === "potential") ? { confidence: f.confidence } : {}),
    severity: allowedSev.has(String(f.severity).toUpperCase()) ? (String(f.severity).toUpperCase() as "CRITICAL" | "HIGH" | "MEDIUM" | "LOW") : ("MEDIUM" as const),
    title: typeof f.title === "string" ? f.title.slice(0, 300) : "Finding reported by SDK local mode",
    method: typeof f.method === "string" ? f.method.slice(0, 10).toUpperCase() : "GET",
    endpoint: typeof f.endpoint === "string" ? f.endpoint.slice(0, 500) : "/",
    evidence: (f.evidence && typeof f.evidence === "object" ? f.evidence : { statusCodes: [] }) as never,
    middlewares: Array.isArray(f.middlewares) ? (f.middlewares as unknown[]).map(String).slice(0, 10) : [],
  }));
  const passedChecks = Array.isArray(body.passedChecks) ? (body.passedChecks as unknown[]).map(String).slice(0, 100) : [];
  const checksRun = typeof body.checksRun === "number" ? Math.min(10000, Math.max(0, Math.floor(body.checksRun))) : findings.length;
  const routes = Array.isArray(body.routes) ? (body.routes as { method?: unknown; path?: unknown; middlewares?: unknown }[]).slice(0, 500).map((r) => ({
    method: typeof r.method === "string" ? r.method.toUpperCase().slice(0, 10) : "GET",
    path: typeof r.path === "string" ? r.path.slice(0, 500) : "/",
    middlewares: Array.isArray(r.middlewares) ? (r.middlewares as unknown[]).map(String).slice(0, 10) : [],
  })) : [];

  await setKeyStatus(row.id, "SCANNING");
  const scan: ScanState = { keyId: row.id, status: "SCANNING", steps: freshSteps(), logs: [], report: null };
  scans.set(row.id, scan);
  void withScanSlot(scan, async () => {
    const log = logOf(scan);
    try {
      setStep(scan, "handshake"); completeStep(scan, "handshake", "local-mode results accepted");
      setStep(scan, "mapping"); completeStep(scan, "mapping", `${routes.length} routes (from SDK)`);
      setStep(scan, "auth_probe"); completeStep(scan, "auth_probe", "ran locally in SDK");
      setStep(scan, "access_probe"); completeStep(scan, "access_probe", "ran locally in SDK");
      setStep(scan, "injection_probe"); completeStep(scan, "injection_probe", "ran locally in SDK");
      if (Array.isArray(body.logs)) for (const l of (body.logs as unknown[]).slice(-30)) log("info", String(l).slice(0, 500));
      setStep(scan, "ai_synthesis");
      log("info", `local mode: received ${findings.length} finding(s) from SDK — running AI analysis (target was never contacted by this server)`);
      const ai = await analyzeWithAI(findings as never[]);
      const report: ScanReportData = {
        id: newId(), auditKeyId: row.id, targetUrl: body.baseUrl as string,
        securityScore: ai.securityScore, discoveredEndpoints: routes,
        vulnerabilities: ai.vulnerabilities, executiveSummary: ai.executiveSummary,
        attackChain: ai.attackChain, remediationOrder: ai.remediationOrder,
        passedChecks, checksRun, aiProvider: `${ai.aiProvider} · probes ran in SDK Local Mode`,
        createdAt: new Date().toISOString(),
      };
      await saveReport(report);
      await setKeyStatus(row.id, "EXPIRED", new Date().toISOString());
      scan.status = "EXPIRED";
      scan.report = report;
      completeStep(scan, "ai_synthesis", `${ai.vulnerabilities.length} finding(s) with patches`);
      setStep(scan, "completed");
      completeStep(scan, "completed", `score ${ai.securityScore}/100 · key burned`);
      log("crit", "report sealed from local-mode results · key burned");
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      scan.error = msg;
      scan.status = "READY";
      await setKeyStatus(row.id, "READY");
      log("crit", `local-results analysis failed: ${msg}`);
    }
  });
  return res.status(202).json({ scanId: row.id, keyId: row.id, status: "SCANNING" as KeyStatus });
});

async function finalizeAiReport(keyId: string, scan: ScanState, opts: {
  targetUrl: string; routes: DiscoveredRoute[]; findings: RawFinding[]; 
  passedChecks: string[]; checksRun: number; providerSuffix?: string;
  extraVulnerabilities?: ScanReportData["vulnerabilities"]; scoreCap?: number;
  attackCoverage?: ScanReportData["attackCoverage"];
}): Promise<void> {
  const log = logOf(scan);
  setStep(scan, "ai_synthesis");
  log("info", `probe phase done: ${opts.findings.length} raw finding(s), ${opts.checksRun} checks run — handing off to AI analyst`);
  const ai = await analyzeWithAI(opts.findings);
  const vulnerabilities = [...ai.vulnerabilities, ...(opts.extraVulnerabilities ?? [])];
  const securityScore = opts.scoreCap !== undefined ? Math.min(ai.securityScore, opts.scoreCap) : ai.securityScore;
  log(ai.aiProvider.startsWith("gemini") ? "ok" : "warn", `AI analyst finished (${ai.aiProvider}) · score ${securityScore}/100`);
  const report: ScanReportData = {
    id: newId(), auditKeyId: keyId, targetUrl: opts.targetUrl,
    securityScore, discoveredEndpoints: opts.routes,
    vulnerabilities, executiveSummary: ai.executiveSummary,
    attackChain: ai.attackChain, remediationOrder: ai.remediationOrder,
    passedChecks: opts.passedChecks, checksRun: opts.checksRun,
    attackCoverage: opts.attackCoverage,
    aiProvider: opts.providerSuffix ? `${ai.aiProvider} · ${opts.providerSuffix}` : ai.aiProvider,
    createdAt: new Date().toISOString(),
  };
  await saveReport(report);
  await setKeyStatus(keyId, "EXPIRED", new Date().toISOString());
  scan.status = "EXPIRED";
  scan.report = report;
  completeStep(scan, "ai_synthesis", `${vulnerabilities.length} finding(s) with patches`);
  setStep(scan, "completed");
  completeStep(scan, "completed", `score ${securityScore}/100 · key burned`);
  log("crit", "report sealed · one-time key permanently EXPIRED (burned)");
  killDemoChild(keyId);
}

async function runExternalScan(keyId: string, targetUrl: string, opts: { routes?: DiscoveredRoute[]; onlyTypes?: string[]; verifyOf?: string; providerSuffix?: string }): Promise<void> {
  const scan = scans.get(keyId);
  if (!scan) return;
  const log = logOf(scan);
  const progress = { setStep: (id: string, detail?: string) => setStep(scan, id, detail), log };
  try {
    setStep(scan, "handshake");
    log("ok", `external DAST scan started for ${targetUrl}${opts.onlyTypes ? ` (verify mode: re-testing ${opts.onlyTypes.join(", ")})` : ""}`);
    completeStep(scan, "handshake", "external scan (no SDK attached)");
    setStep(scan, "mapping");
    let routes = opts.routes;
    if (!routes) {
      const crawled = await crawlTarget(targetUrl);
      routes = crawled.routes;
      log("info", `crawl discovered ${routes.length} endpoints: ${routes.slice(0, 6).map((r) => `${r.method} ${r.path}`).join(", ")}${routes.length > 6 ? " …" : ""}`);
    } else {
      log("info", `verify mode: re-probing ${routes.length} previously discovered endpoints`);
    }
    completeStep(scan, "mapping", `${routes.length} endpoints`);
    const result = await runScanner(targetUrl, routes, progress, { allowPrivate: envAllowsPrivateTargets(), onlyTypes: opts.onlyTypes });
    completeStep(scan, "auth_probe"); completeStep(scan, "access_probe"); completeStep(scan, "injection_probe");
    await finalizeAiReport(keyId, scan, {
      targetUrl, routes, findings: result.findings,
      passedChecks: result.passedChecks, checksRun: result.checksRun,
      attackCoverage: result.attackCoverage,
      providerSuffix: opts.providerSuffix,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    scan.error = msg;
    scan.status = "READY";
    for (const s of scan.steps) if (s.status === "running") s.status = "error";
    log("crit", `external scan failed: ${msg}`);
    if (opts.verifyOf) {
      // Target unreachable etc. — refund the one free verify by removing the key row.
      await deleteKeyInternal(keyId);
      log("warn", "verify key removed (free verify not consumed — target was not scannable)");
    } else {
      await setKeyStatus(keyId, "READY");
    }
    killDemoChild(keyId);
  }
}

/**
 * Normalize a user-typed target: "example.com" / "localhost:3000/path" get a
 * scheme (https, or http for loopback) instead of failing URL parsing with a
 * 400. Returns null only for genuinely unparsable input.
 */
export function normalizeTargetUrl(raw: string): URL | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const withScheme = /^[a-z][a-z0-9+.-]*:/i.test(trimmed)
    ? trimmed
    : /^(localhost|127\.\d+\.\d+\.\d+|\[::1\])(:\d+)?(\/|$)/.test(trimmed)
      ? `http://${trimmed}`
      : `https://${trimmed}`;
  try { return new URL(withScheme); } catch { return null; }
}

/**
 * External DAST scan: probe a public URL directly (no SDK). For your own
 * deployed/staging apps and intentional playgrounds — never third parties
 * without permission. The caller confirms ownership via the ToS-checked
 * account; SSRF guard blocks private targets in production mode.
 */
/**
 * Ownership gate shared by every legacy scan path. A target host must be a domain the
 * user verified (token on the site), or be listed by the operator. Runs before any
 * outbound request, so an unowned site receives no traffic at all.
 */
async function ownsTargetHost(userId: string | undefined, hostname: string): Promise<boolean> {
  const host = hostname.toLowerCase();
  if (matchScope(host) !== null) return true;
  return Boolean(userId && (await hasVerifiedDomain(userId, host)));
}

function notOwnedError(hostname: string) {
  return `${hostname} is not verified for your account. Add it and publish the verification token under Tekshiruv → Domenlarim first.`;
}

app.post("/api/scans/external", requireAuth, rateLimit(10), async (req: AuthenticatedRequest, res) => {
  const targetUrl = typeof req.body?.targetUrl === "string" ? req.body.targetUrl : "";
  const parsed = normalizeTargetUrl(targetUrl);
  if (!parsed) return res.status(400).json({ error: "Invalid targetUrl — enter a valid host or URL (e.g. example.com or https://app.example.com)" });
  if (!["http:", "https:"].includes(parsed.protocol)) return res.status(400).json({ error: "Only http/https URLs are supported" });
  if (!(await ownsTargetHost(req.userId, parsed.hostname))) return res.status(403).json({ error: notOwnedError(parsed.hostname) });
  try {
    await assertPublicTarget(parsed.toString(), envAllowsPrivateTargets());
  } catch (e) {
    return res.status(403).json({ error: e instanceof Error ? e.message : "Target blocked by SSRF guard" });
  }
  const projectName = typeof req.body?.projectName === "string" && req.body.projectName.trim()
    ? req.body.projectName : `${parsed.hostname} (external DAST)`;
  const { auditKey: row, secret } = await generateAuditKey(projectName, req.userId ?? null);
  await setKeyStatus(row.id, "SCANNING");
  scans.set(row.id, { keyId: row.id, status: "SCANNING", steps: freshSteps(), logs: [], report: null });
  void withScanSlot(scans.get(row.id), () => runExternalScan(row.id, parsed.toString(), {}));
  return res.status(202).json({ keyId: row.id, key: secret, keyMasked: maskKey(secret), status: "SCANNING" as KeyStatus, targetUrl: parsed.toString() });
});

/**
 * Verify Fix: one free targeted re-scan per original audit. Re-probes only
 * the test types that originally failed and reports what is now FIXED vs
 * STILL PRESENT (frontend compares the two reports).
 */
app.post("/api/scans/:keyId/verify", requireAuth, rateLimit(10), async (req: AuthenticatedRequest, res) => {
  const originalId = String(req.params.keyId);
  const original = await getKeyById(originalId);
  if (!original) return res.status(404).json({ error: "Original key not found" });
  if (original.userId && original.userId !== req.userId) return res.status(403).json({ error: "Forbidden: this scan belongs to another user" });
  const report = await getReportByKeyId(originalId);
  if (!report) return res.status(400).json({ error: "Original scan has no completed report to verify against" });
  if (!(await ownsTargetHost(req.userId, new URL(report.targetUrl).hostname))) return res.status(403).json({ error: "You no longer own the verified domain for this target." });
  if (await getKeyByVerifyOf(originalId)) return res.status(409).json({ error: "The free verify re-scan for this audit was already used" });
  const onlyTypes = [...new Set(report.vulnerabilities.map((v) => (v as { type?: string }).type).filter(Boolean) as string[])];
  const { auditKey: row, secret } = await generateAuditKey(`${original.projectName} (verify fix)`, req.userId ?? null, originalId);
  await setKeyStatus(row.id, "SCANNING");
  scans.set(row.id, { keyId: row.id, status: "SCANNING", steps: freshSteps(), logs: [], report: null });
  void withScanSlot(scans.get(row.id), () => runExternalScan(row.id, report.targetUrl, { routes: report.discoveredEndpoints, onlyTypes, verifyOf: originalId, providerSuffix: "verify-fix re-scan" }));
  return res.status(202).json({ keyId: row.id, key: secret, verifyOf: originalId, onlyTypes, targetUrl: report.targetUrl, status: "SCANNING" as KeyStatus });
});

/**
 * URL scanner access model. Only the owner of a site can scan it:
 *  1. POST /api/domains gives the signed-in user a token for a host.
 *  2. The owner publishes that token at https://<host>/.well-known/debughunter-verify.txt.
 *  3. POST /api/domains/:id/verify fetches the file; a match marks the domain verified for that user.
 * Scans are allowed only for hosts verified by the requesting user, or hosts listed in
 * server/authorized-targets.json (operator-only; every signed-in user can reach those hosts).
 */
const VERIFY_PATH = "/.well-known/debughunter-verify.txt";

function domainView(d: DomainRow) {
  return {
    id: d.id, host: d.host, verified: d.verifiedAt !== null, verifiedAt: d.verifiedAt,
    token: d.token, verifyUrl: `https://${d.host}${VERIFY_PATH}`,
    fileContent: d.token,
  };
}

async function fetchVerifyFile(host: string): Promise<string | null> {
  for (const scheme of ["https", "http"]) {
    const url = `${scheme}://${host}${VERIFY_PATH}`;
    try {
      const checked = await assertPublicTarget(url, envAllowsPrivateTargets());
      const r = await pinnedFetch(url, { method: "GET", headers: { "user-agent": "DebugHunter-Verify/1.0" } }, checked.addresses[0]);
      if (r.status === 200) return r.text;
    } catch { /* try the next scheme */ }
  }
  return null;
}

app.get("/api/domains", requireAuth, async (req: AuthenticatedRequest, res) => {
  const domains = await listDomainsForUser(req.userId!);
  return res.json({ domains: domains.map(domainView) });
});

app.post("/api/domains", requireAuth, rateLimit(20), async (req: AuthenticatedRequest, res) => {
  const parsed = normalizeTargetUrl(typeof req.body?.host === "string" ? req.body.host : "");
  if (!parsed || !["http:", "https:"].includes(parsed.protocol)) {
    return res.status(400).json({ error: "Enter a host you own, e.g. app.example.com" });
  }
  const host = parsed.hostname.toLowerCase();
  let domain = await getDomainByUserHost(req.userId!, host);
  if (!domain) domain = await createDomain(req.userId!, host, `dh-verify-${randomBytes(16).toString("hex")}`);
  return res.status(domain.verifiedAt ? 200 : 201).json(domainView(domain));
});

app.post("/api/domains/:id/verify", requireAuth, rateLimit(20), async (req: AuthenticatedRequest, res) => {
  const domain = await getDomainForUser(String(req.params.id), req.userId!);
  if (!domain) return res.status(404).json({ error: "Domain not found" });
  const served = await fetchVerifyFile(domain.host);
  if (served === null || served.trim() !== domain.token) {
    return res.status(422).json({
      verified: false,
      error: `The token was not found at https://${domain.host}${VERIFY_PATH}. Publish exactly the token text and try again.`,
    });
  }
  await markDomainVerified(domain.id);
  return res.json(domainView({ ...domain, verifiedAt: new Date().toISOString() }));
});

function scanView(s: UrlScanRow) {
  return {
    id: s.id, url: s.targetUrl, status: s.status, startedAt: s.createdAt, finishedAt: s.finishedAt,
    progress: s.progress, findings: s.findings as UrlFinding[], notes: s.notes, error: s.error,
  };
}

app.post("/api/url-scan", requireAuth, rateLimit(5), async (req: AuthenticatedRequest, res) => {
  const parsed = normalizeTargetUrl(typeof req.body?.url === "string" ? req.body.url : "");
  if (!parsed || !["http:", "https:"].includes(parsed.protocol)) {
    return res.status(400).json({ error: "Enter a valid http/https URL, e.g. https://app.example.com" });
  }
  if (req.body?.confirmAuthorized !== true) {
    return res.status(400).json({ error: "Confirm that you own this site or have written permission to test it." });
  }
  const userId = req.userId!;
  const host = parsed.hostname.toLowerCase();
  const domain = await hasVerifiedDomain(userId, host);
  const operatorListed = matchScope(host) !== null;
  if (!domain && !operatorListed) {
    return res.status(403).json({ error: `${host} is not verified for your account. Add it with POST /api/domains, publish the token, and verify it first.` });
  }
  try {
    await assertPublicTarget(parsed.toString(), envAllowsPrivateTargets());
  } catch (e) {
    return res.status(403).json({ error: e instanceof Error ? e.message : "Target blocked by SSRF guard" });
  }
  if ((await countActiveUrlScans(userId)) >= 2) {
    return res.status(429).json({ error: "You already have 2 scans queued or running. Wait for one to finish." });
  }
  if (queueFull()) return res.status(503).json({ error: "The scan queue is full. Try again in a few minutes." });

  const id = randomUUID();
  const createdAt = new Date().toISOString();
  const job: UrlScanJob = {
    id, ownerId: userId, url: parsed.toString(), status: "QUEUED", startedAt: createdAt,
    progress: { sent: 0, budget: 8000, probesInBank: 0, routes: 0 }, findings: [], notes: [],
  };
  await insertUrlScan({ id, userId, domainId: domain?.id ?? null, targetUrl: job.url, createdAt });
  console.log(`[url-scan] ${id} queued for ${host} (owner ${userId}, ${domain ? "verified domain" : "operator-listed"})`);
  enqueueScan(id, host, job);
  return res.status(202).json({ id, status: "QUEUED", url: job.url });
});

app.get("/api/url-scan", requireAuth, async (req: AuthenticatedRequest, res) => {
  const scans = await listUrlScansForUser(req.userId!);
  return res.json({
    scans: scans.map((s) => ({
      id: s.id, url: s.targetUrl, status: s.status, createdAt: s.createdAt, finishedAt: s.finishedAt,
      findingCount: (s.findings as UrlFinding[]).length,
    })),
  });
});

app.get("/api/url-scan/:id", requireAuth, async (req: AuthenticatedRequest, res) => {
  const scan = await getUrlScan(String(req.params.id));
  if (!scan || scan.userId !== req.userId) return res.status(404).json({ error: "Scan not found" });
  const live = liveJob(scan.id);
  if (live) return res.json({ ...scanView(scan), status: live.status, progress: live.progress, findings: live.findings, notes: live.notes });
  return res.json(scanView(scan));
});

app.get("/api/url-scan/:id/report.md", requireAuth, async (req: AuthenticatedRequest, res) => {
  const scan = await getUrlScan(String(req.params.id));
  if (!scan || scan.userId !== req.userId) return res.status(404).json({ error: "Scan not found" });
  if (scan.status !== "DONE") return res.status(409).json({ error: "The report is available when the scan is done." });
  const md = renderReportMarkdown({
    id: scan.id, targetUrl: scan.targetUrl, finishedAt: scan.finishedAt,
    findings: scan.findings as UrlFinding[], notes: scan.notes,
  });
  res.setHeader("content-disposition", `attachment; filename="debughunter-${scan.id}.md"`);
  return res.type("text/markdown").send(md);
});

/** Dynamic trust badge — public SVG, safe to embed anywhere. */
app.get("/api/badge/:keyId.svg", async (req, res) => {
  const keyId = String(req.params.keyId);
  const key = await getKeyById(keyId);
  const report = key ? await getReportByKeyId(keyId) : null;
  let right = "NOT SCANNED", color = "#64748B";
  if (report) {
    if (report.securityScore >= 80) { right = `VERIFIED SECURE ${report.securityScore}/100`; color = "#10B981"; }
    else if (report.securityScore >= 60) { right = `NEEDS ATTENTION ${report.securityScore}/100`; color = "#F59E0B"; }
    else { right = `CRITICAL ISSUES ${report.securityScore}/100`; color = "#EF4444"; }
  }
  const leftW = 118, rightW = 188;
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${leftW + rightW}" height="28" role="img" aria-label="DebugHunter ${right}"><rect width="${leftW}" height="28" fill="#0F172A"/><rect x="${leftW}" width="${rightW}" height="28" fill="${color}"/><text x="${leftW / 2}" y="18" font-family="Verdana,sans-serif" font-size="11" font-weight="bold" fill="#FFFFFF" text-anchor="middle">DEBUGHUNTER</text><text x="${leftW + rightW / 2}" y="18" font-family="Verdana,sans-serif" font-size="11" font-weight="bold" fill="#FFFFFF" text-anchor="middle">${right}</text></svg>`;
  res.setHeader("Content-Type", "image/svg+xml");
  res.setHeader("Cache-Control", "public, max-age=300");
  return res.send(svg);
});

/**
 * List the signed-in user's own GitHub repositories ("Mening loyihalarim").
 * Uses the encrypted OAuth token stored at GitHub sign-in (or a per-request
 * x-github-token PAT). The token never leaves the server. Upstream failures
 * are 502 (never 401) so the frontend doesn't wipe the DebugHunter session.
 */
app.get("/api/github/repos", requireAuth, rateLimit(10), async (req: AuthenticatedRequest, res) => {
  let token = req.header("x-github-token") || "";
  if (!token && req.userId) {
    const me = await getUserById(req.userId);
    token = decryptSecret(me?.githubAccessTokenEnc ?? null) ?? "";
  }
  // Expected states are 200 (not 4xx) so the dashboard console stays clean:
  // "not connected" is information the UI renders, not a request failure.
  if (!token) return res.json({ repos: [], count: 0, connected: false, message: "GitHub is not connected for this account — sign in with GitHub (Continue with GitHub) so your projects can be listed here." });
  try {
    const r = await fetch("https://api.github.com/user/repos?type=owner&per_page=100&sort=pushed&direction=desc", {
      headers: { authorization: `Bearer ${token}`, accept: "application/vnd.github+json", "user-agent": "DebugHunter" },
    });
    const data = await r.json().catch(() => ({})) as any;
    if (!r.ok) {
      const hint = r.status === 401 ? "GitHub token expired or revoked — sign in again with GitHub." : `GitHub API ${r.status}: ${data?.message ?? "request failed"}`;
      return res.json({ repos: [], count: 0, connected: true, expired: r.status === 401, message: hint });
    }
    const repos = (Array.isArray(data) ? data : []).map((x: any) => ({
      id: x.id,
      name: x.name,
      fullName: x.full_name,
      description: x.description ?? "",
      language: x.language ?? null,
      isPrivate: Boolean(x.private),
      htmlUrl: x.html_url,
      homepage: typeof x.homepage === "string" && x.homepage.trim() ? x.homepage.trim() : null,
      cloneUrl: x.clone_url,
      defaultBranch: x.default_branch ?? "main",
      pushedAt: x.pushed_at ?? x.updated_at ?? null,
      updatedAt: x.updated_at ?? null,
      stars: x.stargazers_count ?? 0,
      forks: x.forks_count ?? 0,
      archived: Boolean(x.archived),
      fork: Boolean(x.fork),
    }));
    return res.json({ repos, count: repos.length, connected: true });
  } catch (e) {
    // Network-level GitHub failure: still 200-shaped so the UI renders the
    // message inline instead of a console error + wiped state.
    return res.json({ repos: [], count: 0, connected: true, message: e instanceof Error ? e.message : "GitHub request failed" });
  }
});

/**
 * "Loyihani tekshirish" — full in-dashboard audit of one of the signed-in
 * user's own GitHub repos. No key to copy, no SDK to install, nothing to run:
 * the server fetches the repo source via the GitHub API (stored OAuth token),
 * statically analyses it, and — when the repo has a live homepage — also runs
 * the passive header audit on that site. The one-time key minted here is
 * internal bookkeeping only (report storage/ownership); it is burned when the
 * report seals, exactly like every other scan.
 */
app.post("/api/github/scan", requireAuth, rateLimit(5), async (req: AuthenticatedRequest, res) => {
  const fullName = typeof req.body?.fullName === "string" ? req.body.fullName.trim() : "";
  if (!/^[\w.-]+\/[\w.-]+$/.test(fullName)) return res.status(400).json({ error: "fullName must look like owner/name" });
  const liveUrlRaw = typeof req.body?.liveUrl === "string" ? req.body.liveUrl.trim() : "";
  let liveUrl: string | undefined;
  if (liveUrlRaw) {
    try {
      const u = normalizeTargetUrl(liveUrlRaw);
      if (!u) return res.status(400).json({ error: "Invalid liveUrl — enter a valid host or URL" });
      if (!["http:", "https:"].includes(u.protocol)) return res.status(400).json({ error: "liveUrl must be an http(s) URL" });
      liveUrl = u.toString();
      await assertPublicTarget(liveUrl, envAllowsPrivateTargets());
    } catch (e) {
      return res.status(400).json({ error: e instanceof Error ? e.message : "Invalid liveUrl" });
    }
  }
  let token = req.header("x-github-token") || "";
  if (!token && req.userId) {
    const me = await getUserById(req.userId);
    token = decryptSecret(me?.githubAccessTokenEnc ?? null) ?? "";
  }
  if (!token) return res.status(400).json({ error: "GitHub is not connected for this account — sign in with GitHub (Continue with GitHub) first." });
  try {
    // Ownership: only the token owner's own repos may be audited here.
    const meRes = await fetch("https://api.github.com/user", { headers: { authorization: `Bearer ${token}`, accept: "application/vnd.github+json", "user-agent": "DebugHunter" } });
    const me = (await meRes.json().catch(() => ({}))) as { login?: string };
    if (!meRes.ok || !me.login) return res.status(502).json({ error: "GitHub token expired or revoked — sign in again with GitHub." });
    if (fullName.split("/")[0].toLowerCase() !== me.login.toLowerCase()) {
      return res.status(403).json({ error: "Faqat o'zingizning GitHub repo'ingizni tekshirishingiz mumkin." });
    }
  } catch (e) {
    return res.status(502).json({ error: e instanceof Error ? e.message : "GitHub tekshiruvi muvaffaqiyatsiz" });
  }
  const { auditKey: row } = await generateAuditKey(fullName, req.userId ?? null);
  const scan: ScanState = { keyId: row.id, status: "SCANNING", steps: freshSteps(), logs: [], report: null };
  scans.set(row.id, scan);
  void withScanSlot(scan, () => runGitHubRepoScan(row.id, fullName, token, liveUrl));
  return res.status(202).json({ keyId: row.id, status: "SCANNING" as KeyStatus, statusUrl: `/api/scans/${row.id}/status`, targetUrl: liveUrl ?? `https://github.com/${fullName}` });
});

async function runGitHubRepoScan(keyId: string, fullName: string, token: string, liveUrl?: string): Promise<void> {
  const scan = scans.get(keyId);
  if (!scan) return;
  const log = logOf(scan);
  try {
    setStep(scan, "handshake");
    log("ok", `GitHub repo audit started for ${fullName} — no SDK/key needed, source is analysed server-side`);
    completeStep(scan, "handshake", "GitHub token verified · repo audit mode");
    setStep(scan, "mapping");
    const result = await scanGitHubRepo({ token, fullName, log });
    completeStep(scan, "mapping", `${result.filesScanned} source file(s) · ${result.linesScanned} lines scanned · ${result.routes.length} route(s) mapped from source`);
    setStep(scan, "auth_probe");
    completeStep(scan, "auth_probe", "auth/JWT/secret patterns checked in source");
    setStep(scan, "access_probe");
    completeStep(scan, "access_probe", "admin-route & CORS checks done in source");
    setStep(scan, "injection_probe");

    // Live part: if the repo advertises a homepage (or the user supplied a live
    // URL), run the real external DAST suite against it — crawl + probes — so
    // findings are confirmed by actual HTTP evidence, not only code patterns.
    let liveFindings: RawFinding[] = [];
    let liveRoutes: DiscoveredRoute[] = [];
    let livePassedChecks: string[] = [];
    let liveChecks = 0;
    let liveCoverage: ScanReportData["attackCoverage"];
    let liveTarget: string | null = null;
    const candidate = (liveUrl ?? result.homepage)?.trim() || null;
    if (candidate) {
      try {
        await assertPublicTarget(candidate, envAllowsPrivateTargets());
        liveTarget = candidate;
        log("info", `live site found (${candidate}) — running full external DAST (crawl + active probes)…`);
        const crawled = await crawlTarget(candidate);
        liveRoutes = crawled.routes;
        log("info", `live crawl discovered ${liveRoutes.length} endpoint(s): ${liveRoutes.slice(0, 6).map((r) => `${r.method} ${r.path}`).join(", ")}${liveRoutes.length > 6 ? " …" : ""}`);
        const live = await runScanner(candidate, liveRoutes, {
          setStep: (id, detail) => setStep(scan, id, detail),
          log,
        }, { allowPrivate: envAllowsPrivateTargets() });
        liveFindings = live.findings;
        livePassedChecks = live.passedChecks;
        liveChecks = live.checksRun;
        liveCoverage = live.attackCoverage;
        log(liveFindings.length ? "warn" : "ok", `live DAST done: ${liveFindings.length} confirmed finding(s), ${liveChecks} probe checks run`);
      } catch (e) {
        log("warn", `live DAST skipped (${e instanceof Error ? e.message : String(e)}) — static code results still apply`);
        liveTarget = null;
      }
    } else {
      log("info", "no live URL for this repo — static code audit only (exploits are NOT verified). Add a live URL next to the repo to run full DAST.");
    }

    completeStep(scan, "injection_probe", `${result.findings.length} static finding(s) · ${liveFindings.length} live-confirmed finding(s)`);
    const routes: DiscoveredRoute[] = [...result.routes, ...liveRoutes.filter((lr) => !result.routes.some((r) => r.method === lr.method && r.path === lr.path))];
    await finalizeAiReport(keyId, scan, {
      targetUrl: liveTarget ?? `https://github.com/${fullName}`,
      routes,
      findings: [...result.findings, ...liveFindings],
      passedChecks: [...new Set([...result.passedChecks, ...livePassedChecks])],
      checksRun: result.checksRun + liveChecks,
      attackCoverage: liveCoverage,
      providerSuffix: liveTarget ? "GitHub repo static audit + live DAST" : "GitHub repo static audit (code only — exploits not verified)",
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    scan.error = msg;
    scan.status = "READY";
    for (const s of scan.steps) if (s.status === "running") s.status = "error";
    await setKeyStatus(keyId, "READY");
    log("crit", `GitHub repo audit failed: ${msg} — key returned to READY for retry`);
  }
}

/**
 * Create a real GitHub PR containing AI fix proposals.
 * The caller supplies a fine-grained PAT per-request (x-github-token header);
 * the token is used for this request only and never stored.
 * Body: { repo: "owner/name", baseBranch?, title?, files: [{path, content}] }
 */
app.post("/api/github/pr", requireAuth, rateLimit(10), async (req: AuthenticatedRequest, res) => {
  // Manual PAT header wins; otherwise fall back to the encrypted token
  // stored when the user signed in with GitHub OAuth.
  let token = req.header("x-github-token") || "";
  if (!token && req.userId) {
    const me = await getUserById(req.userId);
    token = decryptSecret(me?.githubAccessTokenEnc ?? null) ?? "";
  }
  if (!token) return res.status(400).json({ error: "No GitHub token available — connect GitHub via OAuth (Continue with GitHub) or paste a fine-grained PAT (contents + pull-requests write)" });
  const body = (req.body ?? {}) as { repo?: unknown; baseBranch?: unknown; title?: unknown; files?: unknown };
  const repo = typeof body.repo === "string" ? body.repo.trim() : "";
  if (!/^[\w.-]+\/[\w.-]+$/.test(repo)) return res.status(400).json({ error: "repo must look like owner/name" });
  const files = Array.isArray(body.files) ? (body.files as Record<string, unknown>[]) : [];
  if (!files.length || files.length > 20) return res.status(400).json({ error: "files must contain 1–20 entries" });
  for (const f of files) {
    const p = String(f.path ?? "");
    if (!p || p.startsWith("/") || p.split("/").includes("..") || typeof f.content !== "string" || f.content.length > 100_000) {
      return res.status(400).json({ error: "Each file needs a safe relative path and content (≤100KB)" });
    }
  }
  const baseBranch = typeof body.baseBranch === "string" && body.baseBranch.trim() ? body.baseBranch.trim() : "main";
  const gh = async (method: string, path: string, payload?: unknown) => {
    const r = await fetch(`https://api.github.com${path}`, {
      method,
      headers: { authorization: `Bearer ${token}`, accept: "application/vnd.github+json", "user-agent": "DebugHunter", "content-type": "application/json" },
      body: payload ? JSON.stringify(payload) : undefined,
    });
    const data = await r.json().catch(() => ({})) as Record<string, any>;
    if (!r.ok) throw new Error(`GitHub API ${r.status} on ${method} ${path}: ${data.message ?? "request failed"}`);
    return data;
  };
  try {
    const ref = await gh("GET", `/repos/${repo}/git/ref/heads/${encodeURIComponent(baseBranch)}`);
    const baseSha = ref.object?.sha as string;
    const branch = `debughunter/fix-${randomUUID().slice(0, 8)}`;
    await gh("POST", `/repos/${repo}/git/refs`, { ref: `refs/heads/${branch}`, sha: baseSha });
    for (const f of files) {
      const path = String(f.path);
      let sha: string | undefined;
      try {
        const existing = await gh("GET", `/repos/${repo}/contents/${path.split("/").map(encodeURIComponent).join("/")}?ref=${encodeURIComponent(branch)}`);
        sha = existing.sha as string;
      } catch { sha = undefined; }
      await gh("PUT", `/repos/${repo}/contents/${path.split("/").map(encodeURIComponent).join("/")}`, {
        message: `DebugHunter: add security fix for ${path}`,
        content: Buffer.from(String(f.content)).toString("base64"),
        branch,
        ...(sha ? { sha } : {}),
      });
    }
    const pr = await gh("POST", `/repos/${repo}/pulls`, {
      title: typeof body.title === "string" && body.title.trim() ? body.title.trim().slice(0, 200) : "DebugHunter AI security fixes",
      head: branch,
      base: baseBranch,
      body: "Created by **DebugHunter AI** from a real scan report.\n\nReview each file carefully before merging — patches are AI-generated starting points against the verified findings in the report.",
    });
    return res.status(201).json({ prUrl: pr.html_url as string, branch, number: pr.number as number });
  } catch (e) {
    return res.status(502).json({ error: e instanceof Error ? e.message : "GitHub PR creation failed" });
  }
});

app.get("/api/scans/:keyId/status", async (req, res) => {
  const keyId = req.params.keyId;
  const row = await getKeyById(keyId);
  if (!row) {
    // A failed verify removes its key row (free re-scan refunded) — still
    // surface the recorded error from the in-memory scan instead of a 404.
    const orphan = scans.get(keyId);
    if (orphan?.error) {
      return res.json({ keyId, status: "READY", keyMasked: "dh_once_••••••", projectName: "verify", steps: orphan.steps, logs: orphan.logs, report: null, error: orphan.error });
    }
    return res.status(404).json({ error: "Key not found" });
  }
  // Ownership isolation: owned keys are only visible to their owner.
  // Legacy pre-auth keys (user_id NULL) stay visible to any signed-in user.
  if (row.userId && await getBearerUserId(req) !== row.userId) {
    return res.status(403).json({ error: "Forbidden: this scan belongs to another user" });
  }
  const live = scans.get(keyId);
  const report = await getReportByKeyId(keyId);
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

app.get("/api/reports/:reportId", async (req, res) => {
  // reportId may be a report id or a key id (frontend routes use keyId)
  const key = await getKeyById(req.params.reportId);
  if (key?.userId && await getBearerUserId(req) !== key.userId) {
    return res.status(403).json({ error: "Forbidden: this report belongs to another user" });
  }
  const byKey = await getReportByKeyId(req.params.reportId);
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
    await saveReport(report);
    await setKeyStatus(keyId, "EXPIRED", new Date().toISOString());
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
    await setKeyStatus(keyId, "READY");
    log("crit", `passive audit failed: ${msg}`);
  }
}

/**
 * Passive header audit for ANY public URL: mints a one-time key internally,
 * makes exactly one GET request, scores response headers/cookies only.
 * No brute-force, injection or access-control probes are ever sent here.
 */
app.post("/api/scans/passive", requireAuth, async (req: AuthenticatedRequest, res) => {
  const targetUrl = typeof req.body?.targetUrl === "string" ? req.body.targetUrl : "";
  const parsed = normalizeTargetUrl(targetUrl);
  if (!parsed) return res.status(400).json({ error: "Invalid targetUrl — enter a valid host or URL (e.g. example.com or https://app.example.com)" });
  if (!["http:", "https:"].includes(parsed.protocol)) return res.status(400).json({ error: "Only http/https URLs are supported" });
  if (!(await ownsTargetHost(req.userId, parsed.hostname))) return res.status(403).json({ error: notOwnedError(parsed.hostname) });
  const projectName = typeof req.body?.projectName === "string" && req.body.projectName.trim()
    ? req.body.projectName : `${parsed.hostname} (passive audit)`;
  const { auditKey: row, secret } = await generateAuditKey(projectName, req.userId ?? null);
  await setKeyStatus(row.id, "SCANNING");
  scans.set(row.id, { keyId: row.id, status: "SCANNING", steps: freshSteps(), logs: [], report: null });
  void withScanSlot(scans.get(row.id), () => runPassiveScanForKey(row.id, parsed.toString()));
  return res.status(202).json({ keyId: row.id, key: secret, keyMasked: maskKey(secret), status: "SCANNING" as KeyStatus, targetUrl: parsed.toString() });
});

/**
 * One-click real demo: mint a key, spawn the vulnerable demo app with the SDK
 * attached, and let the real handshake + scanner run. The demo child is killed
 * automatically when its scan completes.
 */
app.post("/api/demo/run-scan", requireAuth, async (req: AuthenticatedRequest, res) => {
  const projectName = typeof req.body?.projectName === "string" && req.body.projectName.trim()
    ? req.body.projectName : "demo-vulnerable-app";
  const { auditKey: row, secret } = await generateAuditKey(projectName, req.userId ?? null);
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

/**
 * Payment webhook (Lemon Squeezy / Paddle / generic HMAC providers).
 * On a completed payment, mints READY one-time keys for the buyer.
 * Signature: hex HMAC-SHA256 of the RAW body with PAYMENTS_WEBHOOK_SECRET,
 * sent as `x-webhook-signature: sha256=<hex>` (bare hex also accepted).
 * Idempotent via provider event id (header x-webhook-id or body.id).
 */
app.post("/api/webhooks/payments", async (req: AuthenticatedRequest, res) => {
  const secret = process.env.PAYMENTS_WEBHOOK_SECRET || "";
  const raw: Buffer = (req as AuthenticatedRequest & { rawBody?: Buffer }).rawBody ?? Buffer.from(JSON.stringify(req.body ?? {}));
  if (!secret) {
    if (process.env.NODE_ENV === "production") return res.status(503).json({ error: "Payments webhook secret is not configured" });
    console.warn("[webhook] PAYMENTS_WEBHOOK_SECRET unset — accepting unsigned webhook (dev only)");
  } else {
    const given = (req.header("x-webhook-signature") || req.header("x-signature") || "").replace(/^sha256=/, "");
    const expected = createHmac("sha256", secret).update(raw).digest("hex");
    const a = Buffer.from(given), b = Buffer.from(expected);
    if (!given || a.length !== b.length || !timingSafeEqual(a, b)) {
      return res.status(401).json({ error: "Invalid webhook signature" });
    }
  }
  const body = (req.body ?? {}) as Record<string, any>;
  // Provider shapes: Lemon Squeezy {meta:{event_name,custom_data},data:{attributes:{user_email,quantity}}}
  // Paddle {event_type:"transaction.completed",data:{custom_data,...}} · generic {id,userId,email,quantity}
  const data = (body.data ?? {}) as Record<string, any>;
  const meta = (body.meta ?? {}) as Record<string, any>;
  const custom = (meta.custom_data ?? data.custom_data ?? body.custom_data ?? body.metadata ?? {}) as Record<string, any>;
  const eventId = String(req.header("x-webhook-id") || req.header("x-event-id") || body.id || meta.event_id || body.event_id || body.eventId || data.id || createHmac("sha256", raw.toString()).digest("hex").slice(0, 32));
  if (!await claimPaymentEvent(eventId, body)) {
    return res.json({ received: true, duplicate: true });
  }
  const attrs = (data.attributes ?? {}) as Record<string, any>;
  // Lemon Squeezy: quantity lives on first_order_item; Team Pack variant_name carries "team".
  const variantName = String(attrs.first_order_item?.variant_name ?? attrs.variant_name ?? custom.variant_name ?? body.plan ?? custom.plan ?? "");
  // Team Pack variant wins over per-item quantity (its quantity is 1 license = 5 audit keys).
  const countRaw = Number(variantName.toLowerCase().includes("team") ? 5 : (body.quantity ?? attrs.first_order_item?.quantity ?? attrs.quantity ?? custom.quantity ?? body.credits ?? body.count ?? 1));
  const count = Math.min(10, Math.max(1, Number.isFinite(countRaw) ? Math.floor(countRaw) : 1));
  const emailRaw = body.email || body.customerEmail || custom.email || attrs.user_email || data.customer_email || data.email;
  const email = typeof emailRaw === "string" ? emailRaw.toLowerCase() : null;
  const userIdRaw = body.userId || custom.userId || custom.user_id || data.userId;
  let userId: string | null = typeof userIdRaw === "string" ? userIdRaw : null;
  if (!userId && email) userId = (await getUserByEmail(email))?.id ?? null;
  const projectName = typeof (body.projectName || custom.projectName) === "string" && String(body.projectName || custom.projectName).trim() ? String(body.projectName || custom.projectName) : "paid-scan";
  const keyIds: string[] = [];
  for (let i = 0; i < count; i++) {
    const { auditKey } = await generateAuditKey(projectName, userId);
    keyIds.push(auditKey.id);
  }
  console.log(`[webhook] payment ${(eventId).slice(0, 12)}… → minted ${count} READY key(s) for user ${userId ?? email ?? "unassigned"}`);
  return res.status(201).json({ received: true, keysCreated: count, keyIds });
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

await initDb();
const interrupted = await failInterruptedUrlScans();
if (interrupted > 0) console.log(`[url-scan] marked ${interrupted} interrupted scan(s) as failed`);

app.listen(PORT, () => {
  console.log(`[debughunter-backend] listening on http://127.0.0.1:${PORT}`);
  console.log(`[debughunter-backend] AI engine: ${process.env.GEMINI_API_KEY || process.env.GOOGLE_API_KEY ? `Gemini (${process.env.GEMINI_MODEL || "gemini-2.5-flash"})` : "local fallback — set GEMINI_API_KEY to enable Gemini patches"}`);
  console.log(`[debughunter-backend] scan id example: ${randomUUID().slice(0, 8)}…`);
});

export { maskKey };
