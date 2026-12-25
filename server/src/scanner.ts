import { createHmac } from "node:crypto";
import { assertPublicTarget, pinnedFetch } from "./ssrf.js";
import { runAttackSuite } from "./attacks.js";
import type { DiscoveredRoute, Evidence, RawFinding, ScanLog } from "./types.js";

export interface ScanProgress {
  setStep: (id: string, detail?: string) => void;
  log: (level: ScanLog["level"], text: string) => void;
}

export interface ScanResult {
  findings: RawFinding[];
  passedChecks: string[];
  checksRun: number;
  /** 120-technique catalog coverage (active/passive auto-run, manual listed, confirmed count). */
  attackCoverage: { catalog: number; active: number; passive: number; manual: number; confirmed: number };
}

const TIMEOUT_MS = 5000;
const AUTH_RE = /login|auth|signin|otp|password|reset/i;
const SENSITIVE_RE = /admin|users|orders|delete|export|config|dashboard/i;
// Strong DB-error signatures ONLY. A bare 5xx or generic "syntax error"/stack
// text must never be reported as SQLi on its own (those are error-leak signals).
const DB_ERROR_RE = /sql syntax|you have an error in your sql|unterminated quoted string|syntax error at or near|pg::|postgres(?:ql)? error|prisma(?:client)?(?:known)?(?:request)?error|mongoservererror|mongodb.*error|sqlite3? error|mysql2? error|SqliteError|SQLITE_ERROR|ORA-\d{5}|SQLSTATE/i;

type ProbeResult = { status: number; text: string; headers: Headers };
interface CorpusEntry { url: string; status: number; body: string; headers: Headers }

async function probeRaw(url: string, init: RequestInit = {}, pinnedIp?: string): Promise<ProbeResult | null> {
  try {
    const headers: Record<string, string> = {};
    const h = init.headers as Record<string, string> | undefined;
    if (h) for (const [k, v] of Object.entries(h)) headers[k.toLowerCase()] = String(v);
    const body = typeof init.body === "string" ? init.body : undefined;
    return await pinnedFetch(url, { method: init.method ?? "GET", headers, body }, pinnedIp);
  } catch {
    return null;
  }
}

function fillParams(path: string, value = "1"): string {
  return path.replace(/\{[^}]+\}/g, value).replace(/:[A-Za-z_][\w-]*/g, value).replace(/\*/g, value);
}

const STACK_RE = /at\s+[\w.<anonymous>]+\s*\([^)]*:\d+:\d+\)|node_modules|Traceback \(most recent call last\)|File "[^"]+", line \d+|Stack Trace:|System\.Web|HttpException|at System\.\w/;
const JWT_RE = /eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}/g;
const JWT_DICTIONARY = ["secret", "jwtsecret", "jwt_secret", "mysecret", "mysecret123", "secret123", "changeme", "change-me", "password", "password123", "demo", "test", "supersecret", "super-secret", "key", "token", "debug", "dev", "development", "default", "letmein", "admin", "hunter2", "s3cr3t", "your-256-bit-secret", "this-is-a-secret", "1234567890", "qwerty"];

function b64urlDecode(input: string): string {
  return Buffer.from(input.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8");
}

function b64urlTest(obj: unknown): string {
  return Buffer.from(JSON.stringify(obj)).toString("base64url");
}

const DISCOVERY_PATHS: { path: string; severity: RawFinding["severity"]; title: string; sign: (body: string) => boolean }[] = [
  { path: "/.env", severity: "CRITICAL", title: "Exposed Environment File (.env)", sign: (b) => /(API_KEY|SECRET|PASSWORD|TOKEN)\s*=/.test(b) || /^\s*[A-Z][A-Z0-9_]+\s*=/m.test(b) },
  { path: "/.git/config", severity: "HIGH", title: "Exposed Git Configuration (.git/config)", sign: (b) => b.includes("[remote") || b.includes("[core]") },
  { path: "/actuator/env", severity: "HIGH", title: "Spring Actuator Env Exposure", sign: (b) => b.includes("propertySources") || b.includes("systemEnvironment") },
  { path: "/openapi.json", severity: "MEDIUM", title: "Public OpenAPI Specification", sign: (b) => b.includes('"openapi"') },
  { path: "/swagger.json", severity: "MEDIUM", title: "Public Swagger Specification", sign: (b) => b.includes('"swagger"') },
  { path: "/api/docs", severity: "MEDIUM", title: "Public API Documentation Endpoint", sign: (b) => /swagger|openapi|api[_ -]?docs/i.test(b.slice(0, 2000)) },
  { path: "/graphql", severity: "MEDIUM", title: "GraphQL Endpoint Exposed", sign: (b) => /graphql|__schema|introspection/i.test(b.slice(0, 2000)) },
  { path: "/metrics", severity: "MEDIUM", title: "Metrics Endpoint Exposure", sign: (b) => /^# (HELP|TYPE)/m.test(b) },
  { path: "/debug", severity: "LOW", title: "Debug Endpoint Exposed", sign: (b) => /debug/i.test(b.slice(0, 1000)) },
  { path: "/robots.txt", severity: "LOW", title: "robots.txt Present (informational)", sign: (b) => /user-agent/i.test(b) },
];

function snippet(text: string, n = 300): string {
  const s = text.replace(/\s+/g, " ").trim();
  return s.length > n ? s.slice(0, n) + "…" : s;
}

/**
 * Does this body actually contain substantive data (vs an error envelope,
 * empty placeholder, or SPA shell)? Used to verify "unauthenticated access"
 * and "forged token accepted" — a 200 status alone is not a finding.
 */
function hasRealData(text: string): boolean {
  const t = text.trim();
  if (!(t.startsWith("{") || t.startsWith("["))) return false;
  if (/unauthor|login required|authentication.*required|access denied|please log in/i.test(t.slice(0, 400))) return false;
  try {
    const j = JSON.parse(t) as unknown;
    if (Array.isArray(j)) return j.length > 0;
    if (j && typeof j === "object") {
      const obj = j as Record<string, unknown>;
      const data = obj.data;
      if (data !== undefined) {
        if (Array.isArray(data)) return data.length > 0;
        if (data && typeof data === "object") return Object.keys(data).length > 0;
        return data !== null;
      }
      const keys = Object.keys(obj).filter((k) => !["error", "message", "status", "success", "code", "ok"].includes(k.toLowerCase()));
      return keys.length > 0;
    }
    return false;
  } catch {
    return t.length > 20;
  }
}

export async function runScanner(baseUrl: string, routes: DiscoveredRoute[], progress: ScanProgress, opts: { allowPrivate?: boolean; onlyTypes?: string[] } = {}): Promise<ScanResult> {
  const only = opts.onlyTypes?.length ? new Set(opts.onlyTypes) : null;
  const wants = (t: string) => !only || only.has(t);
  const withParams = (pathPart: string, params: Record<string, string>): string => {
    const u = new URL(`${baseUrl.replace(/\/$/, "")}${pathPart.startsWith("/") ? pathPart : "/" + pathPart}`);
    for (const [k, v] of Object.entries(params)) u.searchParams.set(k, v);
    return u.toString();
  };
  // SSRF guard: refuse private/reserved targets unless explicitly allowed
  // (local dev, or the demo app this backend spawned itself).
  const checked = await assertPublicTarget(baseUrl, opts.allowPrivate === true);
  progress.log("ok", `SSRF guard passed: ${checked.url.hostname} → ${checked.addresses.join(", ")}`);
  const base = checked.url.toString().replace(/\/$/, "");
  const findings: RawFinding[] = [];
  const passedChecks: string[] = [];
  let checksRun = 0;
  const seen = new Set<string>();
  const addFinding = (f: RawFinding) => {
    // attackId in the key: several catalog techniques can hit the same endpoint.
    const k = `${f.type}#${f.attackId ?? ""}:${f.method} ${f.endpoint}`;
    if (seen.has(k)) return;
    seen.add(k);
    findings.push(f);
  };

  // Response corpus: every probe response is collected for deep analysis
  // (JWT hunting, cookie flag audit) after the active tests finish.
  const corpus: CorpusEntry[] = [];
  const probe = async (url: string, init: RequestInit = {}): Promise<ProbeResult | null> => {
    // Pin target-host connections to the SSRF-validated IP (DNS-rebinding guard).
    let pinnedIp: string | undefined;
    try {
      const u = new URL(url);
      if (u.hostname === checked.url.hostname) pinnedIp = checked.addresses[0];
    } catch { /* ignore */ }
    const r = await probeRaw(url, init, pinnedIp);
    if (r && corpus.length < 300) corpus.push({ url, status: r.status, body: r.text.slice(0, 8000), headers: r.headers });
    return r;
  };

  // ---------- reachability ----------
  progress.log("info", `target ${base} · ${routes.length} routes received from SDK`);
  const rootRes = await probe(`${base}/`);
  if (!rootRes) {
    throw new Error(`Target unreachable at ${base} — is the app running?`);
  }
  progress.log("ok", `target reachable (GET / → ${rootRes.status})`);

  // ---------- Deep Test 0: sensitive-path discovery (own-app scans only) ----------
  progress.setStep("mapping");
  progress.log("info", `discovery probe: ${DISCOVERY_PATHS.length} sensitive well-known paths`);
  let discoveryHits = 0;
  for (const d of wants("discovery") ? DISCOVERY_PATHS : []) {
    const res = await probe(`${base}${d.path}`, { method: "GET", headers: { accept: "*/*" } });
    checksRun++;
    if (!res || res.status !== 200) continue;
    if (!d.sign(res.text)) continue;
    // robots.txt alone is normal — only a finding if it discloses private paths
    if (d.path === "/robots.txt" && !/disallow:\s*\/(admin|api|internal|private)/i.test(res.text)) continue;
    discoveryHits++;
    addFinding({
      ref: `disc-${findings.length}`, type: "discovery", severity: d.severity,
      title: d.title, method: "GET", endpoint: d.path,
      evidence: {
        payload: `GET ${d.path} (wordlist discovery probe)`,
        requests: 1, statusCodes: [200], responseSnippet: snippet(res.text),
        detail: "Well-known sensitive path responded 200 with matching content signature during discovery probing.",
      },
      middlewares: [],
    });
    progress.log("crit", `GET ${d.path} exposed — ${d.title} [${d.severity}]`);
  }
  if (discoveryHits === 0 && wants("discovery")) {
    passedChecks.push(`No exposed config/spec/metrics paths in ${DISCOVERY_PATHS.length}-path discovery probe`);
    progress.log("ok", "discovery probe: no sensitive paths exposed");
  }
  // ---------- Test 1: rate limiting / brute force ----------
  progress.setStep("auth_probe");
  const authRoutes = routes.filter((r) => AUTH_RE.test(r.path) && (r.method === "POST" || r.method === "GET" || r.method === "ALL"));
  const loginTargets = (authRoutes.length ? authRoutes : routes.filter((r) => AUTH_RE.test(r.path))).slice(0, 3);
  if (loginTargets.length === 0 && wants("rate-limit")) {
    progress.log("info", "no auth/login routes discovered — brute-force probe skipped");
    passedChecks.push("No login/auth routes exposed to brute-force probing");
  }
  for (const route of wants("rate-limit") ? loginTargets : []) {
    const path = fillParams(route.path);
    const url = `${base}${path}`;
    progress.log("info", `brute-force probe: 15 rapid POST ${path}`);
    const started = Date.now();
    const attempts = await Promise.all(
      Array.from({ length: 15 }, () =>
        probe(url, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ email: "test@probe.local", username: "test@probe.local", password: "wrong_password_probe", otp: "000000" }),
        }),
      ),
    );
    const durationMs = Date.now() - started;
    checksRun++;
    const statuses = attempts.map((a) => a?.status ?? 0);
    const reachable = attempts.filter((a) => a && a.status !== 404);
    if (reachable.length === 0) {
      progress.log("warn", `${path} not reachable (404) — recorded as not found`);
      continue;
    }
    // Lockout signals: status codes, Retry-After, or lockout wording in bodies
    // (apps implement this many ways — 429 is only one of them).
    const LOCKOUT_RE = /too many|rate.?limit|throttl|locked|try again later|retry-after/i;
    const locked = attempts.filter((a) => a && (a.status === 429 || a.status === 403 || a.status === 423 || a.headers.get("retry-after") !== null || LOCKOUT_RE.test(a.text))).length;
    const processed = statuses.filter((s) => s === 401 || s === 400 || s === 200).length;
    // The credential check must actually have been reached (401s). If the app
    // only returned validation errors (400), we never tested auth throttling.
    const credentialChecked = statuses.filter((s) => s === 401).length >= 5;
    if (locked === 0 && processed >= 10 && !credentialChecked) {
      progress.log("warn", `${path}: probe inconclusive (${processed}x validation responses, credential check not reached) — no finding`);
      passedChecks.push(`POST ${path}: brute-force probe inconclusive (credential check not reached)`);
      continue;
    }
    if (locked === 0 && processed >= 10) {
      const evidence: Evidence = {
        payload: `15× POST ${path} {"email":"test@probe.local","password":"wrong_password_probe"} in ${durationMs}ms`,
        requests: 15, durationMs, statusCodes: statuses,
        responseSnippet: snippet(attempts.find((a) => a)?.text ?? ""),
        detail: `0 of 15 attempts showed any lockout signal (429/403/423, Retry-After, or lockout wording); ${statuses.filter((s) => s === 401).length} reached the credential check (401) at full speed.`,
      };
      addFinding({
        ref: `rate-${findings.length}`, type: "rate-limit", severity: "CRITICAL",
        title: `Missing Rate Limiting / Brute-Force Protection on ${path}`,
        method: "POST", endpoint: path, evidence, middlewares: route.middlewares,
      });
      progress.log("crit", `${path}: no 429/lockout after 15 attempts (${durationMs}ms) — CRITICAL`);
    } else {
      passedChecks.push(`POST ${path} throttled brute-force attempts (${locked}× 429/403 of 15)`);
      progress.log("ok", `${path}: rate limiting present (${locked} blocked)`);
    }
  }

  // ---------- Test 2: unauthenticated access control ----------
  progress.setStep("access_probe");
  const sensitive = wants("broken-access") ? routes.filter((r) => SENSITIVE_RE.test(r.path)).slice(0, 8) : [];
  // include the path shapes even if SDK saw them under a different method
  for (const route of sensitive) {
    const path = fillParams(route.path);
    const url = `${base}${path}`;
    const res = await probe(url, { method: "GET", headers: { accept: "application/json" } });
    checksRun++;
    if (!res || res.status === 404) continue;
    const looksLikeData = res.status === 200 && hasRealData(res.text);
    if (res.status === 200 && looksLikeData) {
      addFinding({
        ref: `ac-${findings.length}`, type: "broken-access", severity: "CRITICAL",
        title: `Broken Access Control (Unauthenticated Access) on ${path}`,
        method: "GET", endpoint: path,
        evidence: {
          payload: `GET ${path} (no Authorization header, no cookies)`,
          requests: 1, statusCodes: [200], responseSnippet: snippet(res.text),
          detail: "Endpoint returned JSON data to an unauthenticated client instead of 401/403.",
        },
        middlewares: route.middlewares,
      });
      progress.log("crit", `GET ${path} → 200 unauthenticated — CRITICAL`);
    } else if (res.status === 401 || res.status === 403) {
      // Deep variant: does a forged/invalid token slip past where no token was rejected?
      const forged = await probe(url, { method: "GET", headers: { accept: "application/json", authorization: "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhdHRhY2tlciIsInJvbGUiOiJhZG1pbiJ9.invalid-signature" } });
      checksRun++;
      if (forged && forged.status === 200 && hasRealData(forged.text)) {
        addFinding({
          ref: `ac-${findings.length}`, type: "broken-access", severity: "CRITICAL",
          title: `Authentication Not Validated (Forged Token Accepted) on ${path}`,
          method: "GET", endpoint: path,
          evidence: {
            payload: `GET ${path} with forged Bearer token (invalid signature)`,
            requests: 1, statusCodes: [forged.status], responseSnippet: snippet(forged.text),
            detail: `Unauthenticated request was ${res.status}, but a token with an invalid signature was accepted with data — signature/expiry validation is missing or not enforced.`,
          },
          middlewares: route.middlewares,
        });
        progress.log("crit", `GET ${path} accepts forged token — CRITICAL`);
      } else {
        passedChecks.push(`GET ${path} correctly rejects unauthenticated (${res.status}) and forged-token requests`);
        progress.log("ok", `GET ${path} → ${res.status} (auth enforced, forged token rejected)`);
      }
    } else {
      progress.log("info", `GET ${path} → ${res.status} (no data leaked)`);
    }
  }
  if (sensitive.length === 0 && wants("broken-access") && routes.some((r) => SENSITIVE_RE.test(r.path)) === false) {
    passedChecks.push("No sensitive admin/user/order routes discovered");
    progress.log("info", "no sensitive routes discovered — access-control probe skipped");
  }

  // ---------- Test 3: SQLi/NoSQLi error leakage ----------
  progress.setStep("injection_probe");
  const paramRoutes = wants("sqli") ? routes.filter((r) => /[:{]/.test(r.path) || r.method === "GET").slice(0, 8) : [];
  for (const route of paramRoutes) {
    const cleanPath = fillParams(route.path, "1");
    const candidates: { url: string; payload: string }[] = [];
    if (/:|{/.test(route.path)) {
      const attackPath = fillParams(route.path, "1'");
      candidates.push({ url: `${base}${attackPath}`, payload: `GET ${attackPath}` });
    }
    // Try quote payloads on existing query params first, then common names
    // (id/cat/q/search/test/…) — real apps rarely name every param "id".
    const existingParams = [...new URL(`${base}${cleanPath.startsWith("/") ? cleanPath : "/" + cleanPath}`).searchParams.keys()];
    const tryParams = [...new Set([...existingParams, "id", "cat", "q", "search", "test", "name", "query"])];
    for (const p of tryParams) {
      const u = withParams(cleanPath, { [p]: "1'" });
      candidates.push({ url: u, payload: `GET ${new URL(u).pathname}?${p}=1'` });
    }
    const nosqlBase = existingParams[0] || "id";
    candidates.push({ url: `${base}${cleanPath}${cleanPath.includes("?") ? "&" : "?"}${encodeURIComponent(nosqlBase + "[$ne]")}=null`, payload: `GET ${cleanPath}?${nosqlBase}[$ne]=null` });

    // Baseline first: if the CLEAN request already 5xxs or leaks DB errors,
    // a payload-triggered error proves nothing (endpoint broken for other
    // reasons) — skip this route instead of fabricating an SQLi finding.
    const baseline = await probe(`${base}${cleanPath}`, { method: "GET", headers: { accept: "application/json" } });
    checksRun++;
    if (!baseline || baseline.status === 404) continue;
    if (baseline.status >= 500 || DB_ERROR_RE.test(baseline.text)) {
      progress.log("info", `GET ${cleanPath}: baseline already errors — injection probe inconclusive, skipped`);
      continue;
    }

    let hit: { payload: string; res: NonNullable<Awaited<ReturnType<typeof probe>>> } | null = null;
    for (const c of candidates) {
      const res = await probe(c.url, { method: "GET", headers: { accept: "application/json" } });
      checksRun++;
      if (!res || res.status === 404) continue;
      // Strong DB-error signature required — a bare 5xx is NOT SQLi evidence
      // (stack-trace leakage on 5xx is covered separately by Test 3c).
      if (DB_ERROR_RE.test(res.text)) { hit = { payload: c.payload, res }; break; }
    }
    if (hit) {
      const endpoint = cleanPath;
      addFinding({
        ref: `sqli-${findings.length}`, type: "sqli", severity: "HIGH",
        title: `Potential SQL/NoSQL Injection & Stack Trace Exposure on ${endpoint}`,
        method: "GET", endpoint,
        evidence: {
          payload: hit.payload, requests: candidates.length,
          statusCodes: [hit.res.status], responseSnippet: snippet(hit.res.text),
          detail: "Error-inducing payload produced a database error signature (clean baseline did not) instead of a sanitized 400.",
        },
        middlewares: route.middlewares,
      });
      progress.log("crit", `${hit.payload} → ${hit.res.status} with DB error leakage — HIGH`);
    } else {
      // NOTE: boolean-blind differential probing (' OR '1'='1 vs ' OR '1'='2)
      // was removed — different search strings legitimately return different
      // result counts, so it produced false SQLi findings on secured apps.
      // Only strong DB-error signatures (above) count as injection evidence.
      passedChecks.push(`GET ${cleanPath} handles quote/NoSQL payloads without DB-error signals`);
    }
  }

  // ---------- Deep Test 3b: reflected XSS ----------
  const xssPayload = `<svg onload=alert(1337)>`;
  const xssRoutes = wants("xss") ? routes.filter((r) => r.method === "GET").slice(0, 6) : [];
  for (const route of xssRoutes) {
    const cleanPath = fillParams(route.path, "1");
    let hit: { payload: string; res: ProbeResult } | null = null;
    const url0 = new URL(`${base}${cleanPath.startsWith("/") ? cleanPath : "/" + cleanPath}`);
    const xssParams = [...new Set([...url0.searchParams.keys(), "q", "search", "query", "name", "test"])];
    for (const param of xssParams) {
      const url = withParams(cleanPath, { [param]: xssPayload });
      const res = await probe(url, { method: "GET", headers: { accept: "text/html,application/json" } });
      checksRun++;
      if (!res || res.status === 404) continue;
      // Reflected XSS only counts in an HTML context. Reflection inside a
      // JSON response is inert (browsers don't execute JSON as HTML) and
      // flagging it produced false findings on secured JSON APIs.
      const ct = res.headers.get("content-type") ?? "";
      if (ct.includes("text/html") && res.text.includes(xssPayload)) { hit = { payload: `GET ${cleanPath}?${param}=${xssPayload}`, res }; break; }
    }
    if (hit) {
      addFinding({
        ref: `xss-${findings.length}`, type: "xss", severity: "HIGH",
        title: `Reflected Cross-Site Scripting (XSS) on ${cleanPath}`,
        method: "GET", endpoint: cleanPath,
        evidence: {
          payload: hit.payload, requests: 4, statusCodes: [hit.res.status],
          responseSnippet: snippet(hit.res.text),
          detail: "Payload reflected verbatim (unencoded) into the response body — HTML/JS injection confirmed.",
        },
        middlewares: route.middlewares,
      });
      progress.log("crit", `XSS payload reflected on ${cleanPath} — HIGH`);
    } else {
      passedChecks.push(`GET ${cleanPath} does not reflect script payloads unencoded`);
    }
  }

  // ---------- Deep Test 3c: verbose error / stack-trace leakage ----------
  if (wants("error-leak")) {
    let verboseHit: { endpoint: string; payload: string; res: ProbeResult } | null = null;
    const paramRoutesForErrors = routes.filter((r) => /[:{]/.test(r.path)).slice(0, 4);
    for (const route of paramRoutesForErrors) {
      const badPath = fillParams(route.path, "notanumber!!");
      const res = await probe(`${base}${badPath}`, { method: "GET", headers: { accept: "application/json" } });
      checksRun++;
      if (res && res.status >= 500 && STACK_RE.test(res.text)) { verboseHit = { endpoint: fillParams(route.path, "1"), payload: `GET ${badPath}`, res }; break; }
    }
    if (!verboseHit) {
      for (const route of routes.filter((r) => r.method === "POST").slice(0, 3)) {
        const path = fillParams(route.path);
        const res = await probe(`${base}${path}`, { method: "POST", headers: { "content-type": "application/json" }, body: `{"email":` });
        checksRun++;
        if (res && res.status >= 500 && STACK_RE.test(res.text)) { verboseHit = { endpoint: path, payload: `POST ${path} malformed JSON`, res }; break; }
      }
    }
    if (verboseHit) {
      addFinding({
        ref: `err-${findings.length}`, type: "error-leak", severity: "MEDIUM",
        title: `Verbose Errors Leak Stack Traces on ${verboseHit.endpoint}`,
        method: "GET", endpoint: verboseHit.endpoint,
        evidence: {
          payload: verboseHit.payload, requests: 1, statusCodes: [verboseHit.res.status],
          responseSnippet: snippet(verboseHit.res.text),
          detail: "Malformed input produced a 5xx response containing stack-trace frames / internal paths instead of a sanitized error.",
        },
        middlewares: [],
      });
      progress.log("warn", `stack trace leaked by ${verboseHit.endpoint} — MEDIUM`);
    } else {
      passedChecks.push("Malformed-input probes produced no stack-trace leakage");
    }
  }

  // ---------- Deep Test 3d: JWT weaknesses (corpus + token endpoints) ----------
  progress.setStep("headers_probe");
  if (wants("jwt")) {
    // fetch likely token endpoints directly so the corpus contains real tokens
    for (const route of routes.filter((r) => /token|jwt/i.test(r.path) && r.method === "GET").slice(0, 3)) {
      const path = fillParams(route.path);
      const res = await probe(`${base}${path}`, { method: "GET", headers: { accept: "application/json" } });
      checksRun++;
      void res;
    }
    const tokens = new Set<string>();
    for (const e of corpus) for (const m of e.body.matchAll(JWT_RE)) tokens.add(m[0]);
    let jwtFindings = 0;
    let crackedSecret: string | null = null;
    let firstToken: string | null = null;
    for (const token of [...tokens].slice(0, 4)) {
      if (!firstToken) firstToken = token;
      const [h64, p64, s64] = token.split(".");
      let header: Record<string, unknown> = {}, payload: Record<string, unknown> = {};
      try { header = JSON.parse(b64urlDecode(h64)); payload = JSON.parse(b64urlDecode(p64)); } catch { continue; }
      const alg = String(header.alg ?? "");
      const hasExp = typeof payload.exp === "number";
      if (alg.toLowerCase() === "none" || s64.length < 4) {
        addFinding({
          ref: `jwt-${findings.length}`, type: "jwt", severity: "CRITICAL",
          title: "JWT Accepted With alg=none / Empty Signature",
          method: "GET", endpoint: "/", evidence: { payload: `JWT observed in responses: ${token.slice(0, 40)}…`, statusCodes: [200], detail: `Token header alg="${alg || "none"}" — unsigned tokens can be forged by anyone. Claims: ${JSON.stringify(payload).slice(0, 160)}` }, middlewares: [],
        });
        jwtFindings++;
        continue;
      }
      let cracked: string | null = null;
      if (alg === "HS256") {
        for (const secret of JWT_DICTIONARY) {
          const sig = createHmac("sha256", secret).update(`${h64}.${p64}`).digest();
          const given = Buffer.from(s64.replace(/-/g, "+").replace(/_/g, "/"), "base64");
          if (sig.equals(given)) { cracked = secret; break; }
        }
      }
      if (cracked !== null) {
        crackedSecret = cracked;
        addFinding({
          ref: `jwt-${findings.length}`, type: "jwt", severity: "HIGH",
          title: "Weak JWT Signing Secret (Recoverable)",
          method: "GET", endpoint: "/", evidence: { payload: `JWT observed in responses: ${token.slice(0, 40)}…`, statusCodes: [200], detail: `HS256 signature verified against a ${JWT_DICTIONARY.length}-word dictionary — the signing secret is weak/guessable, so anyone can forge tokens.${hasExp ? "" : " Token also has no exp claim."} Claims: ${JSON.stringify(payload).slice(0, 160)}` }, middlewares: [],
        });
        jwtFindings++;
      } else if (!hasExp) {
        addFinding({
          ref: `jwt-${findings.length}`, type: "jwt", severity: "MEDIUM",
          title: "JWT Without Expiration Claim",
          method: "GET", endpoint: "/", evidence: { payload: `JWT observed in responses: ${token.slice(0, 40)}…`, statusCodes: [200], detail: `Token has no exp claim (alg=${alg}); a leaked token stays valid indefinitely. Claims: ${JSON.stringify(payload).slice(0, 160)}` }, middlewares: [],
        });
        jwtFindings++;
      }
    }
    // Active forgery: alg=none (and cracked-secret) tokens against sensitive routes.
    if (firstToken) {
      const [h64, p64] = firstToken.split(".");
      let payloadObj: Record<string, unknown> = {};
      try { payloadObj = JSON.parse(b64urlDecode(p64)); } catch { /* ignore */ }
      const forgedPayload = { ...payloadObj, role: "admin" };
      const forgedNone = `${b64urlTest({ alg: "none", typ: "JWT" })}.${b64urlTest(forgedPayload)}.`;
      const forgeCandidates: { label: string; token: string }[] = [{ label: "alg=none", token: forgedNone }];
      if (crackedSecret) {
        const hsHeader = b64urlTest({ alg: "HS256", typ: "JWT" });
        const hsPayload = b64urlTest(forgedPayload);
        const sig = createHmac("sha256", crackedSecret).update(`${hsHeader}.${hsPayload}`).digest("base64url");
        forgeCandidates.push({ label: "weak-secret-forged", token: `${hsHeader}.${hsPayload}.${sig}` });
      }
      const forgeTargets = routes.filter((r) => SENSITIVE_RE.test(r.path) && r.method === "GET").slice(0, 2);
      for (const route of forgeTargets) {
        const path = fillParams(route.path);
        // Differential verification: forgery only counts if the SAME endpoint
        // rejects unauthenticated requests. A public endpoint returning 200
        // with any/no token is a broken-access matter, not token forgery.
        const baseRes = await probe(`${base}${path}`, { method: "GET", headers: { accept: "application/json" } });
        checksRun++;
        if (baseRes && baseRes.status === 200 && hasRealData(baseRes.text)) {
          progress.log("info", `GET ${path} is public (200 without token) — forgery test skipped`);
          continue;
        }
        if (!baseRes || (baseRes.status !== 401 && baseRes.status !== 403)) continue;
        for (const cand of forgeCandidates) {
          const res = await probe(`${base}${path}`, { method: "GET", headers: { accept: "application/json", authorization: `Bearer ${cand.token}` } });
          checksRun++;
          if (res && res.status === 200 && hasRealData(res.text)) {
            addFinding({
              ref: `jwt-${findings.length}`, type: "jwt", severity: "CRITICAL",
              title: `Forged JWT Accepted (${cand.label === "alg=none" ? "alg=none" : "Weak Secret"}) on ${path}`,
              method: "GET", endpoint: path,
              evidence: { payload: `GET ${path} with forged ${cand.label} Bearer token (role=admin)`, requests: 1, statusCodes: [res.status], responseSnippet: snippet(res.text), detail: `Unauthenticated request was rejected (${baseRes.status}) but a self-minted admin token was accepted with data — signature validation is missing or not enforced.` },
              middlewares: route.middlewares,
            });
            jwtFindings++;
            progress.log("crit", `forged JWT (${cand.label}) accepted on ${path} — CRITICAL`);
            break;
          }
        }
      }
    }
    if (jwtFindings === 0) {
      passedChecks.push(tokens.size ? `${tokens.size} observed JWT(s) use strong secrets and carry exp` : "No JWTs observed in responses to audit");
    }
  }

  // ---------- Deep Test 3e: cookie hardening (corpus + session routes) ----------
  if (wants("cookie")) {
    for (const route of routes.filter((r) => /session|cookie/i.test(r.path) && r.method === "GET").slice(0, 2)) {
      const res = await probe(`${base}${fillParams(route.path)}`, { method: "GET" });
      checksRun++;
      void res;
    }
    const byName = new Map<string, { secure: boolean; httpOnly: boolean; sameSite: boolean }>();
    for (const e of corpus) {
      const cookies = e.headers.getSetCookie ? e.headers.getSetCookie() : [];
      for (const c of cookies) {
        const name = c.split(";")[0]?.split("=")[0]?.trim();
        if (!name || byName.has(name)) continue;
        byName.set(name, { secure: /;\s*Secure\b/i.test(c), httpOnly: /;\s*HttpOnly\b/i.test(c), sameSite: /;\s*SameSite=/i.test(c) });
      }
    }
    // Secure flag is only meaningful on HTTPS origins (browsers ignore it on http)
    const needsSecure = checked.url.protocol === "https:";
    const sessionLike = [...byName.entries()].filter(([n]) => /sess|token|auth|jwt|sid|access/i.test(n) && (!byName.get(n)?.httpOnly || (needsSecure && !byName.get(n)?.secure)));
    const otherWeak = [...byName.entries()].filter(([n]) => !/sess|token|auth|jwt|sid|access/i.test(n) && !byName.get(n)?.httpOnly);
    if (sessionLike.length) {
      addFinding({
        ref: `cookie-${findings.length}`, type: "cookie", severity: "MEDIUM",
        title: `Session Cookie(s) Missing HttpOnly/Secure Flags: ${sessionLike.map(([n]) => n).join(", ")}`,
        method: "GET", endpoint: "/", evidence: { payload: "Cookies observed across probe responses", statusCodes: [200], detail: sessionLike.map(([n, f]) => `${n} [Secure=${f.secure} HttpOnly=${f.httpOnly} SameSite=${f.sameSite}]`).join("; ") }, middlewares: [],
      });
      progress.log("warn", `session cookie(s) lack hardening: ${sessionLike.map(([n]) => n).join(", ")}`);
    } else if (otherWeak.length) {
      addFinding({
        ref: `cookie-${findings.length}`, type: "cookie", severity: "LOW",
        title: `Cookie(s) Missing HttpOnly Flag: ${otherWeak.map(([n]) => n).join(", ")}`,
        method: "GET", endpoint: "/", evidence: { payload: "Cookies observed across probe responses", statusCodes: [200], detail: otherWeak.map(([n, f]) => `${n} [Secure=${f.secure} HttpOnly=${f.httpOnly} SameSite=${f.sameSite}]`).join("; ") }, middlewares: [],
      });
    }
    if (byName.size && !sessionLike.length && !otherWeak.length) passedChecks.push(`All ${byName.size} observed cookie(s) carry Secure/HttpOnly flags`);
    if (!byName.size) passedChecks.push("No cookies set in any probed response");
  }

  // ---------- Deep Test 3f: technology fingerprint disclosure ----------
  if (wants("fingerprint")) {
    const poweredBy = rootRes.headers.get("x-powered-by");
    checksRun++;
    if (poweredBy) {
      addFinding({
        ref: `fp-${findings.length}`, type: "fingerprint", severity: "LOW",
        title: `Technology Fingerprint Disclosure (X-Powered-By: ${poweredBy})`,
        method: "GET", endpoint: "/", evidence: { payload: "GET / response headers", statusCodes: [rootRes.status], detail: `X-Powered-By: ${poweredBy} advertises the exact framework, helping attackers pick working exploits.` }, middlewares: [],
      });
    } else {
      passedChecks.push("No X-Powered-By framework fingerprint in responses");
    }
  }

  // ---------- Deep Test 3g: GraphQL introspection ----------
  if (wants("discovery")) {
    const gqlTargets = [...new Set([...routes.filter((r) => /graphql/i.test(r.path)).map((r) => fillParams(r.path)), "/graphql", "/api/graphql"])].slice(0, 3);
    let gqlHit = false;
    for (const path of gqlTargets) {
      const res = await probe(`${base}${path}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ query: "{__schema{types{name}}}" }) });
      checksRun++;
      let gqlReal = false;
      if (res && res.status === 200) {
        try { const j = JSON.parse(res.text) as { data?: { __schema?: unknown } } | null; gqlReal = Boolean(j?.data?.__schema); } catch { /* not GraphQL JSON */ }
      }
      if (res && gqlReal) {
        gqlHit = true;
        addFinding({
          ref: `gql-${findings.length}`, type: "discovery", severity: "HIGH",
          title: `GraphQL Introspection Enabled on ${path}`,
          method: "POST", endpoint: path,
          evidence: { payload: `POST ${path} {"query":"{__schema{types{name}}}"}`, requests: 1, statusCodes: [res.status], responseSnippet: snippet(res.text), detail: "Introspection query returned the full schema — attackers can enumerate every type, field and resolver, including hidden admin mutations." },
          middlewares: [],
        });
        progress.log("crit", `GraphQL introspection enabled on ${path} — HIGH`);
        break;
      }
    }
    if (!gqlHit) passedChecks.push("GraphQL introspection not enabled on probed endpoints");
  }

  // ---------- Deep Test 3h: SSRF signals + open redirect ----------
  if (wants("ssrf")) {
    const ssrfRoutes = routes.filter((r) => r.method === "GET").slice(0, 5);
    let ssrfHits = 0;
    for (const route of ssrfRoutes) {
      const cleanPath = fillParams(route.path, "1");
      // Open redirect: user-controlled redirect parameter to an external host
      for (const param of ["url", "redirect", "next", "returnUrl", "continue"]) {
        const u = withParams(cleanPath, { [param]: "https://example.com/" });
        const res = await probe(u, { method: "GET", headers: { accept: "text/html" } });
        checksRun++;
        const loc = res?.headers.get("location") ?? "";
        if (res && (res.status === 301 || res.status === 302 || res.status === 303 || res.status === 307 || res.status === 308) && loc.startsWith("https://example.com")) {
          ssrfHits++;
          addFinding({
            ref: `ssrf-${findings.length}`, type: "ssrf", severity: "MEDIUM",
            title: `Open Redirect via ?${param}= on ${cleanPath}`,
            method: "GET", endpoint: cleanPath,
            evidence: { payload: `GET ${cleanPath}?${param}=https://example.com/`, requests: 1, statusCodes: [res.status], responseSnippet: `Location: ${loc}`, detail: "Server redirects to an attacker-controlled external URL from a user-supplied parameter — phishing from a trusted domain." },
            middlewares: route.middlewares,
          });
          progress.log("warn", `open redirect on ${cleanPath} (?${param}=) — MEDIUM`);
          break;
        }
        if (res && res.status === 404) break;
      }
      // In-band SSRF signal: ask the server to fetch cloud metadata
      for (const param of ["url", "feed", "imageUrl", "fetch"]) {
        const u = withParams(cleanPath, { [param]: "http://169.254.169.254/latest/meta-data/" });
        const res = await probe(u, { method: "GET", headers: { accept: "application/json,text/html" } });
        checksRun++;
        // Require actual metadata CONTENT — an echoed request URL in an error
        // message ("latest/meta-data") alone must never count as SSRF proof.
        if (res && /ami-id|instance-id|iam\/security-credentials|AccessKeyId|SecretAccessKey/i.test(res.text)) {
          ssrfHits++;
          addFinding({
            ref: `ssrf-${findings.length}`, type: "ssrf", severity: "CRITICAL",
            title: `Server-Side Request Forgery (SSRF) on ${cleanPath}`,
            method: "GET", endpoint: cleanPath,
            evidence: { payload: `GET ${cleanPath}?${param}=http://169.254.169.254/latest/meta-data/`, requests: 1, statusCodes: [res.status], responseSnippet: snippet(res.text), detail: "Server fetched the cloud metadata address and returned its content — full SSRF confirmed." },
            middlewares: route.middlewares,
          });
          progress.log("crit", `SSRF confirmed on ${cleanPath} — CRITICAL`);
          break;
        }
        if (res && res.status === 404) break;
      }
    }
    if (!ssrfHits) passedChecks.push("No open-redirect or in-band SSRF signals on probed parameters");
  }

  // ---------- Test 4: headers & CORS ----------
  progress.setStep("headers_probe");
  const siteRes = rootRes;
  checksRun += 3;
  const h = siteRes.headers;
  const missing: string[] = [];
  if (!h.get("content-security-policy")) missing.push("Content-Security-Policy");
  if (!h.get("x-frame-options")) missing.push("X-Frame-Options");
  if (missing.length > 0 && wants("headers")) {
    addFinding({
      ref: `hdr-${findings.length}`, type: "headers", severity: "MEDIUM",
      title: `Missing Security Headers (${missing.join(", ")})`,
      method: "GET", endpoint: "/",
      evidence: {
        payload: `GET ${base}/ → inspected response headers`,
        statusCodes: [siteRes.status],
        detail: `Missing: ${missing.join(", ")}. Present: ${["content-security-policy", "x-frame-options", "strict-transport-security", "x-content-type-options"].filter((x) => h.get(x)).join(", ") || "none of the checked set"}.`,
      },
      middlewares: [],
    });
    progress.log("warn", `missing security headers: ${missing.join(", ")}`);
  } else if (wants("headers")) {
    passedChecks.push("Content-Security-Policy and X-Frame-Options present");
  }
  // HSTS is only defined for HTTPS origins — flagging its absence on plain
  // http/localhost targets is noise, not a finding.
  if (!h.get("strict-transport-security") && wants("hsts") && checked.url.protocol === "https:") {
    addFinding({
      ref: `hsts-${findings.length}`, type: "hsts", severity: "LOW",
      title: "Missing Strict-Transport-Security (HSTS)",
      method: "GET", endpoint: "/",
      evidence: { statusCodes: [siteRes.status], detail: "HSTS header absent. Note: HSTS is ignored over plain http/localhost, but should be set in production behind HTTPS." },
      middlewares: [],
    });
  } else if (wants("hsts")) {
    passedChecks.push(checked.url.protocol === "https:" ? "Strict-Transport-Security present" : "HSTS not applicable over plain HTTP");
  }

  const corsRes = wants("cors") ? await probe(`${base}/`, { method: "GET", headers: { origin: "https://evil-probe.example" } }) : null;
  if (wants("cors")) checksRun++;
  const acao = corsRes?.headers.get("access-control-allow-origin") ?? null;
  const acac = corsRes?.headers.get("access-control-allow-credentials") ?? null;
  if (acao && acao !== "null" && (acao === "*" || acao === "https://evil-probe.example")) {
    const wildcardWithCreds = acao === "*" && acac === "true";
    const reflected = acao === "https://evil-probe.example" && acac === "true";
    if (wildcardWithCreds || reflected) {
      addFinding({
        ref: `cors-${findings.length}`, type: "cors", severity: "MEDIUM",
        title: "Overly Permissive CORS (Wildcard/Reflected Origin with Credentials)",
        method: "GET", endpoint: "/",
        evidence: {
          payload: "GET / with Origin: https://evil-probe.example",
          statusCodes: corsRes ? [corsRes.status] : [],
          detail: `Access-Control-Allow-Origin: ${acao}; Access-Control-Allow-Credentials: ${acac}. Any website can make credentialed reads.`,
        },
        middlewares: [],
      });
      progress.log("warn", `CORS reflects/wildcards origin with credentials (${acao})`);
    } else {
      // Wildcard CORS WITHOUT credentials on a public API is intended behavior
      // (public data, no credentialed reads possible) — not a finding.
      passedChecks.push(`CORS allows ${acao} without credentials — no credentialed exposure`);
    }
  } else if (wants("cors")) {
    passedChecks.push("CORS does not wildcard/reflect arbitrary origins with credentials");
  }

  // ---------- 120-technique attack suite (non-destructive, evidence-only) ----------
  progress.setStep("injection_probe");
  progress.log("info", "attack suite: running 120-technique catalog probes (canary/differential — only confirmed techniques become findings)");
  const attackResult = await runAttackSuite({
    base,
    isHttps: checked.url.protocol === "https:",
    routes,
    corpus,
    rootHeaders: rootRes.headers,
    probe,
    addFinding,
    log: progress.log,
    // Write-type probes (account creation, reset emails) are off unless explicitly requested.
    enabled: (g) => (g === "write" ? Boolean(only?.has("write")) : !only || only.has(g) || only.has("attack")),
  });
  checksRun += attackResult.checksRun;
  passedChecks.push(...attackResult.passedChecks);
  const confirmedViaSuite = findings.filter((f) => f.attackId !== undefined).length;
  progress.log(confirmedViaSuite ? "warn" : "ok", `attack suite done: ${attackResult.checksRun} probes · ${confirmedViaSuite} catalog finding(s) confirmed · ${attackResult.coverage.manual} techniques manual-only (listed, never auto-fired)`);

  return { findings, passedChecks, checksRun, attackCoverage: { ...attackResult.coverage, confirmed: confirmedViaSuite } };
}
