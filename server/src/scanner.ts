import { createHmac } from "node:crypto";
import { assertPublicTarget } from "./ssrf.js";
import type { DiscoveredRoute, Evidence, RawFinding, ScanLog } from "./types.js";

export interface ScanProgress {
  setStep: (id: string, detail?: string) => void;
  log: (level: ScanLog["level"], text: string) => void;
}

export interface ScanResult {
  findings: RawFinding[];
  passedChecks: string[];
  checksRun: number;
}

const TIMEOUT_MS = 5000;
const AUTH_RE = /login|auth|signin|otp|password|reset/i;
const SENSITIVE_RE = /admin|users|orders|delete|export|config|dashboard/i;
const DB_ERROR_RE = /sql syntax|prisma|mongoser|unterminated quoted string|you have an error in your sql|sqlite|syntax error|traceback|at .*\(.*:\d+:\d+\)/i;

type ProbeResult = { status: number; text: string; headers: Headers };
interface CorpusEntry { url: string; status: number; body: string; headers: Headers }

async function probeRaw(url: string, init: RequestInit = {}): Promise<ProbeResult | null> {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), TIMEOUT_MS);
  try {
    const res = await fetch(url, { redirect: "manual", signal: ctrl.signal, ...init });
    const text = await res.text().catch(() => "");
    return { status: res.status, text, headers: res.headers };
  } catch {
    return null;
  } finally {
    clearTimeout(t);
  }
}

function fillParams(path: string, value = "1"): string {
  return path.replace(/\{[^}]+\}/g, value).replace(/:[A-Za-z_][\w-]*/g, value).replace(/\*/g, value);
}

const STACK_RE = /at\s+[\w.<anonymous>]+\s*\([^)]*:\d+:\d+\)|node_modules|Traceback \(most recent call last\)|File "[^"]+", line \d+/;
const JWT_RE = /eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}/g;
const JWT_DICTIONARY = ["secret", "jwtsecret", "jwt_secret", "mysecret", "mysecret123", "secret123", "changeme", "change-me", "password", "password123", "demo", "test", "supersecret", "super-secret", "key", "token", "debug", "dev", "development", "default", "letmein", "admin", "hunter2", "s3cr3t", "your-256-bit-secret", "this-is-a-secret", "1234567890", "qwerty"];

function b64urlDecode(input: string): string {
  return Buffer.from(input.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8");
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

export async function runScanner(baseUrl: string, routes: DiscoveredRoute[], progress: ScanProgress, opts: { allowPrivate?: boolean } = {}): Promise<ScanResult> {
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
    const k = `${f.type}:${f.method} ${f.endpoint}`;
    if (seen.has(k)) return;
    seen.add(k);
    findings.push(f);
  };

  // Response corpus: every probe response is collected for deep analysis
  // (JWT hunting, cookie flag audit) after the active tests finish.
  const corpus: CorpusEntry[] = [];
  const probe = async (url: string, init: RequestInit = {}): Promise<ProbeResult | null> => {
    const r = await probeRaw(url, init);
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
  for (const d of DISCOVERY_PATHS) {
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
  if (discoveryHits === 0) {
    passedChecks.push(`No exposed config/spec/metrics paths in ${DISCOVERY_PATHS.length}-path discovery probe`);
    progress.log("ok", "discovery probe: no sensitive paths exposed");
  }
  // ---------- Test 1: rate limiting / brute force ----------
  progress.setStep("auth_probe");
  const authRoutes = routes.filter((r) => AUTH_RE.test(r.path) && (r.method === "POST" || r.method === "GET" || r.method === "ALL"));
  const loginTargets = (authRoutes.length ? authRoutes : routes.filter((r) => AUTH_RE.test(r.path))).slice(0, 3);
  if (loginTargets.length === 0) {
    progress.log("info", "no auth/login routes discovered — brute-force probe skipped");
    passedChecks.push("No login/auth routes exposed to brute-force probing");
  }
  for (const route of loginTargets) {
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
    const locked = statuses.filter((s) => s === 429 || s === 403).length;
    const processed = statuses.filter((s) => s === 401 || s === 400 || s === 200).length;
    if (locked === 0 && processed >= 10) {
      const evidence: Evidence = {
        payload: `15× POST ${path} {"email":"test@probe.local","password":"wrong_password_probe"} in ${durationMs}ms`,
        requests: 15, durationMs, statusCodes: statuses,
        responseSnippet: snippet(attempts.find((a) => a)?.text ?? ""),
        detail: `0 of 15 attempts returned 429/403; credential checks were processed at full speed.`,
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
  const sensitive = routes.filter((r) => SENSITIVE_RE.test(r.path)).slice(0, 8);
  // include the path shapes even if SDK saw them under a different method
  for (const route of sensitive) {
    const path = fillParams(route.path);
    const url = `${base}${path}`;
    const res = await probe(url, { method: "GET", headers: { accept: "application/json" } });
    checksRun++;
    if (!res || res.status === 404) continue;
    const trimmed = res.text.trim();
    const looksLikeData = res.status === 200 && trimmed.length > 1 && (trimmed.startsWith("{") || trimmed.startsWith("["));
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
      const fTrim = forged?.text.trim() ?? "";
      if (forged && forged.status === 200 && (fTrim.startsWith("{") || fTrim.startsWith("["))) {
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
  if (sensitive.length === 0) {
    passedChecks.push("No sensitive admin/user/order routes discovered");
    progress.log("info", "no sensitive routes discovered — access-control probe skipped");
  }

  // ---------- Test 3: SQLi/NoSQLi error leakage ----------
  progress.setStep("injection_probe");
  const paramRoutes = routes.filter((r) => /[:{]/.test(r.path) || r.method === "GET").slice(0, 8);
  for (const route of paramRoutes) {
    const cleanPath = fillParams(route.path, "1");
    const attackPath = fillParams(route.path, "1'");
    const candidates: { url: string; payload: string }[] = [];
    if (/:|{/.test(route.path)) candidates.push({ url: `${base}${attackPath}`, payload: `GET ${attackPath}` });
    candidates.push({ url: `${base}${cleanPath}?id=1'`, payload: `GET ${cleanPath}?id=1'` });
    candidates.push({ url: `${base}${cleanPath}?id%5B%24ne%5D=null`, payload: `GET ${cleanPath}?id[$ne]=null` });

    let hit: { payload: string; res: NonNullable<Awaited<ReturnType<typeof probe>>> } | null = null;
    for (const c of candidates) {
      const res = await probe(c.url, { method: "GET", headers: { accept: "application/json" } });
      checksRun++;
      if (!res || res.status === 404) continue;
      if (res.status >= 500 || DB_ERROR_RE.test(res.text)) { hit = { payload: c.payload, res }; break; }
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
          detail: "Error-inducing payload produced a 5xx / database error signature instead of a sanitized 400.",
        },
        middlewares: route.middlewares,
      });
      progress.log("crit", `${hit.payload} → ${hit.res.status} with DB error leakage — HIGH`);
    } else {
      passedChecks.push(`GET ${endpointSafe(cleanPath)} handles quote/NoSQL payloads without error leakage`);
    }
  }
  function endpointSafe(p: string) { return p; }

  // ---------- Deep Test 3b: reflected XSS ----------
  const xssPayload = `<svg onload=alert(1337)>`;
  const xssRoutes = routes.filter((r) => r.method === "GET").slice(0, 6);
  for (const route of xssRoutes) {
    const cleanPath = fillParams(route.path, "1");
    let hit: { payload: string; res: ProbeResult } | null = null;
    for (const param of ["q", "search", "query", "name"]) {
      const url = `${base}${cleanPath}?${param}=${encodeURIComponent(xssPayload)}`;
      const res = await probe(url, { method: "GET", headers: { accept: "text/html,application/json" } });
      checksRun++;
      if (!res || res.status === 404) continue;
      if (res.text.includes(xssPayload)) { hit = { payload: `GET ${cleanPath}?${param}=${xssPayload}`, res }; break; }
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
  {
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
  {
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
    for (const token of [...tokens].slice(0, 4)) {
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
    if (jwtFindings === 0) {
      passedChecks.push(tokens.size ? `${tokens.size} observed JWT(s) use strong secrets and carry exp` : "No JWTs observed in responses to audit");
    }
  }

  // ---------- Deep Test 3e: cookie hardening (corpus + session routes) ----------
  {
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
    const sessionLike = [...byName.entries()].filter(([n]) => /sess|token|auth|jwt|sid|access/i.test(n) && (!byName.get(n)?.httpOnly || !byName.get(n)?.secure));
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
  {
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

  // ---------- Test 4: headers & CORS ----------
  progress.setStep("headers_probe");
  const siteRes = rootRes;
  checksRun += 3;
  const h = siteRes.headers;
  const missing: string[] = [];
  if (!h.get("content-security-policy")) missing.push("Content-Security-Policy");
  if (!h.get("x-frame-options")) missing.push("X-Frame-Options");
  if (missing.length > 0) {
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
  } else {
    passedChecks.push("Content-Security-Policy and X-Frame-Options present");
  }
  if (!h.get("strict-transport-security")) {
    addFinding({
      ref: `hsts-${findings.length}`, type: "hsts", severity: "LOW",
      title: "Missing Strict-Transport-Security (HSTS)",
      method: "GET", endpoint: "/",
      evidence: { statusCodes: [siteRes.status], detail: "HSTS header absent. Note: HSTS is ignored over plain http/localhost, but should be set in production behind HTTPS." },
      middlewares: [],
    });
  } else {
    passedChecks.push("Strict-Transport-Security present");
  }

  const corsRes = await probe(`${base}/`, { method: "GET", headers: { origin: "https://evil-probe.example" } });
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
      addFinding({
        ref: `cors-${findings.length}`, type: "cors", severity: "LOW",
        title: "Permissive CORS Access-Control-Allow-Origin",
        method: "GET", endpoint: "/",
        evidence: { payload: "GET / with Origin header", statusCodes: corsRes ? [corsRes.status] : [], detail: `Access-Control-Allow-Origin: ${acao} (no credentials) — tighten to an allowlist in production.` },
        middlewares: [],
      });
    }
  } else {
    passedChecks.push("CORS does not wildcard/reflect arbitrary origins with credentials");
  }

  return { findings, passedChecks, checksRun };
}
