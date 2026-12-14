/**
 * Local Mode probe engine — runs INSIDE the customer's app process/machine.
 * Used when the target app is on localhost and the DebugHunter server cannot
 * reach it. The SDK executes the same core active checks locally and ships
 * only the findings (evidence snippets) to the backend for AI analysis.
 * The server never contacts localhost in this mode.
 */
export interface LocalRoute { method: string; path: string; middlewares: string[] }

export interface LocalFinding {
  ref: string;
  type: "rate-limit" | "broken-access" | "sqli" | "headers" | "hsts" | "xss" | "error-leak";
  title: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  method: string;
  endpoint: string;
  evidence: { payload?: string; requests?: number; durationMs?: number; statusCodes: number[]; responseSnippet?: string; detail?: string };
  middlewares: string[];
}

export interface LocalScanResult {
  findings: LocalFinding[];
  passedChecks: string[];
  checksRun: number;
  logs: string[];
}

const AUTH_RE = /login|auth|signin|otp|password|reset|token/i;
const SENSITIVE_RE = /admin|users|orders|delete|export|config|dashboard|stats/i;
// Strong DB-error signatures ONLY — bare 5xx/stack text is error-leak evidence, not SQLi.
const DB_ERROR_RE = /sql syntax|you have an error in your sql|unterminated quoted string|syntax error at or near|pg::|postgres(?:ql)? error|prisma(?:client)?(?:known)?(?:request)?error|mongoservererror|mongodb.*error|sqlite3? error|mysql2? error|ORA-\d{5}|SQLSTATE/i;
const STACK_RE = /at\s+[\w.<anonymous>]+\s*\([^)]*:\d+:\d+\)|node_modules|Traceback \(most recent call last\)/;

type ProbeResult = { status: number; text: string; headers: Headers };

async function probe(url: string, init: RequestInit = {}): Promise<ProbeResult | null> {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), 4000);
  try {
    const res = await fetch(url, { redirect: "manual", signal: ctrl.signal, ...init });
    return { status: res.status, text: await res.text().catch(() => ""), headers: res.headers };
  } catch {
    return null;
  } finally {
    clearTimeout(t);
  }
}

function fillParams(path: string, value = "1"): string {
  return path.replace(/\{[^}]+\}/g, value).replace(/:[A-Za-z_][\w-]*/g, value).replace(/\*/g, value);
}

function snippet(text: string, n = 300): string {
  const s = text.replace(/\s+/g, " ").trim();
  return s.length > n ? s.slice(0, n) + "…" : s;
}

/** Substantive JSON data (not an error envelope / empty placeholder / HTML shell)? */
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
      return Object.keys(obj).filter((k) => !["error", "message", "status", "success", "code", "ok"].includes(k.toLowerCase())).length > 0;
    }
    return false;
  } catch {
    return t.length > 20;
  }
}

export async function runLocalScan(baseUrl: string, routes: LocalRoute[]): Promise<LocalScanResult> {
  const base = baseUrl.replace(/\/$/, "");
  const findings: LocalFinding[] = [];
  const passedChecks: string[] = [];
  const logs: string[] = [];
  let checksRun = 0;
  const seen = new Set<string>();
  const add = (f: LocalFinding) => {
    const k = `${f.type}:${f.method} ${f.endpoint}`;
    if (seen.has(k)) return;
    seen.add(k);
    findings.push(f);
  };
  const log = (m: string) => logs.push(m);

  log(`local probes against ${base} (${routes.length} routes)`);
  const root = await probe(`${base}/`);
  if (!root) throw new Error(`Local target unreachable at ${base}`);

  // 1) Rate limiting / brute force
  const authRoutes = routes.filter((r) => AUTH_RE.test(r.path)).slice(0, 3);
  for (const route of authRoutes) {
    const path = fillParams(route.path);
    const started = Date.now();
    const attempts = await Promise.all(Array.from({ length: 15 }, () =>
      probe(`${base}${path}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ email: "test@probe.local", username: "test@probe.local", password: "wrong_password_probe", otp: "000000" }) }),
    ));
    const durationMs = Date.now() - started;
    checksRun++;
    const statuses = attempts.map((a) => a?.status ?? 0);
    const LOCKOUT_RE = /too many|rate.?limit|throttl|locked|try again later|retry-after/i;
    const locked = attempts.filter((a) => a && (a.status === 429 || a.status === 403 || a.status === 423 || a.headers.get("retry-after") !== null || LOCKOUT_RE.test(a.text))).length;
    const processed = statuses.filter((s) => s === 401 || s === 400 || s === 200).length;
    // Credential check must actually have been reached (401s) — validation-only
    // responses (400) prove nothing about auth throttling.
    const credentialChecked = statuses.filter((s) => s === 401).length >= 5;
    if (!credentialChecked && locked === 0 && processed >= 10 && attempts.some((a) => a && a.status !== 404)) {
      passedChecks.push(`POST ${path}: brute-force probe inconclusive (credential check not reached)`);
      log(`rate-limit probe inconclusive on ${path} (no 401s)`);
    } else if (attempts.some((a) => a && a.status !== 404) && locked === 0 && processed >= 10) {
      add({ ref: `local-rate-${findings.length}`, type: "rate-limit", severity: "CRITICAL", title: `Missing Rate Limiting / Brute-Force Protection on ${path}`, method: "POST", endpoint: path, evidence: { payload: `15× POST ${path} {"email":"test@probe.local","password":"wrong_password_probe"} in ${durationMs}ms`, requests: 15, durationMs, statusCodes: statuses, responseSnippet: snippet(attempts.find((a) => a)?.text ?? ""), detail: "0 of 15 attempts returned 429/403 (local SDK probe)." }, middlewares: route.middlewares });
      log(`CRITICAL rate-limit missing on ${path}`);
    } else if (attempts.some((a) => a && a.status !== 404)) {
      passedChecks.push(`POST ${path} throttled brute-force attempts (${locked}× 429/403 of 15)`);
    }
  }

  // 2) Unauthenticated access (+ forged token variant)
  for (const route of routes.filter((r) => SENSITIVE_RE.test(r.path)).slice(0, 8)) {
    const path = fillParams(route.path);
    const res = await probe(`${base}${path}`, { method: "GET", headers: { accept: "application/json" } });
    checksRun++;
    if (!res || res.status === 404) continue;
    const hasData = res.status === 200 && hasRealData(res.text);
    if (hasData) {
      add({ ref: `local-ac-${findings.length}`, type: "broken-access", severity: "CRITICAL", title: `Broken Access Control (Unauthenticated Access) on ${path}`, method: "GET", endpoint: path, evidence: { payload: `GET ${path} (no Authorization header)`, requests: 1, statusCodes: [200], responseSnippet: snippet(res.text), detail: "Local SDK probe: endpoint returned JSON data unauthenticated." }, middlewares: route.middlewares });
      log(`CRITICAL unauthenticated access on ${path}`);
    } else if (res.status === 401 || res.status === 403) {
      const forged = await probe(`${base}${path}`, { method: "GET", headers: { accept: "application/json", authorization: "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhdHRhY2tlciJ9.invalid" } });
      checksRun++;
      if (forged && forged.status === 200 && hasRealData(forged.text)) {
        add({ ref: `local-ac-${findings.length}`, type: "broken-access", severity: "CRITICAL", title: `Authentication Not Validated (Forged Token Accepted) on ${path}`, method: "GET", endpoint: path, evidence: { payload: `GET ${path} with forged Bearer token`, requests: 1, statusCodes: [forged.status], responseSnippet: snippet(forged.text), detail: "Token with invalid signature was accepted while no-token was rejected." }, middlewares: route.middlewares });
      } else {
        passedChecks.push(`GET ${path} rejects unauthenticated and forged-token requests`);
      }
    }
  }

  // 3) SQLi/NoSQLi error leakage + verbose errors
  for (const route of routes.filter((r) => /[:{]/.test(r.path) || r.method === "GET").slice(0, 8)) {
    const clean = fillParams(route.path, "1");
    const candidates = [
      ...( /[:{]/.test(route.path) ? [`GET ${fillParams(route.path, "1'" )}`] : [] ),
      `GET ${clean}?id=1'`,
      `GET ${clean}?id[$ne]=null`,
    ];
    // Baseline: clean request already erroring => payload proves nothing, skip.
    const baseline = await probe(`${base}${clean}`, { method: "GET", headers: { accept: "application/json" } });
    checksRun++;
    if (!baseline || baseline.status === 404) continue;
    if (baseline.status >= 500 || DB_ERROR_RE.test(baseline.text)) {
      log(`injection probe inconclusive on ${clean} (baseline errors)`);
      continue;
    }
    let hit: { payload: string; res: ProbeResult } | null = null;
    for (const payload of candidates) {
      const pathPart = payload.slice(4);
      const res = await probe(`${base}${pathPart}`, { method: "GET", headers: { accept: "application/json" } });
      checksRun++;
      if (!res || res.status === 404) continue;
      if (DB_ERROR_RE.test(res.text)) { hit = { payload, res }; break; }
    }
    if (hit) {
      add({ ref: `local-sqli-${findings.length}`, type: "sqli", severity: "HIGH", title: `Potential SQL/NoSQL Injection & Stack Trace Exposure on ${clean}`, method: "GET", endpoint: clean, evidence: { payload: hit.payload, requests: candidates.length, statusCodes: [hit.res.status], responseSnippet: snippet(hit.res.text), detail: "Local SDK probe: error-inducing payload produced a DB error signature (clean baseline did not)." }, middlewares: route.middlewares });
      log(`HIGH injection error leakage on ${clean}`);
    } else {
      passedChecks.push(`GET ${clean} handles quote/NoSQL payloads without error leakage`);
    }
    if (/:|{/.test(route.path)) {
      const bad = fillParams(route.path, "notanumber!!");
      const res = await probe(`${base}${bad}`, { method: "GET", headers: { accept: "application/json" } });
      checksRun++;
      if (res && res.status >= 500 && STACK_RE.test(res.text)) {
        add({ ref: `local-err-${findings.length}`, type: "error-leak", severity: "MEDIUM", title: `Verbose Errors Leak Stack Traces on ${clean}`, method: "GET", endpoint: clean, evidence: { payload: `GET ${bad}`, requests: 1, statusCodes: [res.status], responseSnippet: snippet(res.text), detail: "Malformed input returned a stack trace (local SDK probe)." }, middlewares: route.middlewares });
      }
    }
  }

  // 4) Reflected XSS (query reflection)
  const xssPayload = `<svg onload=alert(1337)>`;
  for (const route of routes.filter((r) => r.method === "GET").slice(0, 6)) {
    const clean = fillParams(route.path, "1");
    let hit: ProbeResult | null = null;
    let usedParam = "q";
    for (const param of ["q", "search", "query", "name"]) {
      const res = await probe(`${base}${clean}?${param}=${encodeURIComponent(xssPayload)}`, { method: "GET" });
      checksRun++;
      const ct = res?.headers.get("content-type") ?? "";
      if (res && res.status !== 404 && ct.includes("text/html") && res.text.includes(xssPayload)) { hit = res; usedParam = param; break; }
    }
    if (hit) {
      add({ ref: `local-xss-${findings.length}`, type: "xss", severity: "HIGH", title: `Reflected Cross-Site Scripting (XSS) on ${clean}`, method: "GET", endpoint: clean, evidence: { payload: `GET ${clean}?${usedParam}=${xssPayload}`, requests: 4, statusCodes: [hit.status], responseSnippet: snippet(hit.text), detail: "Payload reflected verbatim (local SDK probe)." }, middlewares: route.middlewares });
      log(`HIGH reflected XSS on ${clean}`);
    }
  }

  // 5) Security headers on /
  checksRun += 2;
  const missing: string[] = [];
  if (!root.headers.get("content-security-policy")) missing.push("Content-Security-Policy");
  if (!root.headers.get("x-frame-options")) missing.push("X-Frame-Options");
  if (missing.length) {
    add({ ref: `local-hdr-${findings.length}`, type: "headers", severity: "MEDIUM", title: `Missing Security Headers (${missing.join(", ")})`, method: "GET", endpoint: "/", evidence: { payload: `GET ${base}/ (local SDK probe)`, statusCodes: [root.status], detail: `Missing: ${missing.join(", ")}.` }, middlewares: [] });
  } else {
    passedChecks.push("Content-Security-Policy and X-Frame-Options present");
  }
  // HSTS only applies to HTTPS origins — never flag it on http/localhost.
  if (base.startsWith("https://") && !root.headers.get("strict-transport-security")) {
    add({ ref: `local-hsts-${findings.length}`, type: "hsts", severity: "LOW", title: "Missing Strict-Transport-Security (HSTS)", method: "GET", endpoint: "/", evidence: { statusCodes: [root.status], detail: "HSTS header absent (local SDK probe)." }, middlewares: [] });
  }

  return { findings, passedChecks, checksRun, logs };
}
