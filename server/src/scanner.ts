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

async function probe(url: string, init: RequestInit = {}): Promise<{ status: number; text: string; headers: Headers } | null> {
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

  // ---------- reachability ----------
  progress.log("info", `target ${base} · ${routes.length} routes received from SDK`);
  const rootRes = await probe(`${base}/`);
  if (!rootRes) {
    throw new Error(`Target unreachable at ${base} — is the app running?`);
  }
  progress.log("ok", `target reachable (GET / → ${rootRes.status})`);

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
      passedChecks.push(`GET ${path} correctly rejects unauthenticated requests (${res.status})`);
      progress.log("ok", `GET ${path} → ${res.status} (auth enforced)`);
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
