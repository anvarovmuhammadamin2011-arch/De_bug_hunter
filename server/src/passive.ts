import { assertPublicTarget, pinnedFetch, type PinnedResponse } from "./ssrf.js";
import type { Severity, Vulnerability } from "./types.js";

export interface PassiveResult {
  vulnerabilities: Vulnerability[];
  passedChecks: string[];
  checksRun: number;
  securityScore: number;
  finalUrl: string;
  status: number;
}

const PENALTY: Record<Severity, number> = { CRITICAL: 22, HIGH: 12, MEDIUM: 6, LOW: 3 };

/**
 * Passive header audit: exactly ONE GET request (plus redirect following by fetch).
 * No POSTs, no payloads, no endpoint enumeration — safe for any public site,
 * equivalent to a browser visit + reading the response headers.
 */
export async function passiveHeaderAudit(targetUrl: string, allowPrivate = false): Promise<PassiveResult> {
  // SSRF guard + DNS pinning: validate, connect to the validated IP, and
  // re-validate every redirect hop (max 5) before following it.
  let current = targetUrl;
  let res: PinnedResponse | null = null;
  let finalUrl = targetUrl;
  for (let hop = 0; hop <= 5; hop++) {
    const checked = await assertPublicTarget(current, allowPrivate);
    current = checked.url.toString();
    res = await pinnedFetch(current, { method: "GET", headers: { "user-agent": "Mozilla/5.0 DebugHunter passive header audit (single GET)" } }, checked.addresses[0]);
    finalUrl = current;
    const loc = res.headers.get("location");
    if ((res.status === 301 || res.status === 302 || res.status === 303 || res.status === 307 || res.status === 308) && loc) {
      current = new URL(loc, current).toString();
      continue;
    }
    break;
  }
  if (!res) throw new Error("Passive audit request failed");
  const statusCode = res.status;
  const h = res.headers;
  const get = (n: string) => h.get(n);
  const passedChecks: string[] = [];
  const vulnerabilities: Vulnerability[] = [];
  let checksRun = 0;

  const headerChecks: [string, string, string][] = [
    ["Content-Security-Policy", "content-security-policy", "Content-Security-Policy header present"],
    ["X-Frame-Options", "x-frame-options", "X-Frame-Options header present"],
    ["Strict-Transport-Security", "strict-transport-security", "Strict-Transport-Security (HSTS) present"],
    ["X-Content-Type-Options", "x-content-type-options", "X-Content-Type-Options: nosniff present"],
    ["Referrer-Policy", "referrer-policy", "Referrer-Policy present"],
    ["Permissions-Policy", "permissions-policy", "Permissions-Policy present"],
  ];
  const missingCore: string[] = [];
  for (const [label, name, passMsg] of headerChecks) {
    checksRun++;
    const v = get(name);
    if (v) passedChecks.push(passMsg);
    else if (label === "Content-Security-Policy" || label === "X-Frame-Options" || label === "X-Content-Type-Options") missingCore.push(label);
  }
  if (get("strict-transport-security")) { /* already counted above */ }

  const acao = get("access-control-allow-origin");
  checksRun++;
  if (!acao) passedChecks.push("No Access-Control-Allow-Origin header — default same-origin policy (not wildcard-permissive)");
  else if (acao === "*") passedChecks.push("Access-Control-Allow-Origin: * present without evidence of credentialed wildcard abuse (verify API CORS separately)");
  else passedChecks.push(`Access-Control-Allow-Origin: ${acao} (specific origin)`);

  if (missingCore.length > 0) {
    vulnerabilities.push({
      ref: "passive-headers",
      type: "headers",
      title: `Missing Security Headers (${missingCore.join(", ")})`,
      severity: "MEDIUM",
      endpoint: "/",
      method: "GET",
      cwe: "CWE-693",
      attackVector: `Passive audit sent a single GET ${targetUrl} and inspected response headers. The response (HTTP ${res.status}) was missing: ${missingCore.join(", ")}. No payloads or probes were sent.`,
      evidence: {
        payload: `GET ${targetUrl} (single passive request)`,
        statusCodes: [res.status],
        detail: `Present: ${headerChecks.filter(([, n]) => get(n)).map(([l]) => l).join(", ") || "none of the checked set"}. Missing core headers: ${missingCore.join(", ")}.`,
      },
      businessImpact: "Missing Content-Security-Policy removes the browser's main XSS mitigation layer; missing X-Frame-Options allows clickjacking (framing the site in a malicious page). Exploitability depends on the rest of the app, which a passive audit does not test.",
      vulnerableCodeExample: `// response ships without CSP / frame protection\napp.get('/', (req, res) => res.send(html));\n// → no Content-Security-Policy, no X-Frame-Options headers`,
      patchedCode: `import helmet from 'helmet';\n\napp.use(helmet({\n  contentSecurityPolicy: {\n    directives: {\n      defaultSrc: ["'self'"],\n      frameAncestors: ["'none'"], // clickjacking protection\n      objectSrc: ["'none'"],\n    },\n  },\n  frameguard: { action: 'deny' },     // X-Frame-Options: DENY\n  hsts: { maxAge: 31536000, includeSubDomains: true },\n  referrerPolicy: { policy: 'strict-origin-when-cross-origin' },\n}));`,
    });
  }

  if (!get("strict-transport-security") && targetUrl.startsWith("https:")) {
    vulnerabilities.push({
      ref: "passive-hsts",
      type: "hsts",
      title: "Missing Strict-Transport-Security (HSTS)",
      severity: "LOW",
      endpoint: "/",
      method: "GET",
      cwe: "CWE-319",
      attackVector: `Passive GET ${targetUrl} over HTTPS returned no Strict-Transport-Security header (HTTP ${res.status}).`,
      evidence: { payload: `GET ${targetUrl}`, statusCodes: [res.status], detail: "HSTS absent on an HTTPS response." },
      businessImpact: "Allows first-visit protocol-downgrade / SSL-stripping attacks in production.",
      vulnerableCodeExample: `// no HSTS — helmet() not installed/configured`,
      patchedCode: `import helmet from 'helmet';\napp.use(helmet.hsts({ maxAge: 31536000, includeSubDomains: true }));`,
    });
  }

  const rawCookies: unknown[] = h.getSetCookie ? h.getSetCookie() : get("set-cookie") ? [get("set-cookie")] : [];
  const cookies: string[] = rawCookies.filter((x): x is string => typeof x === "string");
  const insecureCookies: string[] = [];
  for (const c of cookies) {
    checksRun++;
    const name = c.split(";")[0]?.split("=")[0]?.trim() || "cookie";
    const missingFlags: string[] = [];
    if (!/;\s*Secure\b/i.test(c) && finalUrl.startsWith("https:")) missingFlags.push("Secure");
    if (!/;\s*HttpOnly\b/i.test(c)) missingFlags.push("HttpOnly");
    if (missingFlags.length > 0) insecureCookies.push(`${name} (missing ${missingFlags.join(", ")})`);
    else passedChecks.push(`Cookie ${name} has Secure/HttpOnly flags`);
  }
  if (insecureCookies.length > 0) {
    vulnerabilities.push({
      ref: "passive-cookies",
      type: "cookie",
      title: `Cookie(s) Missing Hardening Flags: ${insecureCookies.map((c) => c.split(" ")[0]).join(", ")}`,
      severity: "LOW",
      endpoint: "/",
      method: "GET",
      cwe: "CWE-614",
      attackVector: `Passive GET ${targetUrl} returned Set-Cookie header(s) without full hardening: ${insecureCookies.join("; ")}.`,
      evidence: {
        payload: `GET ${targetUrl}`,
        statusCodes: [res.status],
        detail: cookies.map((c) => c.split(";")[0]).join(", "),
      },
      businessImpact: "Cookies without HttpOnly can be read by any injected script (XSS cookie theft); without Secure they can leak over plain HTTP. Impact depends on what the cookie stores — locale/preference cookies are low risk, session cookies are not.",
      vulnerableCodeExample: `res.cookie('session', id); // no flags → defaults only`,
      patchedCode: `res.cookie('session', id, {\n  httpOnly: true,        // not readable from JavaScript\n  secure: true,          // HTTPS only\n  sameSite: 'lax',\n  path: '/',\n});`,
    });
  }
  if (cookies.length === 0) passedChecks.push("No cookies set on the audited response");

  const penalty = vulnerabilities.reduce((s, v) => s + PENALTY[v.severity], 0);
  const securityScore = Math.max(5, Math.min(98, 100 - penalty));
  return { vulnerabilities, passedChecks, checksRun, securityScore, finalUrl: finalUrl, status: res.status };
}
