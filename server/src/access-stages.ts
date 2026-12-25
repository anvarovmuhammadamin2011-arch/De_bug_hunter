import type { DiscoveredRoute } from "./types.js";
import type { UrlFinding } from "./url-scanner.js";
import { CATEGORY_INFO } from "./payload-bank.js";
import { credentialPlan, MAX_ATTEMPTS_PER_ACCOUNT } from "./credentials-bank.js";
import { ADMIN_PATHS, classifyAdminResponse } from "./admin-probe.js";

export interface StageResponse { status: number; text: string; headers: Headers }
export type StageHttp = (method: string, url: string, headers: Record<string, string>, body?: string) => Promise<StageResponse | null>;

export interface StageContext {
  origin: string;
  host: string;
  routes: DiscoveredRoute[];
  http: StageHttp;
  record: (finding: UrlFinding) => void;
  note: (text: string) => void;
  halt: (reason: string) => void;
}

const UA = "DebugHunter-URLScan/1.0 (authorized scan)";
const GET_HEADERS = { "user-agent": UA, accept: "text/html,application/json,*/*;q=0.8" };
const POST_HEADERS = { "user-agent": UA, accept: "application/json,text/html;q=0.9,*/*;q=0.8", "content-type": "application/json" };
const LOGIN_PATH_RE = /login|signin|sign-in|sign_in|auth|session/i;
const LOCKOUT_RE = /too many|locked|captcha|try again later|temporarily blocked|rate limit/i;

/**
 * Stage 2: unauthenticated admin pages and admin login forms. GET requests only.
 * Returns the paths that show a login form, so stage 1 can try credentials there.
 */
export async function runAdminStage(ctx: StageContext): Promise<string[]> {
  const root = await ctx.http("GET", `${ctx.origin}/`, GET_HEADERS);
  const rootBody = root && root.status === 200 ? root.text : null;
  const loginForms: string[] = [];
  let open = 0;
  for (const path of ADMIN_PATHS) {
    const r = await ctx.http("GET", `${ctx.origin}${path}`, GET_HEADERS);
    if (!r) continue;
    const hit = classifyAdminResponse(r, rootBody);
    if (!hit) continue;
    if (hit.kind === "login-form") { loginForms.push(path); continue; }
    open++;
    const info = CATEGORY_INFO["unauth-admin"];
    ctx.record({
      category: "unauth-admin",
      title: `${info.title} — ${path}`,
      severity: info.severity,
      cwe: info.cwe,
      method: "GET",
      endpoint: path,
      param: "-",
      payload: `GET ${path} (no credentials sent)`,
      evidence: `HTTP 200 returned admin content without authentication: ${hit.detail}`,
      fix: info.fix,
    });
  }
  ctx.note(`Stage 2 (admin): checked ${ADMIN_PATHS.length} paths; ${open} open admin page(s); ${loginForms.length} admin login form(s).`);
  return loginForms;
}

/**
 * Stage 1: default and weak credentials on login endpoints. Each endpoint gets a control request
 * with a made-up account (to learn what failure looks like), then at most MAX_ATTEMPTS_PER_ACCOUNT
 * passwords per account name. The first lockout, 429 or CAPTCHA stops the whole scan.
 */
export async function runLoginStage(ctx: StageContext, adminLoginPaths: string[]): Promise<void> {
  const endpoints = [
    ...ctx.routes.filter((r) => r.method === "POST" && LOGIN_PATH_RE.test(r.path)).map((r) => r.path),
    ...adminLoginPaths,
  ];
  const unique = [...new Set(endpoints)];
  const plan = credentialPlan(ctx.host);
  let attempts = 0;
  let accepted = 0;

  for (const path of unique) {
    const url = `${ctx.origin}${path}`;
    const control = await ctx.http("POST", url, POST_HEADERS, JSON.stringify({
      username: "dh-nonexistent-account", email: "dh-nonexistent-account", password: "dh-wrong-password",
    }));
    if (!control) continue;
    // 404/405/410 means this path is not a login endpoint at all: do not spend attempts on it.
    if (control.status === 404 || control.status === 405 || control.status === 410) continue;
    if (control.status === 429 || LOCKOUT_RE.test(control.text)) {
      ctx.halt(`${path} is rate-limited or locked before any credential was tried`);
      return;
    }
    for (const { username, password } of plan) {
      const r = await ctx.http("POST", url, POST_HEADERS, JSON.stringify({ username, email: username, password }));
      attempts++;
      if (!r) break;
      if (r.status === 429 || r.status === 423 || LOCKOUT_RE.test(r.text)) {
        ctx.halt(`${path} rate-limited or locked the account after ${attempts} attempts; no further attempts were made`);
        ctx.note(`Stage 1 (login): stopped by the target's rate limit or lockout at ${path} after ${attempts} attempts.`);
        return;
      }
      const looksLoggedIn = r.status >= 200 && r.status < 400
        && (r.headers.has("set-cookie") || /token|session|jwt|success|welcome/i.test(r.text));
      const differsFromControl = r.status !== control.status || r.text !== control.text;
      if (looksLoggedIn && differsFromControl) {
        accepted++;
        const info = CATEGORY_INFO["default-credentials"];
        ctx.record({
          category: "default-credentials",
          title: `${info.title} — ${path}`,
          severity: info.severity,
          cwe: info.cwe,
          method: "POST",
          endpoint: path,
          param: "username / password",
          payload: `POST ${path} {"username":"${username}","password":"${password}"}`,
          evidence: `accepted: HTTP ${r.status} with a session token or cookie; a wrong password returned HTTP ${control.status}. No further actions were taken with this session.`,
          fix: info.fix,
        });
        break;
      }
    }
  }
  ctx.note(`Stage 1 (login): ${attempts} attempts across ${unique.length} login endpoint(s), at most ${MAX_ATTEMPTS_PER_ACCOUNT} per account; ${accepted} default credential(s) accepted.`);
}
