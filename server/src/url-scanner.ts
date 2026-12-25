import { crawlTarget } from "./crawler.js";
import { assertPublicTarget, envAllowsPrivateTargets, pinnedFetch, type PinnedResponse } from "./ssrf.js";
import { buildBank, CATEGORY_INFO, type Category, type Probe } from "./payload-bank.js";
import type { DiscoveredRoute, RawFinding, Severity } from "./types.js";
import { runAttackSuite } from "./attacks.js";
import { runAdminStage, runLoginStage } from "./access-stages.js";

/**
 * URL scanner: crawl a site, then send the payload bank to every discovered
 * route/parameter and keep only CONFIRMED findings (a detector must prove the
 * effect; a payload merely being sent proves nothing).
 *
 * Limits (so a scan cannot hammer a site): request budget, wall-clock deadline,
 * bounded concurrency, and an automatic stop when the target starts answering
 * 429/503. Probes are non-destructive (see payload-bank.ts).
 */

export interface UrlFinding {
  category: Category | "catalog";
  title: string;
  severity: Severity;
  cwe: string;
  method: string;
  endpoint: string;
  param: string;
  payload: string;
  evidence: string;
  fix: string;
}

export interface UrlScanJob {
  id: string;
  ownerId: string | null;
  url: string;
  status: "QUEUED" | "RUNNING" | "DONE" | "FAILED";
  startedAt: string;
  finishedAt?: string;
  progress: { sent: number; budget: number; probesInBank: number; routes: number };
  findings: UrlFinding[];
  notes: string[];
  error?: string;
}

// Signatures (same meaning as in scanner.ts / attacks.ts).
const DB_ERROR_RE = /sql syntax|you have an error in your sql|unterminated quoted string|syntax error at or near|pg::|postgres(?:ql)? error|prisma(?:client)?(?:known)?(?:request)?error|mongoservererror|mongodb.*error|sqlite3? error|SqliteError|SQLITE_ERROR|mysql2? error|ORA-\d{5}|SQLSTATE/i;
const PASSWD_RE = /root:.*:0:0:/;
const WIN_INI_RE = /\[fonts\]|for 16-bit app support|\[extensions\]/i;
const DEFAULT_PARAMS = ["id", "q", "url", "file", "host", "name"];
const BASE_HEADERS = { "user-agent": "DebugHunter-URLScan/1.0 (authorized scan)", accept: "text/html,application/json,*/*;q=0.8" };

interface Resp { status: number; text: string; headers: Headers }
interface Task { probe: Probe; route: DiscoveredRoute; param: string }

export interface UrlScanOptions {
  budget: number;
  deadlineMs: number;
  concurrency: number;
}

const fillPath = (p: string) => p.replace(/\{[^}]+\}/g, "1").replace(/:[A-Za-z_][\w-]*/g, "1").replace(/\*/g, "1");

function hinted(category: Category, param: string): boolean {
  if (category === "ssrf-loopback") return /url|uri|src|fetch|feed|image|proxy|link|webhook|callback|remote|dest/i.test(param);
  if (category === "open-redirect") return /next|redir|return|url|dest|continue|goto|^to$|target|callback/i.test(param);
  // File-path payloads only make sense on parameters that name a file or path.
  if (category === "path-traversal") return /file|path|page|doc|template|view|dir|include|load|name|img|image|src|download|resource/i.test(param);
  return true;
}

// Common endpoint names (generic and framework-neutral). Probed with a plain GET; any non-404 answer counts.
const WORDLIST = [
  "/search", "/products", "/product", "/items", "/item", "/orders", "/order", "/users", "/user", "/profile",
  "/login", "/signin", "/register", "/signup", "/reset-password", "/forgot-password", "/logout",
  "/files", "/file", "/download", "/upload", "/render", "/template", "/preview", "/ping", "/lookup",
  "/fetch", "/proxy", "/xml", "/comments", "/comment", "/feedback", "/graphql", "/redirect", "/goto", "/out",
  "/next", "/webhook", "/feed", "/image", "/view", "/page", "/doc", "/include", "/admin", "/api", "/api/v1",
  "/api/search", "/api/products", "/api/items", "/api/orders", "/api/users", "/api/login", "/api/register",
  "/api/files", "/api/render", "/api/ping", "/api/fetch", "/api/xml", "/api/upload", "/api/comments",
  "/api/graphql", "/api/reset-password", "/api/redirect", "/api/profile",
];

async function discoverRoutes(origin: string, pinIp: string, crawled: DiscoveredRoute[]): Promise<DiscoveredRoute[]> {
  const out = new Map<string, DiscoveredRoute>();
  for (const r of crawled) out.set(`${r.method} ${r.path}`, r);
  // The site's own 404 page for a path that surely does not exist. A wordlist path that returns a
  // DIFFERENT 404 (an app-level JSON error, not the framework's generic page) is a real route.
  const nonce = Math.random().toString(36).slice(2, 10);
  const notFoundPath = `/dh-404-${nonce}`;
  const canary = await pinnedFetch(`${origin}${notFoundPath}`, { method: "GET", headers: BASE_HEADERS }, pinIp)
    .then((r) => r.text.split(notFoundPath).join("")).catch(() => "");
  const probes = await Promise.all(WORDLIST.map(async (path) => {
    try {
      const r = await pinnedFetch(`${origin}${path}`, { method: "GET", headers: BASE_HEADERS }, pinIp);
      return { path, status: r.status, text: r.text.split(path).join("") };
    } catch { return { path, status: 0, text: "" }; }
  }));
  for (const { path, status, text } of probes) {
    if (status === 0 || status === 410) continue;
    if (status === 405) out.set(`POST ${path}`, { method: "POST", path, middlewares: [] });
    else if (status !== 404) out.set(`GET ${path}`, { method: "GET", path, middlewares: [] });
    else if (text !== canary) out.set(`GET ${path}`, { method: "GET", path, middlewares: [] });
  }
  // Many frameworks answer a POST-only route with 404 to GET. Ask with OPTIONS, which has no side effects,
  // and read the Allow header. A POST probe here could create accounts or store files on the target.
  const notFound = probes.filter((p) => p.status === 404).map((p) => p.path);
  const optionsProbes = await Promise.all(notFound.map(async (path) => {
    try {
      const r = await pinnedFetch(`${origin}${path}`, { method: "OPTIONS", headers: BASE_HEADERS }, pinIp);
      return { path, allow: r.headers.get("allow") ?? "" };
    } catch { return { path, allow: "" }; }
  }));
  // Login paths are also accepted as POST without OPTIONS support: stage 1 sends a single wrong-password
  // control request there anyway, and a login attempt is the purpose of that stage.
  for (const { path, allow } of optionsProbes) {
    const loginPath = /login|signin|sign-in|sign_in/i.test(path);
    if (/\bPOST\b/i.test(allow) || loginPath) out.set(`POST ${path}`, { method: "POST", path, middlewares: [] });
  }
  return [...out.values()];
}

export async function runUrlScan(job: UrlScanJob, opts: UrlScanOptions): Promise<void> {
  const checked = await assertPublicTarget(job.url, envAllowsPrivateTargets());
  const origin = checked.url.origin;
  const pinIp = checked.addresses[0];
  const port = Number(checked.url.port || (checked.url.protocol === "https:" ? 443 : 80));

  const { routes: crawled } = await crawlTarget(job.url);
  // Discovery = crawled links + a wordlist of common endpoints. A path counts as present when it
  // answers with anything other than 404 (405 means "exists, but not with this method").
  const routes = await discoverRoutes(origin, pinIp, crawled.filter((r) => r.method === "GET" || r.method === "POST"));
  if (routes.length === 0) routes.push({ method: "GET", path: checked.url.pathname || "/", middlewares: [] });
  routes.splice(40);
  // Write-type POST routes (sign-up, upload, password reset, orders, ...) are never probed: a probe there
  // would create accounts, store files or send email on the target. Login endpoints stay (stage 1 uses them).
  const WRITE_ROUTE_RE = /register|signup|sign-up|upload|import|avatar|attach|reset|forgot|password|create|delete|remove|update|order|checkout|pay|transfer|comment|profile|settings|change|invite|subscribe|send|email/i;
  const LOGIN_ROUTE_RE = /login|signin|sign-in|sign_in/i;
  const writeRoutes = routes.filter((r) => r.method === "POST" && WRITE_ROUTE_RE.test(r.path) && !LOGIN_ROUTE_RE.test(r.path));
  for (const r of writeRoutes) routes.splice(routes.indexOf(r), 1);
  if (writeRoutes.length) job.notes.push(`Skipped ${writeRoutes.length} write-type POST route(s) (${writeRoutes.map((r) => r.path).join(", ")}): probing them could change data on the target.`);

  const bank = buildBank(port);
  job.progress.probesInBank = bank.length;
  job.progress.routes = routes.length;

  // (route, parameter) pairs: declared query keys first, then a few common names.
  const pairs: Array<{ route: DiscoveredRoute; param: string }> = [];
  for (const route of routes) {
    const declared = [...new URL(fillPath(route.path), origin).searchParams.keys()];
    for (const param of [...new Set([...declared, ...DEFAULT_PARAMS])].slice(0, 6)) pairs.push({ route, param });
  }

  const deadline = Date.now() + opts.deadlineMs;
  let stop: string | null = null;
  let blocked = 0;
  let sent = 0;

  const http = async (method: string, url: string, headers: Record<string, string>, body?: string): Promise<Resp | null> => {
    if (stop) return null;
    if (sent >= opts.budget) { stop = `request budget of ${opts.budget} reached`; return null; }
    sent++;
    job.progress.sent = sent;
    let r: PinnedResponse | null = null;
    try { r = await pinnedFetch(url, { method, headers, body }, pinIp); } catch { r = null; }
    if (r && (r.status === 429 || r.status === 503)) {
      blocked++;
      if (blocked >= 15) stop = "target answered 429/503 repeatedly — scan stopped to avoid load";
    } else blocked = 0;
    return r;
  };
  const urlFor = (route: DiscoveredRoute) => new URL(fillPath(route.path), origin);

  // Stage 2 (admin pages) and stage 1 (default credentials), both authorized-targets only.
  // Stage 2 runs first because it can find login forms that stage 1 also needs.
  const stageCtx = {
    origin,
    host: checked.url.hostname,
    routes,
    http,
    record: (f: UrlFinding) => { job.findings.push(f); },
    note: (t: string) => { job.notes.push(t); },
    halt: (reason: string) => { stop = reason; },
  };
  const loginForms = await runAdminStage(stageCtx);
  await runLoginStage(stageCtx, loginForms);

  // Stage 3a: the 120-technique catalog (canary and differential probes). Write-type checks are excluded:
  // they create accounts or send emails on the target, which an authorized scan must not do.
  const rootRes = await http("GET", `${origin}/`, BASE_HEADERS);
  const suite = await runAttackSuite({
    base: origin,
    isHttps: checked.url.protocol === "https:",
    routes,
    corpus: rootRes ? [{ url: `${origin}/`, status: rootRes.status, body: rootRes.text, headers: rootRes.headers }] : [],
    rootHeaders: rootRes?.headers ?? new Headers(),
    probe: async (url, init) => {
      const headers: Record<string, string> = { ...BASE_HEADERS };
      for (const [k, v] of Object.entries((init?.headers ?? {}) as Record<string, string>)) headers[k.toLowerCase()] = v;
      const r = await http(init?.method ?? "GET", url, headers, typeof init?.body === "string" ? init.body : undefined);
      return r ? { status: r.status, text: r.text, headers: r.headers } : null;
    },
    addFinding: (f: RawFinding) => {
      job.findings.push({
        category: "catalog",
        title: f.title,
        severity: f.severity,
        cwe: f.cwe ?? "",
        method: f.method,
        endpoint: f.endpoint,
        param: "-",
        payload: f.evidence.payload ?? "",
        evidence: `${f.evidence.detail ?? ""}${f.evidence.responseSnippet ? ` Response: ${f.evidence.responseSnippet}` : ""}`,
        fix: "Fix the flaw named in the title: validate input on the server, enforce authorization on every route, and never build commands, queries or responses from raw input. The CWE gives the standard reference.",
      });
    },
    log: () => {},
    enabled: (group) => group !== "write",
  });
  const catalogFindings = job.findings.filter((f) => f.category === "catalog").length;
  job.notes.push(`Stage 3a (catalog): ${suite.checksRun} checks, ${catalogFindings} confirmed; ${suite.coverage.manual} techniques are manual-only and were not attempted.`);

  const sendParam = (route: DiscoveredRoute, param: string, value: string, key = param): Promise<Resp | null> => {
    if (route.method === "POST") {
      if (key !== param) return Promise.resolve(null); // bracket operators need nested JSON; skip on POST
      return http("POST", urlFor(route).toString(), { ...BASE_HEADERS, "content-type": "application/json" }, JSON.stringify({ [param]: value }));
    }
    const u = urlFor(route);
    u.searchParams.set(key, value);
    return http("GET", u.toString(), BASE_HEADERS);
  };
  const sendHeader = (route: DiscoveredRoute, name: string, value: string) =>
    http(route.method === "POST" ? "POST" : "GET", urlFor(route).toString(), { ...BASE_HEADERS, [name.toLowerCase()]: value });
  const sendXml = (route: DiscoveredRoute, body: string) =>
    http("POST", urlFor(route).toString(), { ...BASE_HEADERS, "content-type": "application/xml" }, body);

  // Cached clean baselines (value "1"; route-level for headers) and the site root body (SSRF proof).
  const cleanCache = new Map<string, Promise<Resp | null>>();
  const clean = (route: DiscoveredRoute, param: string) => {
    const k = `${route.method} ${route.path}|${param}`;
    if (!cleanCache.has(k)) cleanCache.set(k, sendParam(route, param, "1"));
    return cleanCache.get(k)!;
  };
  const cleanRoute = (route: DiscoveredRoute) => {
    const k = `ROUTE ${route.method} ${route.path}`;
    if (!cleanCache.has(k)) cleanCache.set(k, http(route.method === "POST" ? "POST" : "GET", urlFor(route).toString(), BASE_HEADERS));
    return cleanCache.get(k)!;
  };
  // Liveness: a parameter whose value does not change the response (ignored input) cannot be injectable,
  // so payloads are not wasted on it. Two requests per pair: the clean "1" and a unique value.
  const liveNonce = `dhlive${Math.random().toString(36).slice(2, 8)}`;
  const liveFlags = await Promise.all(pairs.map(async ({ route, param }) => {
    const a = await clean(route, param);
    const b = await sendParam(route, param, liveNonce);
    // File-path parameters are kept even when only real files change the response (e.g. 404 for unknown files).
    return hinted("path-traversal", param) || Boolean(a && b && (a.text !== b.text || a.status !== b.status));
  }));
  const live = pairs.filter((_, i) => liveFlags[i]);
  job.notes.push(`Live parameters: ${live.length} of ${pairs.length} (parameters that never change the response were skipped).`);

  const rootP = http("GET", `${origin}/`, BASE_HEADERS).then((r) => (r && r.status === 200 ? r.text : null));

  // ---------- detectors: each returns evidence only when the effect is proven ----------
  async function check({ probe, route, param }: Task): Promise<string | null> {
    switch (probe.category) {
      case "sqli-error": {
        const r = await sendParam(route, param, probe.value);
        const c = await clean(route, param);
        if (!r || !c) return null;
        const m = r.text.match(DB_ERROR_RE);
        if (!m || DB_ERROR_RE.test(c.text)) return null;
        return `database error "${m[0]}" appears only with the payload; the clean request has none`;
      }
      case "sqli-boolean": {
        const p = probe.pair!;
        const b = await sendParam(route, param, p.base);
        const t = await sendParam(route, param, p.t);
        const f = await sendParam(route, param, p.f);
        if (!b || !t || !f) return null;
        // If the server echoes the injected condition itself, a length difference proves nothing (reflection artifact).
        if (t.text.includes(p.t.trim()) || f.text.includes(p.f.trim())) return null;
        const trueMatches = Math.abs(t.text.length - b.text.length) <= Math.max(10, b.text.length * 0.05);
        const falseDiffers = f.text.length < b.text.length * 0.7 || f.text.length > b.text.length * 1.5;
        if (!trueMatches || !falseDiffers) return null;
        const again = await sendParam(route, param, p.f);
        if (!again || Math.abs(again.text.length - f.text.length) > Math.max(10, f.text.length * 0.05)) return null;
        // Confirm with a second, independent condition of the same quoting family. A shell or
        // template artifact can flip one condition; it rarely flips two different ones.
        const { altT, altF } = p;
        const t2 = await sendParam(route, param, altT);
        const f2 = await sendParam(route, param, altF);
        if (!t2 || !f2) return null;
        if (t2.text.includes(altT.trim()) || f2.text.includes(altF.trim())) return null;
        const altOk = Math.abs(t2.text.length - b.text.length) <= Math.max(10, b.text.length * 0.05)
          && (f2.text.length < b.text.length * 0.7 || f2.text.length > b.text.length * 1.5);
        if (!altOk) return null;
        return `TRUE condition ${t.text.length} bytes (matches baseline ${b.text.length}), FALSE condition ${f.text.length} bytes, repeated FALSE ${again.text.length} bytes; second condition pair (${altT} / ${altF}) confirms`;
      }
      case "sqli-header": {
        const r = await sendHeader(route, probe.name!, probe.value);
        const c = await cleanRoute(route);
        if (!r || !c) return null;
        const m = r.text.match(DB_ERROR_RE);
        if (!m || DB_ERROR_RE.test(c.text)) return null;
        return `database error "${m[0]}" appears only when the ${probe.name} header carries the payload`;
      }
      case "xss-reflected": {
        const r = await sendParam(route, param, probe.value);
        if (!r) return null;
        if (/html/i.test(r.headers.get("content-type") ?? "") && r.text.includes(probe.value)) {
          return `script-capable payload (token ${probe.token}) returned unencoded in an HTML response`;
        }
        return null;
      }
      case "path-traversal": {
        const r = await sendParam(route, param, probe.value);
        if (!r) return null;
        if (PASSWD_RE.test(r.text)) return "/etc/passwd content returned — arbitrary file read";
        if (WIN_INI_RE.test(r.text)) return "Windows win.ini content returned — arbitrary file read";
        return null;
      }
      case "os-command": {
        const r = await sendParam(route, param, probe.value);
        if (!r) return null;
        if (r.text.includes(probe.token) && !r.text.includes(probe.value)) {
          return `computed token ${probe.token} returned while the literal command is not echoed — the shell executed the injected command`;
        }
        return null;
      }
      case "ssti": {
        const r = await sendParam(route, param, probe.value);
        const c = await clean(route, param);
        if (!r || !c || !probe.expect) return null;
        if (r.text.includes(probe.expect) && !c.text.includes(probe.expect) && !r.text.includes(probe.value)) {
          return `template expression computed to ${probe.expect} server-side (the literal expression is not reflected)`;
        }
        return null;
      }
      case "ssrf-loopback": {
        const r = await sendParam(route, param, probe.value);
        const root = await rootP;
        if (!r || root === null || r.status !== 200 || r.text !== root) return null;
        const bogus = await sendParam(route, param, `${origin}/dh-nonexistent-${probe.token}`);
        if (!bogus || bogus.text === r.text) return null;
        return `server fetched ${probe.value}: body equals a direct GET / (${r.text.length} bytes) while a bogus URL returned different content`;
      }
      case "open-redirect": {
        const r = await sendParam(route, param, probe.value);
        if (!r) return null;
        const loc = r.headers.get("location") ?? "";
        if (r.status >= 300 && r.status < 400 && loc.includes("dh-canary.invalid")) return `Location header follows the attacker-supplied target: ${loc}`;
        return null;
      }
      case "nosql-operator": {
        const r = await sendParam(route, param, probe.value, `${param}${probe.name}`);
        if (!r || r.status !== 200 || !/^\s*[[{]/.test(r.text)) return null;
        const c = await clean(route, param);
        const bogus = await sendParam(route, param, "null", `${param}[dhbogus]`);
        if (!c || !bogus || r.text === bogus.text) return null;
        if (r.text.length <= c.text.length * 1.5 + 20) return null;
        return `${param}${probe.name}=${probe.value} returned ${r.text.length} bytes vs ${c.text.length} for a non-matching value — the operator reached the query`;
      }
      case "crlf-injection": {
        const r = await sendParam(route, param, probe.value);
        if (!r) return null;
        if (r.headers.has(`x-dh-${probe.token}`) || (r.headers.get("set-cookie") ?? "").includes(probe.token)) {
          return `injected response header/cookie carrying token ${probe.token} appeared — CR/LF reached the headers`;
        }
        return null;
      }
      case "xxe": {
        const r = await sendXml(route, probe.value);
        if (!r) return null;
        if (PASSWD_RE.test(r.text) || WIN_INI_RE.test(r.text) || r.text.includes("cm9vdDp4")) {
          return `external entity ${probe.xmlUri} was resolved and its file content returned`;
        }
        return null;
      }
      case "host-header": {
        const r = await sendHeader(route, probe.name!, probe.value);
        if (r && r.text.includes(probe.value)) return `${probe.name} value is reflected in the response body (absolute links are built from it)`;
        return null;
      }
      // Handled by access-stages.ts, not by payload probes.
      case "default-credentials":
      case "unauth-admin":
        return null;
    }
  }

  const describe = ({ probe, param }: Task): string => {
    if (probe.place === "header") return `${probe.name}: ${probe.value}`;
    if (probe.place === "xml") return `XML body with entity ${probe.xmlUri}`;
    if (probe.place === "param-key") return `${param}${probe.name}=${probe.value}`;
    return `${param}=${probe.value}`;
  };
  const keyOf = ({ probe, route, param }: Task) => `${probe.category}|${route.method} ${route.path}|${param}`;

  // Round-robin over categories: each vulnerability class gets an equal share of the budget,
  // instead of the first class (e.g. 120 SQLi variants) consuming all of it.
  function* roundRobin(): Generator<Probe> {
    const byCat = new Map<Category, Probe[]>();
    for (const p of bank) byCat.set(p.category, [...(byCat.get(p.category) ?? []), p]);
    const lists = [...byCat.values()];
    for (let i = 0; lists.some((l) => i < l.length); i++) {
      for (const list of lists) if (i < list.length) yield list[i];
    }
  }

  function* tasks(): Generator<Task> {
    for (const probe of roundRobin()) {
      if (probe.place === "header") {
        for (const route of routes) yield { probe, route, param: "" };
      } else if (probe.place === "xml") {
        for (const route of routes.filter((r) => r.method === "POST")) yield { probe, route, param: "" };
      } else {
        for (const { route, param } of live) {
          if (probe.place === "param-key" && route.method !== "GET") continue;
          if (!hinted(probe.category, param)) continue;
          yield { probe, route, param };
        }
      }
    }
  }

  const found = new Set<string>();
  const gen = tasks();
  const record = (task: Task, evidence: string) => {
    const info = CATEGORY_INFO[task.probe.category];
    job.findings.push({
      category: task.probe.category,
      title: `${info.title} — ${task.route.path}`,
      severity: info.severity,
      cwe: info.cwe,
      method: task.route.method,
      endpoint: task.route.path,
      param: task.param || (task.probe.place === "header" ? task.probe.name! : task.probe.place === "xml" ? "XML body" : "-"),
      payload: describe(task),
      evidence,
      fix: info.fix,
    });
  };

  const worker = async () => {
    for (;;) {
      if (stop) return;
      if (Date.now() > deadline) { stop = "time limit reached"; return; }
      const next = gen.next();
      if (next.done) return;
      const task = next.value;
      if (found.has(keyOf(task))) continue;
      const evidence = await check(task).catch(() => null);
      if (evidence && !found.has(keyOf(task))) {
        found.add(keyOf(task));
        record(task, evidence);
      }
    }
  };
  await Promise.all(Array.from({ length: opts.concurrency }, worker));
  if (stop) job.notes.push(`Scan stopped early: ${stop}.`);
  job.notes.push(`Sent ${sent} requests across ${routes.length} routes and ${pairs.length} parameter pairs; bank holds ${bank.length} payload variants.`);
}
