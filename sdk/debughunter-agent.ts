/**
 * @debughunter/agent — DebugHunter AI SDK middleware.
 *
 * Usage (Express):
 *   import { debugHunterMiddleware } from "@debughunter/agent";
 *   app.use(debugHunterMiddleware({ apiKey: "dh_once_...", serverUrl: "http://127.0.0.1:4000" }));
 *
 * Or, to fire the handshake deterministically 2s after listen():
 *   import { attachDebugHunter } from "@debughunter/agent";
 *   attachDebugHunter(app, { apiKey, serverUrl, port: 4001 });
 *
 * In this repo (not yet published to npm) import relatively:
 *   import { debugHunterMiddleware } from "../sdk/debughunter-agent.js";
 *
 * The public types are structural on purpose: this package has ZERO runtime
 * dependencies and does not require @types/express in the consumer project.
 */

import { runLocalScan } from "./local-scanner.js";

/** Minimal structural subset of an Express/Connect request used by the SDK. */
export interface DHRequest {
  app?: unknown;
  socket?: { localPort?: number };
}
export type DHResponse = unknown;
export type DHNext = () => void;

export interface DiscoveredRoute {
  method: string;
  path: string;
  middlewares: string[];
}

export interface DebugHunterOptions {
  apiKey: string;
  /** DebugHunter backend base URL (default http://127.0.0.1:4000) */
  serverUrl?: string;
  /** Explicit public base URL of the target app; otherwise derived from the listening socket. */
  baseUrl?: string;
  /** Explicit port hint used if baseUrl is not given (attachDebugHunter usually fills this in). */
  port?: number;
  /**
   * "remote" (default): backend probes your public/staging URL.
   * "local": SDK runs the probes on this machine against localhost and only
   * sends findings to the backend — for apps that are not internet-reachable.
   */
  mode?: "remote" | "local";
  /** Delay before handshake after boot (default 2000ms) */
  delayMs?: number;
  /** Silence console output */
  quiet?: boolean;
}

interface LayerLike {
  route?: { path?: string; methods?: Record<string, boolean>; stack?: { name?: string }[] };
  name?: string;
  keys?: { name: string }[];
  regexp?: RegExp;
  handle?: { stack?: LayerLike[] };
}

function routePathFromLayer(layer: LayerLike, prefix: string): string | null {
  const p = layer.route?.path;
  if (typeof p !== "string") return null;
  const joined = prefix && p !== "/" ? `${prefix.replace(/\/$/, "")}${p}` : p;
  return joined.startsWith("/") ? joined : `/${joined}`;
}

function walk(stack: LayerLike[] | undefined, prefix: string, out: DiscoveredRoute[]): void {
  if (!Array.isArray(stack)) return;
  for (const layer of stack) {
    if (layer.route?.path) {
      const path = routePathFromLayer(layer, prefix);
      if (!path) continue;
      const methods = layer.route.methods ? Object.keys(layer.route.methods) : [];
      const mws = (layer.route.stack ?? []).map((s) => s.name || "anonymous").filter((n) => n !== "expressInit");
      for (const m of methods.length ? methods : ["ALL"]) {
        out.push({ method: m.toUpperCase(), path, middlewares: mws });
      }
    } else if (layer.handle && Array.isArray((layer.handle as { stack?: LayerLike[] }).stack)) {
      // Mounted router — best-effort prefix from the layer regexp/source is unreliable;
      // fall back to no prefix for nested routes (paths stay usable for probing).
      walk((layer.handle as { stack: LayerLike[] }).stack, prefix, out);
    }
  }
}

export function extractExpressRoutes(app: unknown): DiscoveredRoute[] {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const a = app as any;
  const stack: LayerLike[] | undefined = a?._router?.stack ?? a?.router?.stack ?? a?._router?.stack;
  const out: DiscoveredRoute[] = [];
  walk(stack, "", out);
  // de-dupe identical method+path
  const seen = new Set<string>();
  return out.filter((r) => {
    const k = `${r.method} ${r.path}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

async function sendHandshake(opts: DebugHunterOptions, baseUrl: string, routes: DiscoveredRoute[]): Promise<void> {
  const serverUrl = (opts.serverUrl ?? "http://127.0.0.1:4000").replace(/\/$/, "");
  const log = (...args: unknown[]) => { if (!opts.quiet) console.log("[debughunter]", ...args); };
  try {
    const res = await fetch(`${serverUrl}/api/agent/handshake`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-debughunter-key": opts.apiKey },
      body: JSON.stringify({ baseUrl, routes, headersConfig: {} }),
    });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) {
      log(`handshake rejected (${res.status}): ${(body as { error?: string }).error ?? "unknown error"} — scan NOT started. Generate a fresh one-time key.`);
      return;
    }
    log(`handshake accepted · scanId=${(body as { scanId?: string }).scanId} · ${routes.length} routes sent · watch progress in the DebugHunter dashboard`);
  } catch (err) {
    log(`could not reach DebugHunter server at ${serverUrl} (is the backend running?):`, err instanceof Error ? err.message : err);
  }
}

async function sendLocalResults(opts: DebugHunterOptions, baseUrl: string, routes: DiscoveredRoute[]): Promise<void> {
  const serverUrl = (opts.serverUrl ?? "http://127.0.0.1:4000").replace(/\/$/, "");
  const log = (...args: unknown[]) => { if (!opts.quiet) console.log("[debughunter]", ...args); };
  try {
    log(`local mode: probing ${baseUrl} on this machine (${routes.length} routes)…`);
    const result = await runLocalScan(baseUrl, routes);
    for (const line of result.logs) log(line);
    const res = await fetch(`${serverUrl}/api/agent/local-results`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-debughunter-key": opts.apiKey },
      body: JSON.stringify({ baseUrl, routes, findings: result.findings, passedChecks: result.passedChecks, checksRun: result.checksRun, logs: result.logs }),
    });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) {
      log(`local results rejected (${res.status}): ${(body as { error?: string }).error ?? "unknown error"}`);
      return;
    }
    log(`local results accepted · ${result.findings.length} finding(s) sent for AI analysis · watch the dashboard`);
  } catch (err) {
    log("local scan failed:", err instanceof Error ? err.message : err);
  }
}

function scheduleHandshake(opts: DebugHunterOptions, getApp: () => unknown, getBaseUrl: () => string | null): void {
  const delay = opts.delayMs ?? 2000;
  const timer = setTimeout(() => {
    const baseUrl = getBaseUrl();
    if (!baseUrl) return;
    const routes = extractExpressRoutes(getApp());
    if (opts.mode === "local") void sendLocalResults(opts, baseUrl, routes);
    else void sendHandshake(opts, baseUrl, routes);
  }, delay) as unknown as { unref?: () => void };
  timer.unref?.();
}

/**
 * Express/Connect middleware. On the first request it learns the app + port
 * from `req`, then fires the handshake `delayMs` later. For a deterministic
 * boot-time handshake without waiting for traffic, use attachDebugHunter().
 */
const handshakeScheduledFor = new WeakSet<object>();

export function debugHunterMiddleware(opts: DebugHunterOptions) {
  let scheduled = false;
  return function debughunter(req: DHRequest, _res: DHResponse, next: DHNext): void {
    if (!scheduled && !handshakeScheduledFor.has(opts)) {
      scheduled = true;
      handshakeScheduledFor.add(opts);
      const app = req.app;
      const localPort = (req.socket as { localPort?: number } | undefined)?.localPort;
      const derived = opts.baseUrl ?? (opts.port ? `http://127.0.0.1:${opts.port}` : localPort ? `http://127.0.0.1:${localPort}` : null);
      if (derived) scheduleHandshake(opts, () => app, () => derived);
    }
    next();
  };
}

/**
 * Register the middleware AND wrap app.listen so the handshake fires 2s after
 * the server starts listening — no request needed. Recommended for demos/tests.
 */
export function attachDebugHunter(app: unknown, opts: DebugHunterOptions): void {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const a = app as any;
  // The boot-time schedule below owns the handshake; stop the middleware's
  // first-request schedule from firing a duplicate (which would 403).
  handshakeScheduledFor.add(opts);
  if (typeof a.use === "function") a.use(debugHunterMiddleware(opts));
  if (typeof a.listen === "function") {
    const original = a.listen.bind(a);
    a.listen = (...args: unknown[]) => {
      const server = original(...args);
      const addr = typeof server.address === "function" ? server.address() : null;
      const port = typeof addr === "object" && addr?.port ? addr.port : opts.port;
      const baseUrl = opts.baseUrl ?? (port ? `http://127.0.0.1:${port}` : null);
      if (baseUrl) {
        scheduleHandshake(opts, () => app, () => baseUrl);
      } else if (!opts.quiet) {
        console.log("[debughunter] could not determine listening port — pass baseUrl or port");
      }
      return server;
    };
  }
}

export default debugHunterMiddleware;
