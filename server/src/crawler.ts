import { assertPublicTarget, envAllowsPrivateTargets, pinnedFetch } from "./ssrf.js";
import type { DiscoveredRoute } from "./types.js";

/**
 * Minimal same-origin crawler for External DAST mode: fetches the target
 * homepage once, extracts links/forms/script API paths, and returns a route
 * list the active scanner can probe. Depth-1 only, hard caps everywhere.
 */
const SKIP_EXT = /\.(css|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|map|mp4|pdf)(\?|$)/i;

async function fetchText(url: string, cap = 600_000): Promise<string> {
  // Every hop is SSRF-validated and DNS-pinned (rebinding-safe), redirects followed manually.
  let current = url;
  for (let hop = 0; hop <= 3; hop++) {
    const checked = await assertPublicTarget(current, envAllowsPrivateTargets());
    current = checked.url.toString();
    const res = await pinnedFetch(current, { method: "GET", headers: { "user-agent": "Mozilla/5.0 DebugHunter DAST crawler" } }, checked.addresses[0]);
    const loc = res.headers.get("location");
    if ((res.status === 301 || res.status === 302 || res.status === 303 || res.status === 307 || res.status === 308) && loc) {
      current = new URL(loc, current).toString();
      continue;
    }
    return res.text.slice(0, cap);
  }
  return "";
}

function templateFromUrl(u: URL): string {
  const params = [...u.searchParams.keys()];
  const uniq = [...new Set(params)];
  return uniq.length ? `${u.pathname}?${uniq.map((k) => `${k}=1`).join("&")}` : u.pathname;
}

export async function crawlTarget(rawBase: string): Promise<{ routes: DiscoveredRoute[]; finalUrl: string }> {
  const base = new URL(rawBase);
  const origin = base.origin;
  const html = await fetchText(base.toString());
  const routes = new Map<string, DiscoveredRoute>();
  const add = (method: string, path: string) => {
    const key = `${method} ${path}`;
    if (!routes.has(key) && routes.size < 80) routes.set(key, { method, path, middlewares: [] });
  };
  add("GET", "/");

  // Links
  for (const m of html.matchAll(/href\s*=\s*["']([^"'#]+)["']/gi)) {
    try {
      const u = new URL(m[1], base);
      if (u.origin !== origin || SKIP_EXT.test(u.pathname)) continue;
      add("GET", templateFromUrl(u));
    } catch { /* ignore */ }
  }

  // Forms (action + method + input names)
  for (const fm of html.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)) {
    const attrs = fm[1] || "";
    const method = (/method\s*=\s*["']post["']/i.test(attrs) ? "POST" : "GET").toUpperCase();
    const action = attrs.match(/action\s*=\s*["']([^"']*)["']/i)?.[1] || "/";
    try {
      const u = new URL(action, base);
      if (u.origin !== origin) continue;
      const names = [...fm[2].matchAll(/<input[^>]*name\s*=\s*["']([^"']+)["']/gi)].map((x) => x[1]);
      const uniq = [...new Set(names)];
      const path = uniq.length && method === "GET" ? `${u.pathname}?${uniq.map((k) => `${k}=1`).join("&")}` : u.pathname;
      add(method, path);
    } catch { /* ignore */ }
  }

  // API paths embedded in same-origin JS bundles (SPA targets like Juice Shop).
  // Bundles may be referenced via <script src> OR <link rel=modulepreload href>.
  const scriptCandidates = [
    ...[...html.matchAll(/<script[^>]+src\s*=\s*["']([^"']+)["']/gi)].map((m) => m[1]),
    ...[...html.matchAll(/href\s*=\s*["']([^"']+\.m?js[^"']*)["']/gi)].map((m) => m[1]),
  ];
  const scriptSrcs = [...new Set(scriptCandidates)].filter((s) => !s.startsWith("http") || s.startsWith(origin)).slice(0, 6);
  for (const src of scriptSrcs) {
    try {
      const js = await fetchText(new URL(src, base).toString(), 400_000);
      for (const m of js.matchAll(/["'`](\/(?:api|rest)\/[A-Za-z0-9_\-\/\$\{\}]+)["'`]/g)) {
        const path = m[1].replace(/\$\{[^}]+\}/g, ":id").replace(/[.,;]+$/, "");
        add("GET", path);
        if (/login|auth|token|signin/i.test(path)) add("POST", path);
      }
    } catch { /* ignore bundle fetch failures */ }
  }

  // Seed well-known API routes when crawling an SPA yielded almost nothing
  const nonRoot = [...routes.values()].filter((r) => r.path !== "/");
  if (nonRoot.length < 3) {
    for (const p of ["/api/products", "/api/users", "/api/orders", "/api/login", "/api/auth/login", "/graphql", "/api/graphql", "/rest/products/search"]) {
      add(/login|auth/.test(p) ? "POST" : "GET", p);
    }
  }

  // API/rest routes first (most signal), then pages, cap overall
  const sorted = [...routes.values()].sort((a, b) => {
    const score = (r: DiscoveredRoute) => (/^\/(api|rest)/.test(r.path) ? 0 : 1);
    return score(a) - score(b);
  });
  return { routes: sorted, finalUrl: base.toString() };
}
