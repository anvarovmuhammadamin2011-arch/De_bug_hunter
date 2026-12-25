import { existsSync, readFileSync } from "node:fs";

/**
 * Authorized-target allowlist. A URL scan starts only when its hostname is listed in
 * server/authorized-targets.json (or the file named by DH_SCOPE_FILE). Entries are exact
 * hostnames, or ".suffix" to cover subdomains. The list is maintained by the operator
 * on disk; the API cannot add entries.
 */
const CANDIDATES = [process.env.DH_SCOPE_FILE, "server/authorized-targets.json", "authorized-targets.json"].filter(
  (p): p is string => Boolean(p),
);

let cache: string[] | null = null;

export function authorizedHosts(): string[] {
  if (cache) return cache;
  const file = CANDIDATES.find((p) => existsSync(p));
  if (!file) { cache = []; return cache; }
  const data = JSON.parse(readFileSync(file, "utf8")) as { hosts?: unknown };
  cache = Array.isArray(data.hosts)
    ? data.hosts.filter((h): h is string => typeof h === "string").map((h) => h.trim().toLowerCase())
    : [];
  return cache;
}

/** Returns the matching scope entry, or null when the host is not authorized. */
export function matchScope(hostname: string): string | null {
  const host = hostname.toLowerCase();
  for (const entry of authorizedHosts()) {
    if (entry.startsWith(".") ? host.endsWith(entry) : host === entry) return entry;
  }
  return null;
}
