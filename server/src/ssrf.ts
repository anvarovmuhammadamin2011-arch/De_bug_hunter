import { lookup } from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import { isIP, type LookupFunction } from "node:net";

/**
 * SSRF guard for scanner targets.
 *
 * The scanner fetches arbitrary customer-supplied URLs. Without this guard it
 * could be abused to probe cloud metadata endpoints (169.254.169.254),
 * loopback services, or the internal network. We resolve the hostname and
 * reject the target if ANY resolved address is private / loopback /
 * link-local / reserved.
 *
 * Local development and the bundled demo app legitimately probe loopback:
 * pass `allowPrivate: true` only for the demo child the backend spawned
 * itself, or via DH_ALLOW_PRIVATE_TARGETS=true on a trusted dev machine.
 * Production (Render) leaves it off for customer/passive targets.
 *
 * DNS-rebinding (TOCTOU) mitigation: callers pass the VALIDATED address to
 * `pinnedFetch`, which connects to that exact IP (custom lookup) while
 * keeping the original Host header / TLS servername — so a second DNS
 * resolution can never swap in a private address.
 */

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    if (!/^\d+$/.test(p)) return null;
    const v = Number(p);
    if (v > 255) return null;
    n = (n << 8) + v;
  }
  return n >>> 0;
}

function isPrivateIpv4(ip: string): boolean {
  const n = ipv4ToInt(ip);
  if (n === null) return true;
  const inRange = (base: string, bits: number) => {
    const b = ipv4ToInt(base);
    if (b === null) return false;
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    return (n & mask) === (b & mask);
  };
  return (
    inRange("0.0.0.0", 8) ||        // "this network" / software
    inRange("10.0.0.0", 8) ||       // private
    inRange("100.64.0.0", 10) ||    // CGNAT shared address space
    inRange("127.0.0.0", 8) ||      // loopback
    inRange("169.254.0.0", 16) ||   // link-local (incl. cloud metadata 169.254.169.254)
    inRange("172.16.0.0", 12) ||    // private
    inRange("192.0.0.0", 24) ||     // IETF special registry
    inRange("192.0.2.0", 24) ||     // TEST-NET-1 documentation
    inRange("192.88.99.0", 24) ||   // deprecated 6to4 relay (reserved)
    inRange("192.168.0.0", 16) ||   // private
    inRange("198.51.100.0", 24) ||  // TEST-NET-2
    inRange("198.18.0.0", 15) ||    // benchmarking
    inRange("203.0.113.0", 24) ||   // TEST-NET-3
    inRange("224.0.0.0", 4) ||      // multicast
    inRange("240.0.0.0", 4)         // reserved (incl. 255.255.255.255)
  );
}

function isPrivateIpv6(ip: string): boolean {
  const lower = ip.toLowerCase();
  // IPv4-mapped ::ffff:a.b.c.d → classify embedded v4
  const mapped = lower.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (mapped) return isPrivateIpv4(mapped[1]);
  const mappedHex = lower.match(/^::ffff:([0-9a-f]{4}):([0-9a-f]{4})$/);
  if (mappedHex) {
    const hi = parseInt(mappedHex[1], 16), lo = parseInt(mappedHex[2], 16);
    return isPrivateIpv4(`${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`);
  }
  if (lower === "::1" || lower === "::") return true;               // loopback / unspecified
  const first = parseInt(lower.split(":")[0] || "0", 16);
  if (Number.isNaN(first)) return true;
  if ((first & 0xffc0) === 0xfe80) return true;                     // fe80::/10 link-local
  if ((first & 0xfe00) === 0xfc00) return true;                     // fc00::/7 unique local
  if ((first & 0xff00) === 0xff00) return true;                     // ff00::/8 multicast
  if (lower.startsWith("2001:db8:") || lower === "2001:db8::") return true; // documentation
  return false;
}

export function isPrivateOrReservedIp(ip: string): boolean {
  const kind = isIP(ip);
  if (kind === 4) return isPrivateIpv4(ip);
  if (kind === 6) return isPrivateIpv6(ip);
  return true; // unparseable → treat as blocked
}

export interface PinnedResponse { status: number; text: string; headers: Headers }

/**
 * HTTP(S) request pinned to a previously validated IP address.
 * - Custom `lookup` returns the pinned IP (no second DNS resolution).
 * - Host header and TLS `servername` keep the original hostname, so virtual
 *   hosting and certificate validation behave exactly like a normal fetch.
 * - Does NOT follow redirects (callers follow manually, re-validating hops).
 */
export function pinnedFetch(urlStr: string, init: { method?: string; headers?: Record<string, string>; body?: string } = {}, pinnedIp?: string): Promise<PinnedResponse> {
  return new Promise((resolve, reject) => {
    let url: URL;
    try { url = new URL(urlStr); } catch (e) { reject(e); return; }
    const isHttps = url.protocol === "https:";
    const headers: Record<string, string> = { ...(init.headers ?? {}), host: url.host };
    const lookupFn = pinnedIp
      ? ((_hostname: string, opts: unknown, cb?: (err: NodeJS.ErrnoException | null, address: string | { address: string; family: number }[], family?: number) => void) => {
          // Node may call lookup as (hostname, cb) or (hostname, options, cb),
          // and with {all:true} under happy-eyeballs it expects an ARRAY back.
          const callback = (typeof opts === "function" ? opts : cb) as (err: NodeJS.ErrnoException | null, address: string | { address: string; family: number }[], family?: number) => void;
          const family = isIP(pinnedIp) === 6 ? 6 : 4;
          const wantsAll = Boolean(opts && typeof opts === "object" && (opts as { all?: boolean }).all);
          if (wantsAll) callback(null, [{ address: pinnedIp, family }]);
          else callback(null, pinnedIp, family);
        }) as unknown as LookupFunction
      : undefined;
    const requestOptions: https.RequestOptions = {
      protocol: url.protocol,
      hostname: url.hostname,
      port: url.port ? Number(url.port) : isHttps ? 443 : 80,
      path: `${url.pathname}${url.search}`,
      method: init.method ?? "GET",
      headers,
      servername: url.hostname,
      ...(lookupFn ? { lookup: lookupFn } : {}),
    };
    const req = (isHttps ? https : http).request(requestOptions, (res) => {
      const chunks: Buffer[] = [];
      let size = 0;
      res.on("data", (c: Buffer) => { size += c.length; if (size <= 1_000_000) chunks.push(c); });
      res.on("end", () => {
        const hdrs = new Headers();
        for (const [k, v] of Object.entries(res.headers)) {
          if (Array.isArray(v)) for (const item of v) hdrs.append(k, item);
          else if (v !== undefined) hdrs.set(k, v);
        }
        resolve({ status: res.statusCode ?? 0, text: Buffer.concat(chunks).toString("utf8"), headers: hdrs });
      });
    });
    req.setTimeout(6000, () => req.destroy(new Error(`request timeout for ${url.hostname}`)));
    req.on("error", reject);
    if (init.body) req.write(init.body);
    req.end();
  });
}

export function envAllowsPrivateTargets(): boolean {
  return process.env.DH_ALLOW_PRIVATE_TARGETS === "true";
}

export interface TargetCheck { url: URL; addresses: string[] }

/**
 * Validate a scan target URL. Throws an Error with a clear SSRF message if
 * the target is not a public http(s) URL (or resolves to a private address
 * when private targets are not allowed).
 */
export async function assertPublicTarget(rawUrl: string, allowPrivate: boolean): Promise<TargetCheck> {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid target URL: ${rawUrl}`);
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new Error(`Blocked target protocol "${url.protocol}" — only http/https are allowed`);
  }
  if (url.username || url.password) {
    throw new Error("Blocked target URL with embedded credentials");
  }
  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (!host) throw new Error("Blocked target URL without a hostname");

  // IP literal: classify directly, no DNS needed.
  if (isIP(host)) {
    if (!allowPrivate && isPrivateOrReservedIp(host)) {
      throw new Error(`SSRF blocked: target IP ${host} is private/reserved/loopback. Set DH_ALLOW_PRIVATE_TARGETS=true only on trusted local dev machines.`);
    }
    return { url, addresses: [host] };
  }

  if (!allowPrivate && (host === "localhost" || host.endsWith(".localhost") || host === "metadata.google.internal")) {
    throw new Error(`SSRF blocked: target host ${host} is local/metadata — not allowed in production mode`);
  }

  let records: { address: string; family: number }[];
  try {
    records = await lookup(host, { all: true, verbatim: true });
  } catch (err) {
    throw new Error(`DNS lookup failed for ${host}: ${err instanceof Error ? err.message : String(err)}`);
  }
  if (!records.length) throw new Error(`DNS lookup returned no addresses for ${host}`);
  const addresses = records.map((r) => r.address);
  if (!allowPrivate) {
    const bad = addresses.find((a) => isPrivateOrReservedIp(a));
    if (bad) {
      throw new Error(`SSRF blocked: ${host} resolves to private/reserved address ${bad}. Public targets only (set DH_ALLOW_PRIVATE_TARGETS=true only on trusted local dev machines).`);
    }
  }
  return { url, addresses };
}
