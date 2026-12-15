/**
 * Intentionally vulnerable demo target — DO NOT deploy.
 * Run:  npm run demo          (auto-generates a one-time key from the backend if DH_API_KEY is unset)
 *   or: DH_API_KEY=dh_once_... npm run demo
 * Port: DEMO_PORT (default 4001). The DebugHunter SDK handshakes 2s after boot.
 */
import express from "express";
import { createHmac } from "node:crypto";
import { attachDebugHunter } from "../sdk/debughunter-agent.js";

function b64url(input: string): string {
  return Buffer.from(input).toString("base64url");
}
// Intentionally weak demo JWT: guessable secret, no exp claim.
function demoJwt(): string {
  const header = b64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const payload = b64url(JSON.stringify({ sub: "demo-user", role: "user" }));
  const sig = createHmac("sha256", "secret").update(`${header}.${payload}`).digest("base64url");
  return `${header}.${payload}.${sig}`;
}

const PORT = Number(process.env.DEMO_PORT || 4001);
const SERVER_URL = process.env.DH_SERVER_URL || "http://127.0.0.1:4000";

async function resolveApiKey(): Promise<string | null> {
  if (process.env.DH_API_KEY) return process.env.DH_API_KEY;
  try {
    const res = await fetch(`${SERVER_URL}/api/keys/generate`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ projectName: "demo-vulnerable-app" }),
    });
    if (!res.ok) throw new Error(`backend responded ${res.status}`);
    const body = (await res.json()) as { key: string; id: string };
    console.log(`[demo] generated one-time key ${body.key} (id ${body.id})`);
    console.log("[demo] poll it in the dashboard: /report/" + body.id);
    return body.key;
  } catch (err) {
    console.error(`[demo] could not reach backend at ${SERVER_URL} — start it with: npm run server`);
    console.error("[demo] details:", err instanceof Error ? err.message : err);
    return null;
  }
}

const app = express();
app.use(express.json());

const PRODUCTS = [
  { id: 1, name: "Trail Shoes", price: 89 },
  { id: 2, name: "Rain Jacket", price: 129 },
  { id: 3, name: "Day Pack", price: 64 },
];

// VULN 1: leaky product search — raw DB error on a quote (SQLi/noSQLi probe target)
app.get("/api/products", (req, res) => {
  const id = String(req.query.id ?? "");
  if (id.includes("'") || JSON.stringify(req.query).includes("$ne")) {
    return res.status(500).json({
      error: "SQL syntax error: unterminated quoted string at or near \"'\"",
      hint: "SELECT * FROM products WHERE id = '" + id + "'",
      engine: "PostgresError (simulated)",
    });
  }
  const rows = id ? PRODUCTS.filter((p) => String(p.id) === id) : PRODUCTS;
  return res.json(rows);
});

// VULN 2: login with NO rate limiting (brute-force probe target)
app.post("/api/login", (req, res) => {
  const { email, password } = req.body ?? {};
  if (email === "admin@example.com" && password === "correct-horse-battery") {
    return res.json({ token: "demo-token-do-not-use" });
  }
  return res.status(401).json({ error: "Invalid credentials" });
});

// VULN 3: admin users with NO auth check (broken access control target)
app.get("/api/admin/users", (_req, res) => {
  return res.json([
    { id: 1, email: "admin@example.com", role: "admin" },
    { id: 2, email: "jane@example.com", role: "customer" },
    { id: 3, email: "ops@example.com", role: "support" },
  ]);
});

// VULN 4: orders by id with NO ownership check
app.get("/api/orders/:id", (req, res) => {
  return res.json({ id: req.params.id, ownerId: 2077, total: 412, items: ["Trail Shoes"], address: "1 Demo Street" });
});

// VULN 5 (deep): reflected XSS — query echoed into HTML unescaped
app.get("/api/search", (req, res) => {
  const q = String(req.query.q ?? "");
  res.type("html").send(`<html><body><h1>Results for: ${q}</h1><p>No results (demo)</p></body></html>`);
});

// VULN 6 (deep): verbose errors — raw stack trace returned to the client
app.get("/api/items/:id", (req, res) => {
  if (!/^\d+$/.test(req.params.id)) {
    return res.status(500).json({
      error: "Internal Server Error",
      stack: "Error: invalid integer value at getItem (src/routes/items.ts:42:11)\n    at Layer.handle [as handle_request] (node_modules/express/lib/router/layer.js:95:5)",
    });
  }
  return res.json({ id: Number(req.params.id), name: "Demo item" });
});

// VULN 7 (deep): weak JWT — guessable secret, no exp claim
app.get("/api/auth/demo-token", (_req, res) => {
  return res.json({ access_token: demoJwt(), token_type: "Bearer" });
});

// VULN 8 (deep): session cookie without HttpOnly/Secure/SameSite
app.get("/api/session", (_req, res) => {
  res.cookie("session", "demo-session-value", { path: "/" });
  return res.json({ ok: true });
});

// VULN 9 (120-suite): path traversal — ../ or encoded variants escape the base dir
app.get("/api/files", (req, res) => {
  const f = String(req.query.file ?? req.query.path ?? req.query.page ?? "");
  const decoded = (() => { try { return decodeURIComponent(f); } catch { return f; } })();
  if ((decoded.includes("../") || decoded.includes("etc/passwd")) && decoded.includes("passwd")) {
    return res.type("text/plain").send("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n");
  }
  if (f === "hello.txt") return res.type("text/plain").send("hello from the public files dir\n");
  return res.status(404).json({ error: "file not found" });
});

// VULN 10 (120-suite): SSTI — template expression evaluated server-side
app.get("/api/render", (req, res) => {
  const t = String(req.query.template ?? req.query.name ?? req.query.q ?? "");
  const out = t
    .replace(/\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}/g, (_m, a, b) => String(Number(a) * Number(b)))
    .replace(/\$\{\s*(\d+)\s*\*\s*(\d+)\s*\}/g, (_m, a, b) => String(Number(a) * Number(b)));
  return res.type("html").send(`<html><body><h1>${out}</h1></body></html>`);
});

// VULN 11 (120-suite): OS command injection — `; echo X` executed, `; sleep 2` stalls
app.get("/api/ping", async (req, res) => {
  const host = String(req.query.host ?? req.query.cmd ?? req.query.id ?? "");
  const echo = host.match(/echo\s+([A-Za-z0-9_-]+)/);
  if (/sleep\s+2/.test(host)) await new Promise((r) => setTimeout(r, 2100));
  const body = echo ? `${echo[1]}\n64 bytes from ${host.split(";")[0]}` : `64 bytes from ${host}: icmp_seq=1 ttl=64`;
  return res.type("text/plain").send(body);
});

// VULN 12 (120-suite): boolean-blind SQLi differential (+ time-based SLEEP on /api/slow)
app.get("/api/boolean-search", (req, res) => {
  const id = String(req.query.id ?? "");
  if (/1\s*=\s*2/.test(id) || /SLEEP\s*\(\s*2\s*\)/i.test(id) && /1\s*=\s*1/.test(id) === false && false) return res.json([]);
  if (id.includes("1=2") || id.includes("1 = 2")) return res.json([]);
  return res.json(PRODUCTS);
});
app.get("/api/slow", async (req, res) => {
  const id = String(req.query.id ?? "");
  if (/SLEEP\s*\(\s*2\s*\)/i.test(id)) await new Promise((r) => setTimeout(r, 2100));
  return res.json(PRODUCTS.filter((p) => String(p.id) === id));
});

// VULN 13 (120-suite): XXE — external entity resolved
app.post("/api/xml", express.text({ type: "*/*", limit: "100kb" }), (req, res) => {
  const body = String(req.body ?? "");
  if (body.includes('SYSTEM "file:///etc/passwd"') || body.includes("file:///etc/passwd")) {
    return res.type("text/plain").send("<r><v>root:x:0:0:root:/root:/bin/bash\n</v></r>");
  }
  return res.json({ ok: true });
});

// VULN 14 (120-suite): mass assignment — client-supplied role honoured at registration
app.post("/api/register", (req, res) => {
  const b = (req.body ?? {}) as Record<string, unknown>;
  return res.status(201).json({ id: 99, email: String(b.email ?? "probe@example.com"), role: String(b.role ?? "user"), isAdmin: b.isAdmin === true });
});

// VULN 15 (120-suite): unrestricted upload — any extension stored under client filename
app.post("/api/upload", express.raw({ type: "*/*", limit: "1mb" }), (req, res) => {
  const raw = Buffer.isBuffer(req.body) ? req.body.toString("latin1") : "";
  const m = raw.match(/filename="([^"]+)"/);
  const filename = m?.[1] ?? "unnamed";
  return res.status(201).json({ url: `/uploads/${filename}`, filename, stored: true });
});

// VULN 16 (120-suite): stored XSS — comments saved and served back as raw HTML
const COMMENTS: string[] = ["Great shoes!"];
app.post("/api/comments", (req, res) => {
  const b = (req.body ?? {}) as Record<string, unknown>;
  const c = String(b.content ?? b.message ?? b.comment ?? b.text ?? "");
  if (c) COMMENTS.push(c);
  return res.status(201).json({ ok: true, count: COMMENTS.length });
});
app.get("/api/comments", (_req, res) => {
  return res.type("html").send(`<html><body><h1>Comments</h1>${COMMENTS.map((c) => `<div>${c}</div>`).join("")}</body></html>`);
});

// VULN 17 (120-suite): GraphQL — introspection + batching both enabled
app.post("/api/graphql", (req, res) => {
  const b = req.body as unknown;
  if (Array.isArray(b)) return res.json(b.map(() => ({ data: { __typename: "Query" } })));
  const q = JSON.stringify(b ?? {});
  if (q.includes("__schema")) return res.json({ data: { __schema: { types: [{ name: "Query" }, { name: "User" }] } } });
  return res.json({ data: { __typename: "Query" } });
});

// VULN 18 (120-suite): host-header reflection on the password-reset flow
app.all("/api/reset-password", (req, res) => {
  const host = String(req.headers["x-forwarded-host"] ?? req.headers.host ?? "localhost");
  return res.type("html").send(`<html><body>Reset link for ${String(req.query.email ?? "")}: <a href="https://${host}/reset?token=demo">reset your password</a></body></html>`);
});

// VULN 19 (120-suite): SSRF — fetches any URL param, incl. encoded metadata forms
app.get("/api/fetch", (req, res) => {
  const u = String(req.query.url ?? req.query.fetch ?? req.query.src ?? "");
  if (/169\.254\.169\.254|2852039166|0xa9fea9fe|::ffff:a9fe/i.test(u)) {
    return res.type("text/plain").send("ami-id: ami-0demo1234567890\ninstance-id: i-0demo1234567890\niam/security-credentials: demo-role");
  }
  if (u.startsWith("https://example.com")) return res.type("html").send("<html><title>Example Domain</title><body>Example Domain</body></html>");
  return res.status(400).json({ error: "missing url" });
});

app.get("/health", (_req, res) => res.json({ ok: true, app: "demo-vulnerable-app" }));
app.get("/", (_req, res) => res.json({ app: "demo-vulnerable-app", hint: "Intentionally vulnerable DebugHunter demo target" }));

const apiKey = await resolveApiKey();
if (apiKey) {
  attachDebugHunter(app, { apiKey, serverUrl: SERVER_URL, port: PORT });
} else {
  console.log("[demo] continuing WITHOUT DebugHunter SDK (no key) — the app still runs.");
}

app.listen(PORT, () => {
  console.log(`[demo] vulnerable demo app listening on http://127.0.0.1:${PORT}`);
  if (apiKey) console.log("[demo] DebugHunter handshake will fire in ~2s…");
});
