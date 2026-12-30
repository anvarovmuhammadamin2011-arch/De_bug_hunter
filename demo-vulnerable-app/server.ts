/**
 * Intentionally vulnerable demo target — DO NOT deploy.
 *
 * Every vulnerability here is REAL, not simulated:
 *   - SQL is built by string concatenation and run against a real SQLite DB
 *   - user input reaches a real shell (execSync)
 *   - paths are joined without checks and really read/written on disk
 *   - templates are really evaluated (eval) and XML external entities really load files
 *   - the SSRF endpoint really fetches the URL it is given
 * It binds to 127.0.0.1 only. Run it on your own machine, never on a server.
 *
 * Run:  npm run demo          (auto-generates a one-time key from the backend if DH_API_KEY is unset)
 *   or: DH_API_KEY=dh_once_... npm run demo
 * Port: DEMO_PORT (default 4001). The DebugHunter SDK handshakes 2s after boot.
 */
import express from "express";
import Database from "better-sqlite3";
import { createHmac } from "node:crypto";
import { execSync } from "node:child_process";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { attachDebugHunter } from "../sdk/debughunter-agent.js";

const HERE = dirname(fileURLToPath(import.meta.url));

function b64url(input: string): string {
  return Buffer.from(input).toString("base64url");
}
// Intentionally weak JWT: guessable secret ("secret"), no exp claim.
function demoJwt(sub: string, role: string): string {
  const header = b64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const payload = b64url(JSON.stringify({ sub, role }));
  const sig = createHmac("sha256", "secret").update(`${header}.${payload}`).digest("base64url");
  return `${header}.${payload}.${sig}`;
}

const PORT = Number(process.env.DEMO_PORT || 4001);
const SERVER_URL = process.env.DH_SERVER_URL || "http://127.0.0.1:4000";

async function resolveApiKey(): Promise<string | null> {
  if (process.env.DH_NO_SDK === "1") return null; // started by the dashboard's site-scanner demo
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

// ---------- real database (in-memory SQLite, seeded) ----------
const db = new Database(":memory:");
db.exec(`
  CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price INTEGER);
  CREATE TABLE users    (id INTEGER PRIMARY KEY, email TEXT, password TEXT, role TEXT);
  CREATE TABLE orders   (id INTEGER PRIMARY KEY, owner_id INTEGER, total INTEGER, address TEXT);
  INSERT INTO products VALUES (1,'Trail Shoes',89),(2,'Rain Jacket',129),(3,'Day Pack',64);
  INSERT INTO users (email,password,role) VALUES
    ('admin@example.com','correct-horse-battery','admin'),
    ('jane@example.com','jane-pass-123','customer'),
    ('ops@example.com','ops-pass-456','support');
  INSERT INTO orders VALUES (1,2077,412,'1 Demo Street'),(2,3001,88,'2 Demo Avenue');
`);

// Directory served by /api/files (real files on disk).
const PUBLIC_DIR = join(HERE, "public-files");
// Upload target. Lives in the OS temp dir so traversal writes stay out of the repo.
const UPLOAD_DIR = join(tmpdir(), "dh-demo-uploads");
mkdirSync(UPLOAD_DIR, { recursive: true });

const app = express();
app.use(express.json());

// VULN 1: error-based SQLi — id concatenated into a quoted SQL literal; SQLite error returned to client
app.get("/api/products", (req, res) => {
  const id = String(req.query.id ?? "");
  const sql = id ? `SELECT * FROM products WHERE id = '${id}'` : "SELECT * FROM products";
  try {
    return res.json(db.prepare(sql).all());
  } catch (err) {
    const e = err as Error;
    return res.status(500).json({ error: `${e.name}: ${e.message}`, query: sql });
  }
});

// VULN 2: login with NO rate limiting (brute-force target). Parameterized query, but nothing throttles guesses.
app.post("/api/login", (req, res) => {
  try {
    const { email, password } = req.body ?? {};
    const user = db.prepare("SELECT id, email, role FROM users WHERE email = ? AND password = ?").get(email, password) as
      | { id: number; email: string; role: string }
      | undefined;
    if (!user) return res.status(401).json({ error: "Invalid credentials" });
    return res.json({ token: demoJwt(user.email, user.role) });
  } catch (err) {
    return res.status(400).json({ error: (err as Error).message });
  }
});

// VULN 3: broken access control — user list with NO auth check
app.get("/api/admin/users", (_req, res) => {
  return res.json(db.prepare("SELECT id, email, role FROM users").all());
});

// VULN 4: IDOR — order returned by id with NO ownership check
app.get("/api/orders/:id", (req, res) => {
  const row = db.prepare("SELECT * FROM orders WHERE id = ?").get(req.params.id);
  if (!row) return res.status(404).json({ error: "order not found" });
  return res.json(row);
});

// VULN 5: reflected XSS — query echoed into HTML unescaped
app.get("/api/search", (req, res) => {
  const q = String(req.query.q ?? "");
  res.type("html").send(`<html><body><h1>Results for: ${q}</h1><p>No results (demo)</p></body></html>`);
});

// VULN 6: verbose errors — real stack trace of the thrown error is sent to the client
function getItem(id: string): { id: number; name: string } {
  if (!/^\d+$/.test(id)) throw new Error(`invalid integer value: ${id}`);
  return { id: Number(id), name: "Demo item" };
}
app.get("/api/items/:id", (req, res) => {
  try {
    return res.json(getItem(req.params.id));
  } catch (err) {
    const e = err as Error;
    return res.status(500).json({ error: "Internal Server Error", message: e.message, stack: e.stack });
  }
});

// VULN 7: weak JWT — guessable secret, no exp claim
app.get("/api/auth/demo-token", (_req, res) => {
  return res.json({ access_token: demoJwt("demo-user", "user"), token_type: "Bearer" });
});

// VULN 8: session cookie without HttpOnly/Secure/SameSite
app.get("/api/session", (_req, res) => {
  res.cookie("session", "demo-session-value", { path: "/" });
  return res.json({ ok: true });
});

// VULN 9: path traversal — user path joined to PUBLIC_DIR without checks; double-decoded like many real apps
app.get("/api/files", async (req, res) => {
  const raw = String(req.query.file ?? req.query.path ?? req.query.page ?? "");
  let decoded = raw;
  try { decoded = decodeURIComponent(raw); } catch { /* keep raw */ }
  const target = join(PUBLIC_DIR, decoded);
  try {
    return res.type("text/plain").send(await readFile(target, "utf8"));
  } catch {
    return res.status(404).json({ error: "file not found" });
  }
});

// VULN 10: SSTI — "template engine" evaluates {{ expr }} and ${ expr } with server-side eval
app.get("/api/render", (req, res) => {
  const t = String(req.query.template ?? req.query.name ?? req.query.q ?? "");
  const out = t.replace(/\{\{(.+?)\}\}|\$\{(.+?)\}/g, (_m, a: string | undefined, b: string | undefined) => {
    try {
      return String(eval(a ?? b ?? ""));
    } catch (err) {
      return `[template error: ${(err as Error).message}]`;
    }
  });
  return res.type("html").send(`<html><body><h1>${out}</h1></body></html>`);
});

// VULN 11: OS command injection — host is interpolated into a real shell command
app.get("/api/ping", (req, res) => {
  const host = String(req.query.host ?? req.query.cmd ?? req.query.id ?? "");
  try {
    const out = execSync(`echo PING ${host}`, { encoding: "utf8", timeout: 5000 });
    return res.type("text/plain").send(out);
  } catch (err) {
    return res.status(500).type("text/plain").send((err as Error).message);
  }
});

// VULN 12: boolean-blind SQLi — id concatenated UNQUOTED into a numeric predicate
app.get("/api/boolean-search", (req, res) => {
  const id = String(req.query.id ?? "");
  const sql = id ? `SELECT * FROM products WHERE id = ${id}` : "SELECT * FROM products";
  try {
    return res.json(db.prepare(sql).all());
  } catch (err) {
    const e = err as Error;
    return res.status(500).json({ error: `${e.name}: ${e.message}` });
  }
});
// Same unquoted query, no delay. SQLite has no SLEEP(), so time-based SQLi cannot be real on this DB.
app.get("/api/slow", (req, res) => {
  const id = String(req.query.id ?? "");
  try {
    return res.json(db.prepare(`SELECT * FROM products WHERE id = ${id || "0"}`).all());
  } catch (err) {
    return res.status(500).json({ error: (err as Error).message });
  }
});

// VULN 13: XXE — a small XML "parser" that really resolves file:// external entities
app.post("/api/xml", express.text({ type: "*/*", limit: "100kb" }), (req, res) => {
  const body = String(req.body ?? "");
  const entities: Record<string, string> = {};
  for (const m of body.matchAll(/<!ENTITY\s+(\w+)\s+SYSTEM\s+"([^"]+)"\s*>/g)) {
    const [, name, uri] = m;
    if (!uri.startsWith("file://")) continue;
    try {
      entities[name] = readFileSync(fileURLToPath(uri), "utf8");
    } catch { /* unresolvable entity stays literal */ }
  }
  const expanded = body.replace(/&(\w+);/g, (full, n: string) => entities[n] ?? full);
  const values = [...expanded.matchAll(/<v>([\s\S]*?)<\/v>/g)].map((m) => m[1]);
  return res.type("text/plain").send(values.length ? values.join("\n") : expanded);
});

// VULN 14: mass assignment — every client field is copied into the new user, including role
app.post("/api/register", (req, res) => {
  const user: Record<string, unknown> = { role: "user", ...((req.body ?? {}) as Record<string, unknown>) };
  const email = String(user.email ?? `probe-${Date.now()}@example.com`);
  const info = db
    .prepare("INSERT INTO users (email, password, role) VALUES (?, ?, ?)")
    .run(email, String(user.password ?? ""), String(user.role));
  return res.status(201).json({ id: Number(info.lastInsertRowid), email, role: String(user.role), isAdmin: user.isAdmin === true });
});

// VULN 15: unrestricted upload — any extension, and `../` in the filename escapes UPLOAD_DIR
app.post("/api/upload", express.raw({ type: "*/*", limit: "1mb" }), (req, res) => {
  const raw = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
  const m = raw.toString("latin1").match(/filename="([^"]+)"/);
  const filename = m?.[1] ?? "unnamed.bin";
  const target = join(UPLOAD_DIR, filename);
  mkdirSync(dirname(target), { recursive: true });
  writeFileSync(target, raw);
  return res.status(201).json({ url: `/uploads/${filename}`, filename, stored: true });
});

// VULN 16: stored XSS — comments saved and served back as raw HTML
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

// VULN 17: GraphQL — introspection and batching both enabled (simplified resolver, not a full GraphQL engine)
app.post("/api/graphql", (req, res) => {
  const b = req.body as unknown;
  if (Array.isArray(b)) return res.json(b.map(() => ({ data: { __typename: "Query" } })));
  const q = JSON.stringify(b ?? {});
  if (q.includes("__schema")) return res.json({ data: { __schema: { types: [{ name: "Query" }, { name: "User" }] } } });
  return res.json({ data: { __typename: "Query" } });
});

// VULN 18: host-header reflection on the password-reset flow
app.all("/api/reset-password", (req, res) => {
  const host = String(req.headers["x-forwarded-host"] ?? req.headers.host ?? "localhost");
  return res.type("html").send(`<html><body>Reset link for ${String(req.query.email ?? "")}: <a href="https://${host}/reset?token=demo">reset your password</a></body></html>`);
});

// VULN 19: SSRF — fetches any URL the client supplies (no allow-list, redirects followed)
app.get("/api/fetch", async (req, res) => {
  const u = String(req.query.url ?? req.query.fetch ?? req.query.src ?? "");
  if (!u) return res.status(400).json({ error: "missing url" });
  try {
    const r = await fetch(u, { signal: AbortSignal.timeout(4000) });
    return res.status(r.status).type(r.headers.get("content-type") ?? "text/plain").send(await r.text());
  } catch (err) {
    return res.status(502).json({ error: `fetch failed: ${(err as Error).message}` });
  }
});

app.get("/health", (_req, res) => res.json({ ok: true, app: "demo-vulnerable-app" }));
app.get("/", (_req, res) => res.json({ app: "demo-vulnerable-app", hint: "Intentionally vulnerable DebugHunter demo target" }));

const apiKey = await resolveApiKey();
if (apiKey) {
  attachDebugHunter(app, { apiKey, serverUrl: SERVER_URL, port: PORT });
} else {
  console.log("[demo] continuing WITHOUT DebugHunter SDK (no key) — the app still runs.");
}

app.listen(PORT, "127.0.0.1", () => {
  console.log(`[demo] vulnerable demo app listening on http://127.0.0.1:${PORT}`);
  if (apiKey) console.log("[demo] DebugHunter handshake will fire in ~2s…");
});
