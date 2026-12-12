/**
 * Intentionally vulnerable demo target — DO NOT deploy.
 * Run:  npm run demo          (auto-generates a one-time key from the backend if DH_API_KEY is unset)
 *   or: DH_API_KEY=dh_once_... npm run demo
 * Port: DEMO_PORT (default 4001). The DebugHunter SDK handshakes 2s after boot.
 */
import express from "express";
import { attachDebugHunter } from "../sdk/debughunter-agent.js";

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
