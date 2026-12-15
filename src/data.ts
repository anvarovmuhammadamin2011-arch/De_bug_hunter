export type SeverityLabel = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export const severityStyles: Record<SeverityLabel, { badge: string; dot: string; text: string; border: string }> = {
  CRITICAL: {
    badge: "bg-red-50 text-red-600 border-red-200",
    dot: "bg-[#EF4444]",
    text: "text-red-600",
    border: "border-l-red-500",
  },
  HIGH: {
    badge: "bg-orange-50 text-orange-600 border-orange-200",
    dot: "bg-[#F97316]",
    text: "text-orange-600",
    border: "border-l-orange-400",
  },
  MEDIUM: {
    badge: "bg-yellow-50 text-yellow-700 border-yellow-200",
    dot: "bg-[#EAB308]",
    text: "text-yellow-700",
    border: "border-l-yellow-400",
  },
  LOW: {
    badge: "bg-sky-50 text-sky-600 border-sky-200",
    dot: "bg-sky-500",
    text: "text-sky-600",
    border: "border-l-sky-400",
  },
};

/** The four real probe tests the backend engine runs against your app. */
export const CAPABILITY_TESTS = [
  {
    id: "rate-limit",
    label: "Brute-force / rate-limit probe",
    detail: "15 rapid login attempts — flags missing HTTP 429 protection.",
    example: "POST /api/login · 15 attempts, 0 blocked → CRITICAL",
  },
  {
    id: "broken-access",
    label: "Unauthenticated access check",
    detail: "Hits admin/user/order routes with no credentials at all.",
    example: "GET /api/admin/users → 200 without a token → CRITICAL",
  },
  {
    id: "injection",
    label: "SQLi / NoSQLi error leakage",
    detail: "Quote & operator payloads against parameterized routes.",
    example: "GET /api/products?id=1' → 500 DB error leaked → HIGH",
  },
  {
    id: "headers",
    label: "Security headers & CORS",
    detail: "CSP, X-Frame-Options, HSTS and wildcard-CORS inspection.",
    example: "Missing CSP + X-Frame-Options → MEDIUM",
  },
  {
    id: "deep",
    label: "Deep: discovery, XSS, JWT, cookies",
    detail: "Sensitive-path discovery, reflected-XSS payloads, weak-JWT secret cracking against a dictionary, cookie-flag and stack-trace audits over every probe response.",
    example: "GET /.env → 200 · JWT secret recovered → HIGH",
  },
  {
    id: "attack120",
    label: "120-technique attack suite",
    detail: "120-catalog canary/differential probes: SQLi/NoSQLi/LDAP/XPath, SSTI, command injection, CRLF, POST+stored XSS, CSRF, 2FA bypass, IDOR, traversal/LFI/RFI, file upload, SSRF bypasses, XXE, cache poisoning, mass assignment, GraphQL batching. Only confirmed techniques appear as findings (#1–#120); DoS/OOB/browser-only techniques are listed as manual, never auto-fired.",
    example: "GET /api/files?file=../../../../etc/passwd → root: line → [#76] HIGH",
  },
];

export const DOC_TABS: { id: string; label: string; install: string; code: string }[] = [
  {
    id: "express",
    label: "Express (recommended)",
    install: "npm install @debughunter/agent",
    code: `import express from "express";\nimport { debugHunterMiddleware } from "../sdk/debughunter-agent.js";\n\nconst app = express();\napp.use(debugHunterMiddleware({\n  apiKey: "dh_once_…",                 // ← from POST /api/keys/generate\n  serverUrl: "http://127.0.0.1:4000",  // ← your DebugHunter backend\n}));\napp.use(express.json());\n\napp.listen(3000); // SDK handshakes automatically, scan runs, key burns`,
  },
  {
    id: "attach",
    label: "Express — boot-time attach",
    install: "npm install @debughunter/agent   # or run the demo: npm run demo",
    code: `import express from "express";\nimport { attachDebugHunter } from "../sdk/debughunter-agent.js";\n\nconst app = express();\napp.use(express.json());\n\nattachDebugHunter(app, {\n  apiKey: "dh_once_…",\n  serverUrl: "http://127.0.0.1:4000",\n  port: 4001,\n});\n\napp.listen(4001); // handshake fires 2s after boot — no request needed`,
  },
  {
    id: "demo",
    label: "Demo vulnerable app",
    install: "npm run server && npm run demo",
    code: `// demo-vulnerable-app/server.ts — intentionally broken, on purpose:\n\napp.post("/api/login", handler);          // ✗ no rate limiting\napp.get("/api/admin/users", handler);     // ✗ no auth check\napp.get("/api/products", handler);        // ✗ leaks raw DB errors on id=1'\n\n// The SDK (attached in server.ts) will:\n// 1. POST /api/agent/handshake with all routes\n// 2. Backend probes it LIVE with real HTTP requests\n// 3. Gemini writes the patches · key self-destructs`,
  },
  {
    id: "api",
    label: "Raw API (any stack)",
    install: "curl -X POST localhost:4000/api/keys/generate",
    code: `// 1) Mint a one-time key\nPOST /api/keys/generate  { "projectName": "my-api" }\n// → { "key": "dh_once_1a2b…", "status": "READY" }\n\n// 2) From your app (the SDK does this for you):\nPOST /api/agent/handshake\nx-debughunter-key: dh_once_…\n{ "baseUrl": "http://127.0.0.1:3000",\n  "routes": [{ "method": "GET", "path": "/api/users", "middlewares": [] }] }\n\n// 3) Poll progress until the key burns:\nGET /api/scans/:keyId/status`,
  },
  {
    id: "python",
    label: "Python (FastAPI / Django)",
    install: "pip install debughunter-agent",
    code: `# FastAPI / Starlette (ASGI)\nfrom fastapi import FastAPI\nfrom debughunter_agent import DebugHunterMiddleware\n\napp = FastAPI()\napp.add_middleware(\n    DebugHunterMiddleware,\n    api_key="dh_once_…",\n    server_url="https://de-bug-hunter.onrender.com",\n    mode="local",  # localhost app → SDK probes locally; omit for public URL\n)\n\n# Django (settings.py)\n# MIDDLEWARE = ["debughunter_agent.DjangoDebugHunterMiddleware", ...]\n# DEBUGHUNTER_API_KEY = "dh_once_…"\n# DEBUGHUNTER_MODE = "local"`,
  },
  {
    id: "ci",
    label: "GitHub Actions CI gate",
    install: "copy to .github/workflows/debughunter.yml",
    code: `# .github/workflows/debughunter.yml — full template:\n# examples/github-actions/debughunter.yml in the DebugHunter repo\nname: DebugHunter Security Audit\non: [push, pull_request]\n\njobs:\n  audit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/setup-node@v4\n        with: { node-version: 20 }\n      # Secrets: DEBUGHUNTER_URL, DEBUGHUNTER_CI_TOKEN\n      - run: |\n          KEY=$(curl -sS -X POST "$DEBUGHUNTER_URL/api/keys/generate" \\\n            -H "x-debughunter-token: $DEBUGHUNTER_CI_TOKEN" \\\n            -d '{"projectName":"ci"}')\n          npm install @debughunter/agent\n          DH_API_KEY=$(echo "$KEY" | jq -r .key) npm start &\n          # poll /api/scans/:keyId/status until report arrives;\n          # exit 1 if any CRITICAL finding exists (deploy gate)`,
  },
];
