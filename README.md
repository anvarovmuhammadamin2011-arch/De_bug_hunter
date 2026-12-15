# DebugHunter AI — Real Backend, SDK & Scanner

AI-powered IAST / automated pentesting with a **real** vulnerability engine,
one-time API key lifecycle in SQLite, an Express SDK middleware, and Gemini
(`@google/genai`, `gemini-2.5-flash`) patch synthesis.

## Run it (3 terminals, or use the dashboard demo button)

```bash
npm install

# Terminal 1 — Backend API (port 4000, SQLite at data/debughunter.db)
npm run server

# Terminal 2 — Frontend
npm run dev            # http://localhost:5173

# Terminal 3 (optional) — vulnerable demo target on port 4001
npm run demo           # auto-generates a one-time key if DH_API_KEY is unset
```

**One-click demo:** in the dashboard click **“Run Real Scan on Demo App”** —
the backend mints a key, spawns `demo-vulnerable-app` with the SDK attached,
waits for its handshake (~2s), then probes it with live HTTP requests.
Watch the terminal/log panel, then open the generated report.

> Port note: if 4000 is already taken on your machine, run
> `SERVER_PORT=4100 npm run server` and start the frontend with
> `VITE_API_URL=http://127.0.0.1:4100 npm run dev`.

## Environment

| Var | Default | Purpose |
|---|---|---|
| `SERVER_PORT` | `4000` | Backend API port |
| `GEMINI_API_KEY` / `GOOGLE_API_KEY` | — | Enables Gemini AI patches; without it a deterministic local analyst labels its reports |
| `GEMINI_MODEL` | `gemini-2.5-flash` | Gemini model |
| `DH_DB_PATH` | `./data/debughunter.db` | SQLite database |
| `VITE_API_URL` | `http://127.0.0.1:4000` | Frontend → backend URL |
| `DH_API_KEY`, `DH_SERVER_URL`, `DEMO_PORT` | — | Demo app / SDK wiring (`npm run demo`) |

## API

| Endpoint | Description |
|---|---|
| `POST /api/keys/generate` `{projectName}` | Mint `dh_once_<24 hex>` key, status `READY` (+ SDK snippet) |
| `GET /api/keys` | All keys with status, masked key, score/report link |
| `POST /api/agent/handshake` (header `x-debughunter-key`) | SDK handshake: validates `READY`, locks to `SCANNING`, starts real scan → `202 {scanId}`. Invalid/burned key → `403` |
| `GET /api/scans/:keyId/status` | Steps, live logs, final report once sealed |
| `GET /api/reports/:id` | Report by report id or key id |
| `POST /api/demo/run-scan` | One-click: mint key + spawn vulnerable demo app + scan |
| `GET /health` | Backend/AI status |

## Real scanner tests (live HTTP probes)

1. **Brute-force** — 15 rapid POSTs to auth/login routes; no 429/403 → CRITICAL.
2. **Broken access control** — unauthenticated GETs to admin/users/orders/… routes; 200 JSON → CRITICAL.
3. **SQLi/NoSQLi leakage** — `?id=1'` / `?id[$ne]=null` payloads; 5xx or DB error signatures → HIGH.
4. **Headers & CORS** — missing CSP/X-Frame-Options → MEDIUM; wildcard CORS w/ credentials → MEDIUM; missing HSTS → LOW.

Findings (with exact payloads/status codes/snippets) go to Gemini for
score + attack-vector + vulnerable/patched code. On save, the key is burned
to `EXPIRED` (`usedAt` set) — reuse returns 403 forever.

## 120-technique attack suite

`server/src/attack-catalog.ts` lists all 120 vectors (injection, XSS/client,
auth/session, access/files, server/API/logic) with severity + CWE + mode;
`server/src/attacks.ts` runs them after the core tests. Modes: **52 active**
(live canary/differential probes — computed echo/template canaries, boolean
and timing differentials, traversal/LFI/RFI content checks, upload-extension
and XXE probes, SSRF-encoding/metadata checks, cache-poisoning persistence,
mass-assignment, GraphQL batching, 2FA manipulation, NoSQL/LDAP/CRLF, …),
**16 passive** (headers/cookies/JWT-surface/CORS-null checks over observed
responses), **52 manual-only** (need credentials, a browser, an OOB callback,
or are DoS/RCE-class — listed for coverage, never auto-fired). A finding
(`[#id]`, `attackId` in the report) appears **only when a probe confirms the
technique** with evidence; unconfirmed techniques land in `passedChecks`.
Full catalog: `GET /api/attacks/catalog`. Reports carry `attackCoverage`
{active, passive, manual, confirmed}.

## Layout

- `server/src/` — Express API, SQLite (`db.ts`), probe engine (`scanner.ts`), Gemini analyst (`ai.ts`)
- `sdk/debughunter-agent.ts` — `@debughunter/agent` middleware (`debugHunterMiddleware`, `attachDebugHunter`), route extraction from `app._router.stack`
- `demo-vulnerable-app/server.ts` — intentionally vulnerable target (no rate limit, no auth, leaky errors)
- `src/` — React frontend wired to the real API (dashboard polling, report from `GET /api/scans/:keyId/status`)

## Auth, isolation & payments

- **Accounts:** `POST /api/auth/register` (email + password ≥8, ToS acceptance
  required) and `POST /api/auth/login`; scrypt password hashes, HS256 bearer
  tokens (set `AUTH_SECRET` in production). Dashboard/report APIs require auth;
  every user sees only their own keys/reports (pre-auth legacy keys with
  `user_id NULL` remain visible to signed-in users during the transition).
  `DELETE /api/keys/:id` erases a key + its report (privacy).
- **Payments:** `POST /api/webhooks/payments` — HMAC-SHA256 signed
  (`x-webhook-signature: sha256=<hex>` of the raw body with
  `PAYMENTS_WEBHOOK_SECRET`), idempotent by event id. A completed payment
  mints READY keys for `userId`/`email`. Wire Lemon Squeezy/Paddle (global)
  or Payme/Click (UZ) merchant webhooks to this endpoint.
- **SDK modes:** `mode: "remote"` (default) — backend probes your public URL.
  `mode: "local"` — probes run inside the SDK on your machine (localhost
  apps) and only findings are sent to `POST /api/agent/local-results`.

## Beta checklist (before public launch)

- [ ] 5–10 developers run the SDK against their own Express/Nest/FastAPI/Django
      staging apps; record handshake failures and false positives.
- [ ] Verify Gemini patches actually compile/apply in each framework
      (rate-limit, auth middleware, parameterized queries, helmet).
- [ ] Self-audit: run a passive audit + deep scan against DebugHunter itself.
- [ ] Confirm key lifecycle edge cases: reuse after burn (403), concurrent
      handshake while SCANNING (403), delete key/report erasure.
- [ ] Publish `@debughunter/agent` to npm (see `sdk/README.md`); Python SDK
      for FastAPI/Django is still a roadmap item (PyPI).
- [ ] Set production secrets: `AUTH_SECRET`, `PAYMENTS_WEBHOOK_SECRET`,
      `GEMINI_API_KEY`; keep `DH_ALLOW_PRIVATE_TARGETS` unset/false.
- [ ] Load/cold-start test on Render free tier (sleep + ephemeral SQLite).

## Deploy on Render (single Web Service)

The backend serves the built frontend from `dist/` when present, so one
service hosts everything (API + UI on the same origin).

- **Language:** Node · **Branch:** `main` · **Root Directory:** *(empty)*
- **Build Command:** `npm install --include=dev && npm run build`
- **Start Command:** `npm run server`
- **Env vars:** `GEMINI_API_KEY` (required for Gemini patches),
  `GEMINI_MODEL=gemini-3.5-flash-lite`. Do **not** set `SERVER_PORT`
  (Render injects `PORT`) or `VITE_API_URL` (production is same-origin).
- Free tier: local SQLite lives on the ephemeral disk — data resets on
  redeploy and the service sleeps when idle. For permanent storage set
  `TURSO_DATABASE_URL` + `TURSO_AUTH_TOKEN` (free Turso/libSQL cloud DB —
  the same schema/queries run against it; no code change needed). Paid
  plans can alternatively attach a persistent disk and set `DH_DB_PATH`.

## Launch assets

- `marketing/LAUNCH_POST_UZ.md` — Telegram/LinkedIn (O‘zbek) tayyor matnlar
- `marketing/LAUNCH_POST_EN.md` — Product Hunt / Show HN / Reddit (English)
- `marketing/DEMO_VIDEO_SCRIPT.md` — 60s demo video ssenariysi; jonli oqim skrinshotlari `marketing/demo-screenshots/`
- `marketing/BETA_TESTER_PACK.md` — beta tester taklif matnlari (UZ/EN), 5 daqiqalik sinov qadamlari va fikr yig‘ish jadvali

## Verify

```bash
npm run build && npm run typecheck:server
curl localhost:4000/health
curl -X POST localhost:4000/api/keys/generate -H 'content-type: application/json' -d '{"projectName":"my-api"}'
curl -X POST localhost:4000/api/demo/run-scan -H 'content-type: application/json' -d '{"projectName":"demo"}'
curl localhost:4000/api/scans/<keyId>/status   # poll until report != null
```
