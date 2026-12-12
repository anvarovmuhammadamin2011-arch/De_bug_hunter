# @debughunter/agent

DebugHunter AI SDK middleware for Node.js / Express (Connect-compatible).
It maps your live routes, handshakes with the DebugHunter backend using a
**one-time API key**, and triggers a real security audit of your running app.
When the audit finishes, the key burns itself permanently.

Zero runtime dependencies. Works in plain JavaScript and TypeScript.

## Install

```bash
npm install @debughunter/agent
```

## Usage

```js
import express from "express";
import { debugHunterMiddleware } from "@debughunter/agent";

const app = express();
app.use(debugHunterMiddleware({
  apiKey: "dh_once_...",                    // one-time key from DebugHunter
  serverUrl: "https://de-bug-hunter.onrender.com", // your DebugHunter backend
}));
app.use(express.json());

app.listen(3000); // handshake fires automatically ~2s after first request
```

Deterministic boot-time handshake (no request needed):

```js
import { attachDebugHunter } from "@debughunter/agent";

attachDebugHunter(app, {
  apiKey: "dh_once_...",
  serverUrl: "https://de-bug-hunter.onrender.com",
  port: 3000,
});
app.listen(3000);
```

### Local Mode (app runs on localhost)

If your app is **not reachable from the internet** (e.g. `localhost:3000` in
development), the backend cannot probe it. Use `mode: "local"` — the SDK runs
the probes **on your machine** against your local app and sends only the
findings to the backend for AI analysis. Your `localhost` is never contacted
by our servers.

```js
app.use(debugHunterMiddleware({
  apiKey: "dh_once_...",
  serverUrl: "https://de-bug-hunter.onrender.com",
  mode: "local",
}));
```

Remote mode (default) is for apps deployed at a public/staging URL: the
backend probes `baseUrl` directly over the internet.

## Options

| Option | Default | Description |
|---|---|---|
| `apiKey` | — (required) | One-time key `dh_once_<24 hex>` from `POST /api/keys/generate` |
| `serverUrl` | `http://127.0.0.1:4000` | DebugHunter backend base URL |
| `baseUrl` | derived from socket | Public base URL of your app (set when behind a proxy with a different public address) |
| `port` | — | Port hint used to derive `baseUrl` |
| `mode` | `"remote"` | `"local"` = probes run in the SDK on this machine; findings are sent to the backend. `"remote"` = backend probes your public URL |
| `delayMs` | `2000` | Handshake delay after boot |
| `quiet` | `false` | Silence console logs |

## How it works

1. On boot the SDK extracts every registered route from `app._router.stack`
   (method, path, middleware names).
2. It sends `{ baseUrl, routes }` to `POST /api/agent/handshake` with the
   `x-debughunter-key` header. The backend locks the key to `SCANNING`.
3. The backend probes your live HTTP endpoints (rate limiting, unauthenticated
   access, injection error leakage, security headers) and Gemini writes
   copy-paste patches.
4. The report is saved and the key is **burned permanently** — reuse returns
   `403`.

No source code is uploaded. The SDK only sends the route table and your
app's base URL.

## Requirements

- Node.js ≥ 18
- Any Connect-compatible framework (Express works out of the box;
  Fastify via `@fastify/middie`, Next.js via a custom server)

## License

MIT
