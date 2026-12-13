# debughunter-agent (Python)

DebugHunter AI SDK for Python — FastAPI/Starlette (ASGI) and Django/Flask (WSGI).
Maps your routes, handshakes with a one-time key, and triggers a real AI
security audit. When the audit finishes, the key burns itself.

## Install

```bash
pip install debughunter-agent
```

## FastAPI / Starlette

```python
from fastapi import FastAPI
from debughunter_agent import DebugHunterMiddleware

app = FastAPI()

app.add_middleware(
    DebugHunterMiddleware,
    api_key="dh_once_...",                              # one-time key from DebugHunter
    server_url="https://de-bug-hunter.onrender.com",   # DebugHunter backend
    mode="local",  # "local": probes run here (localhost apps) · "remote": backend probes your public URL
)

@app.get("/api/users")
async def users(): ...
```

## Django

```python
# settings.py
MIDDLEWARE = [
    "debughunter_agent.DjangoDebugHunterMiddleware",
    # ... your other middleware ...
]

DEBUGHUNTER_API_KEY = "dh_once_..."
DEBUGHUNTER_MODE = "local"  # or "remote"
DEBUGHUNTER_SERVER_URL = "https://de-bug-hunter.onrender.com"  # optional

# — or a single dict —
DEBUGHUNTER = {
    "api_key": "dh_once_...",
    "server_url": "https://de-bug-hunter.onrender.com",
    "mode": "local",
}
```

## Flask

```python
from debughunter_agent import DebugHunterWSGIMiddleware
app.wsgi_app = DebugHunterWSGIMiddleware(app.wsgi_app, api_key="dh_once_...", mode="local")
```

## How it works

1. ~2s after the first request the SDK collects your routes
   (FastAPI/Starlette `app.routes`, or Django's URL resolver) and handshakes.
2. **Remote mode:** the backend probes your public URL.
   **Local mode:** the SDK itself probes `localhost` (rate-limit, unauthenticated
   access, SQLi error leakage, XSS reflection, security headers) and sends
   only the findings.
3. The backend runs Gemini analysis, saves the report, and **burns the key**.
   Reuse returns `403`.

No source code is uploaded. Requires Python ≥ 3.9. Zero dependencies.

## Publishing to PyPI (maintainers)

```bash
pip install build twine
python -m build
twine upload dist/*
```

