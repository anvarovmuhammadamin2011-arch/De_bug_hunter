"""DebugHunter AI SDK middleware for Python (ASGI + WSGI).

FastAPI / Starlette (ASGI):
    from debughunter_agent import DebugHunterMiddleware
    app.add_middleware(DebugHunterMiddleware, api_key="dh_once_...",
                       server_url="https://de-bug-hunter.onrender.com")

Django (WSGI middleware setting):
    MIDDLEWARE = ["debughunter_agent.DebugHunterWSGIMiddleware", ...]
    DEBUGHUNTER = {"api_key": "dh_once_...", "server_url": "...", "mode": "local"}

Flask (WSGI):
    app.wsgi_app = DebugHunterWSGIMiddleware(app.wsgi_app, api_key="dh_once_...")

Modes:
  remote — backend probes your public/staging URL directly.
  local  — probes run in this process against localhost; only findings are
           sent to the backend (for apps not reachable from the internet).
"""
import json
import threading
import urllib.error
import urllib.request


def _post_json(url, payload, api_key):
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url, data=data, method="POST",
        headers={"content-type": "application/json", "x-debughunter-key": api_key},
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        return resp.status, resp.read().decode("utf-8", "replace")


class _Base:
    def __init__(self, app, api_key, server_url="http://127.0.0.1:4000", mode="remote",
                 base_url=None, delay=2.0, quiet=False, routes=None):
        self.app = app
        self.api_key = api_key
        self.server_url = (server_url or "http://127.0.0.1:4000").rstrip("/")
        self.mode = mode
        self.base_url = base_url
        self.delay = delay
        self.quiet = quiet
        self._explicit_routes = routes
        self._scheduled = False
        self._captured_base_url = None

    def _log(self, *args):
        if not self.quiet:
            print("[debughunter]", *args)

    def _collect_routes(self):
        out, seen = [], set()

        def add(method, path):
            key = (method, path)
            if path and key not in seen:
                seen.add(key)
                out.append({"method": method, "path": path, "middlewares": []})

        if self._explicit_routes:
            for r in self._explicit_routes:
                add(str(r.get("method", "GET")).upper(), str(r.get("path", "/")))
            return out

        candidates = []
        for holder in (self.app, getattr(self.app, "router", None)):
            if holder is not None:
                candidates += list(getattr(holder, "routes", []) or [])
        for r in candidates:
            path = getattr(r, "path", None) or getattr(r, "path_format", None)
            if not path:
                continue
            methods = getattr(r, "methods", None) or {"GET"}
            for m in methods:
                if m not in ("HEAD", "OPTIONS"):
                    add(m.upper(), path)

        if not out:
            # Django fallback: walk the URL resolver if available.
            try:
                from django.urls import get_resolver

                def walk(patterns, prefix=""):
                    for p in patterns:
                        route = prefix + str(getattr(p, "pattern", ""))
                        if hasattr(p, "url_patterns"):
                            walk(p.url_patterns, route)
                        elif route:
                            add("GET", "/" + route.strip("^$").replace("^", "").replace("$", ""))
                walk(get_resolver().url_patterns)
            except Exception:
                pass
        return out

    def _resolve_base_url(self):
        return self.base_url or self._captured_base_url

    def _run(self):
        base_url = self._resolve_base_url()
        if not base_url:
            self._log("could not determine base URL — pass base_url= explicitly")
            return
        routes = self._collect_routes()
        try:
            if self.mode == "local":
                from .local_scanner import run_local_scan

                self._log(f"local mode: probing {base_url} on this machine ({len(routes)} routes)…")
                result = run_local_scan(base_url, routes)
                for line in result["logs"]:
                    self._log(line)
                status, _ = _post_json(
                    f"{self.server_url}/api/agent/local-results",
                    {"baseUrl": base_url, "routes": routes, **result},
                    self.api_key,
                )
                self._log(f"local results accepted ({status}) · {len(result['findings'])} finding(s) sent for AI analysis")
            else:
                status, _ = _post_json(
                    f"{self.server_url}/api/agent/handshake",
                    {"baseUrl": base_url, "routes": routes, "headersConfig": {}},
                    self.api_key,
                )
                self._log(f"handshake accepted ({status}) · {len(routes)} routes sent · watch the dashboard")
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", "replace") if e.fp else ""
            self._log(f"handshake rejected ({e.code}): {body[:200]} — scan NOT started. Generate a fresh one-time key.")
        except Exception as e:  # noqa: BLE001 — SDK must never crash the host app
            self._log("error:", e)

    def _schedule(self):
        if self._scheduled:
            return
        self._scheduled = True
        timer = threading.Timer(self.delay, self._run)
        timer.daemon = True
        timer.start()


class DebugHunterMiddleware(_Base):
    """ASGI middleware for FastAPI / Starlette."""

    async def __call__(self, scope, receive, send):
        if scope.get("type") == "http" and not self._scheduled:
            server = scope.get("server") or ("127.0.0.1", 80)
            if not self.base_url:
                scheme = scope.get("scheme", "http")
                self._captured_base_url = f"{scheme}://{server[0]}:{server[1]}"
            self._schedule()
        return await self.app(scope, receive, send)


class DebugHunterWSGIMiddleware(_Base):
    """WSGI middleware for Django / Flask."""

    def __init__(self, app, *args, **kwargs):
        super().__init__(app, *args, **kwargs)
        # Django settings dict convenience: DEBUGHUNTER = {...} in settings.py
        try:
            from django.conf import settings

            cfg = getattr(settings, "DEBUGHUNTER", None) or {}
            if not isinstance(cfg, dict):
                cfg = {}
        except Exception:
            cfg = {}
        if cfg:
            self.api_key = cfg.get("api_key", self.api_key)
            self.server_url = str(cfg.get("server_url", self.server_url)).rstrip("/")
            self.mode = cfg.get("mode", self.mode)
            self.base_url = cfg.get("base_url", self.base_url)

    def __call__(self, environ, start_response):
        if not self._scheduled:
            if not self.base_url:
                scheme = environ.get("wsgi.url_scheme", "http")
                host = environ.get("HTTP_HOST") or f"{environ.get('SERVER_NAME', '127.0.0.1')}:{environ.get('SERVER_PORT', '80')}"
                self._captured_base_url = f"{scheme}://{host}"
            self._schedule()
        return self.app(environ, start_response)


class DjangoDebugHunterMiddleware(DebugHunterWSGIMiddleware):
    """Django middleware (new-style factory).

    Settings (settings.py):
        MIDDLEWARE = ["debughunter_agent.DjangoDebugHunterMiddleware", ...]
        DEBUGHUNTER_API_KEY = "dh_once_..."
        DEBUGHUNTER_MODE = "local"        # or "remote"
        DEBUGHUNTER_SERVER_URL = "https://de-bug-hunter.onrender.com"  # optional
    """

    def __init__(self, get_response, api_key=None, server_url=None, mode=None, base_url=None, delay=2.0, quiet=False):
        cfg = {}
        try:
            from django.conf import settings

            cfg = getattr(settings, "DEBUGHUNTER", None) or {}
            if not isinstance(cfg, dict):
                cfg = {}
            api_key = api_key or cfg.get("api_key") or getattr(settings, "DEBUGHUNTER_API_KEY", None)
            server_url = server_url or cfg.get("server_url") or getattr(settings, "DEBUGHUNTER_SERVER_URL", "http://127.0.0.1:4000")
            mode = mode or cfg.get("mode") or getattr(settings, "DEBUGHUNTER_MODE", "remote")
            base_url = base_url or cfg.get("base_url")
            delay = cfg.get("delay", delay) if delay == 2.0 else delay
        except Exception:
            pass
        if not api_key:
            raise ValueError("DebugHunter: set DEBUGHUNTER_API_KEY in Django settings (or pass api_key=...)")
        super().__init__(
            get_response,
            api_key=api_key,
            server_url=server_url or "http://127.0.0.1:4000",
            mode=mode or "remote",
            base_url=base_url,
            delay=delay,
            quiet=quiet,
        )
