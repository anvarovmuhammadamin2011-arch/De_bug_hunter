"""Local Mode probe engine — runs inside the customer's Python app process.

Mirrors the core Node SDK checks: rate-limit brute force, unauthenticated
access, SQLi/NoSQLi error leakage, reflected XSS, security headers.
Only findings (evidence snippets) leave the machine — the DebugHunter
server never contacts the customer's localhost in this mode.
"""
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

AUTH_RE = re.compile(r"login|auth|signin|otp|password|reset|token", re.I)
SENSITIVE_RE = re.compile(r"admin|users|orders|delete|export|config|dashboard|stats", re.I)
DB_ERROR_RE = re.compile(r"sql syntax|prisma|mongoser|unterminated quoted string|you have an error in your sql|sqlite|syntax error|traceback", re.I)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def _probe(url, method="GET", headers=None, data=None):
    req = urllib.request.Request(url, method=method, headers=headers or {}, data=data)
    try:
        with _opener.open(req, timeout=4) as resp:
            return resp.status, resp.read().decode("utf-8", "replace"), dict(resp.headers.items())
    except urllib.error.HTTPError as e:
        try:
            body = e.read().decode("utf-8", "replace")
        except Exception:
            body = ""
        return e.code, body, dict(e.headers.items()) if e.headers else {}
    except Exception:
        return None


def _fill(path, value="1"):
    path = re.sub(r"\{[^}]+\}", value, path)
    path = re.sub(r":[A-Za-z_][\w-]*", value, path)
    return path.replace("*", value)


def _snippet(text, n=300):
    s = re.sub(r"\s+", " ", text or "").strip()
    return s[:n] + "…" if len(s) > n else s


def run_local_scan(base_url, routes):
    base = base_url.rstrip("/")
    findings, passed, logs = [], [], []
    checks = 0
    seen = set()

    def add(f):
        k = f"{f['type']}:{f['method']} {f['endpoint']}"
        if k not in seen:
            seen.add(k)
            findings.append(f)

    root = _probe(base + "/")
    if root is None:
        raise RuntimeError(f"Local target unreachable at {base}")
    log = logs.append
    log(f"local probes against {base} ({len(routes)} routes)")

    # 1) Rate limiting
    for route in [r for r in routes if AUTH_RE.search(r["path"])][:3]:
        path = _fill(route["path"])
        body = json.dumps({"email": "test@probe.local", "username": "test@probe.local", "password": "wrong_password_probe", "otp": "000000"}).encode()

        def attempt(_i):
            return _probe(f"{base}{path}", "POST", {"content-type": "application/json"}, body)

        with ThreadPoolExecutor(max_workers=15) as ex:
            attempts = list(ex.map(attempt, range(15)))
        checks += 1
        statuses = [(a[0] if a else 0) for a in attempts]
        locked = sum(1 for s in statuses if s in (429, 403))
        processed = sum(1 for s in statuses if s in (401, 400, 200))
        if any(a and a[0] != 404 for a in attempts) and locked == 0 and processed >= 10:
            add({"ref": f"local-rate-{len(findings)}", "type": "rate-limit", "severity": "CRITICAL",
                 "title": f"Missing Rate Limiting / Brute-Force Protection on {path}", "method": "POST", "endpoint": path,
                 "evidence": {"payload": f'15× POST {path} {{"email":"test@probe.local","password":"wrong_password_probe"}}', "requests": 15,
                              "statusCodes": statuses, "responseSnippet": _snippet(next((a[1] for a in attempts if a), "")),
                              "detail": "0 of 15 attempts returned 429/403 (local SDK probe)."},
                 "middlewares": route.get("middlewares", [])})
            log(f"CRITICAL rate-limit missing on {path}")
        elif any(a and a[0] != 404 for a in attempts):
            passed.append(f"POST {path} throttled brute-force attempts ({locked}× 429/403 of 15)")

    # 2) Unauthenticated access
    for route in [r for r in routes if SENSITIVE_RE.search(r["path"])][:8]:
        path = _fill(route["path"])
        res = _probe(f"{base}{path}", "GET", {"accept": "application/json"})
        checks += 1
        if res is None or res[0] == 404:
            continue
        status, text, _ = res
        trimmed = text.strip()
        if status == 200 and (trimmed.startswith("{") or trimmed.startswith("[")):
            add({"ref": f"local-ac-{len(findings)}", "type": "broken-access", "severity": "CRITICAL",
                 "title": f"Broken Access Control (Unauthenticated Access) on {path}", "method": "GET", "endpoint": path,
                 "evidence": {"payload": f"GET {path} (no Authorization header)", "requests": 1, "statusCodes": [200],
                              "responseSnippet": _snippet(text), "detail": "Local SDK probe: endpoint returned JSON data unauthenticated."},
                 "middlewares": route.get("middlewares", [])})
            log(f"CRITICAL unauthenticated access on {path}")
        elif status in (401, 403):
            passed.append(f"GET {path} correctly rejects unauthenticated requests ({status})")

    # 3) SQLi/NoSQLi error leakage
    for route in [r for r in routes if re.search(r"[:{]", r["path"]) or r["method"] == "GET"][:8]:
        clean = _fill(route["path"], "1")
        candidates = []
        if re.search(r"[:{]", route["path"]):
            candidates.append(_fill(route["path"], "1'"))
        candidates += [f"{clean}?id=1'", f"{clean}?id%5B%24ne%5D=null", f"{clean}?q=1'", f"{clean}?cat=1'"]
        hit = None
        for cand in candidates:
            res = _probe(f"{base}{cand}")
            checks += 1
            if res is None or res[0] == 404:
                continue
            if res[0] >= 500 or DB_ERROR_RE.search(res[1]):
                hit = (cand, res)
                break
        if hit:
            add({"ref": f"local-sqli-{len(findings)}", "type": "sqli", "severity": "HIGH",
                 "title": f"Potential SQL/NoSQL Injection & Stack Trace Exposure on {clean}", "method": "GET", "endpoint": clean,
                 "evidence": {"payload": f"GET {hit[0]}", "requests": len(candidates), "statusCodes": [hit[1][0]],
                              "responseSnippet": _snippet(hit[1][1]), "detail": "Local SDK probe: error-inducing payload produced 5xx / DB error signature."},
                 "middlewares": route.get("middlewares", [])})
            log(f"HIGH injection error leakage on {clean}")
        else:
            passed.append(f"GET {clean} handles quote/NoSQL payloads without error leakage")

    # 4) Reflected XSS
    payload_xss = "<svg onload=alert(1337)>"
    for route in [r for r in routes if r["method"] == "GET"][:6]:
        clean = _fill(route["path"], "1")
        hit = None
        for param in ("q", "search", "query", "name", "test"):
            url = f"{base}{clean}?{param}={urllib.parse.quote(payload_xss)}"
            res = _probe(url)
            checks += 1
            if res and res[0] != 404 and payload_xss in res[1]:
                hit = (param, res)
                break
        if hit:
            add({"ref": f"local-xss-{len(findings)}", "type": "xss", "severity": "HIGH",
                 "title": f"Reflected Cross-Site Scripting (XSS) on {clean}", "method": "GET", "endpoint": clean,
                 "evidence": {"payload": f"GET {clean}?{hit[0]}={payload_xss}", "requests": 5, "statusCodes": [hit[1][0]],
                              "responseSnippet": _snippet(hit[1][1]), "detail": "Payload reflected verbatim (local SDK probe)."},
                 "middlewares": route.get("middlewares", [])})
            log(f"HIGH reflected XSS on {clean}")

    # 5) Security headers
    checks += 2
    headers = {k.lower(): v for k, v in root[2].items()}
    missing = [n for n, key in (("Content-Security-Policy", "content-security-policy"), ("X-Frame-Options", "x-frame-options")) if key not in headers]
    if missing:
        add({"ref": f"local-hdr-{len(findings)}", "type": "headers", "severity": "MEDIUM",
             "title": f"Missing Security Headers ({', '.join(missing)})", "method": "GET", "endpoint": "/",
             "evidence": {"payload": f"GET {base}/ (local SDK probe)", "statusCodes": [root[0]], "detail": f"Missing: {', '.join(missing)}."},
             "middlewares": []})
    else:
        passed.append("Content-Security-Policy and X-Frame-Options present")
    if "strict-transport-security" not in headers:
        add({"ref": f"local-hsts-{len(findings)}", "type": "hsts", "severity": "LOW",
             "title": "Missing Strict-Transport-Security (HSTS)", "method": "GET", "endpoint": "/",
             "evidence": {"statusCodes": [root[0]], "detail": "HSTS header absent (local SDK probe)."}, "middlewares": []})

    return {"findings": findings, "passedChecks": passed, "checksRun": checks, "logs": logs}
