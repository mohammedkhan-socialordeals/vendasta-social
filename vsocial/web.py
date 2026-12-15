"""Hosted version: the same page and rules, behind HTTPS (via a reverse proxy) and a shared-password login.

A shared password is weaker than individual accounts (nobody can prove who did what), so this adds:
slow password hashing, per-address lockout, short sessions, a name typed at sign-in that goes into the
audit log and approvals, CSRF protection, strict Host/Origin checks and a strict content policy.
"""

from __future__ import annotations

import base64
import getpass
import hashlib
import hmac
import json
import os
import secrets
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from .audit import Audit, private_dir
from .config import APPROVER_RE
from .ui import MAX_BODY, PAGE, App, dispatch_api
from .util import ConfigError

SESSION_IDLE = 2 * 3600
SESSION_MAX = 8 * 3600
MAX_FAILS = 5
LOCK_SECONDS = 15 * 60
_SCRYPT = dict(n=2 ** 15, r=8, p=1, maxmem=64 * 1024 * 1024, dklen=32)


# ---------------------------------------------------------------- passwords
def make_password_hash(password: str) -> str:
    if len(password) < 12:
        raise ConfigError("Use a password of at least 12 characters.")
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, **_SCRYPT)
    e = lambda b: base64.urlsafe_b64encode(b).decode().rstrip("=")  # noqa: E731
    return f"scrypt:{e(salt)}:{e(digest)}"


def verify_password(stored: str, password: str) -> bool:
    try:
        kind, salt_s, hash_s = stored.split(":")
        d = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))  # noqa: E731
        if kind != "scrypt":
            return False
        digest = hashlib.scrypt(password.encode()[:512], salt=d(salt_s), **_SCRYPT)
        return hmac.compare_digest(digest, d(hash_s))
    except Exception:
        return False


# ------------------------------------------------------- sessions and limits
class Sessions:
    def __init__(self, clock=time.time):
        self._clock, self._data, self._lock = clock, {}, threading.Lock()

    def create(self, name: str):
        sid, csrf, now = secrets.token_urlsafe(32), secrets.token_urlsafe(32), self._clock()
        with self._lock:
            self._data[sid] = {"name": name, "csrf": csrf, "start": now, "seen": now}
        return sid, csrf

    def get(self, sid: str | None):
        if not sid:
            return None
        now = self._clock()
        with self._lock:
            for k in [k for k, v in self._data.items() if now - v["start"] > SESSION_MAX or now - v["seen"] > SESSION_IDLE]:
                del self._data[k]
            s = self._data.get(sid)
            if s:
                s["seen"] = now
            return dict(s) if s else None

    def destroy(self, sid: str | None):
        with self._lock:
            self._data.pop(sid or "", None)


class LoginLimiter:
    def __init__(self, clock=time.time):
        self._clock, self._fails, self._lock = clock, {}, threading.Lock()

    def blocked_for(self, ip: str) -> int:
        with self._lock:
            until = self._fails.get(ip, (0, 0))[1]
        return max(0, int(until - self._clock()))

    def fail(self, ip: str) -> None:
        with self._lock:
            count, until = self._fails.get(ip, (0, 0))
            if until and until <= self._clock():
                count = 0
            count += 1
            self._fails[ip] = (count, self._clock() + LOCK_SECONDS if count >= MAX_FAILS else 0)

    def reset(self, ip: str) -> None:
        with self._lock:
            self._fails.pop(ip, None)


# --------------------------------------------------------------------- pages
LOGIN_PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow, noarchive"><meta name="referrer" content="no-referrer">
<title>Sign in</title>
<style nonce="__NONCE__">body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f6f7f9;font:15px/1.5 system-ui,sans-serif;color:#1c2333}
form{background:#fff;border:1px solid #e1e5ec;border-radius:12px;padding:28px;width:min(92vw,380px)}
h1{font-size:18px;margin:0 0 4px}p{margin:0 0 12px;color:#5d6678;font-size:14px}label{display:block;font-weight:600;font-size:13px;margin:12px 0 4px}
input{width:100%;padding:10px 12px;border:1px solid #e1e5ec;border-radius:8px;font:inherit;box-sizing:border-box}
button{margin-top:16px;width:100%;background:#3b4fd8;color:#fff;border:0;border-radius:8px;padding:10px;font:inherit;font-weight:600;cursor:pointer}
button:disabled{opacity:.5}#e{color:#b42318;font-size:14px;min-height:20px;margin-top:10px}</style></head>
<body><form id="f"><h1>Social Posting</h1><p>Private. Enter your name and the team password.</p>
<label for="n">Your name</label><input id="n" autocomplete="name" required>
<label for="p">Password</label><input type="password" id="p" autocomplete="current-password" required>
<button id="b" type="submit">Sign in</button><div id="e" role="alert"></div></form>
<script nonce="__NONCE__">
document.getElementById("f").addEventListener("submit",async ev=>{
  ev.preventDefault();const b=document.getElementById("b"),e=document.getElementById("e");b.disabled=true;e.textContent="";
  try{const r=await fetch("/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({name:document.getElementById("n").value,password:document.getElementById("p").value})});
    const j=await r.json().catch(()=>({}));if(r.ok){location.reload();return;}e.textContent=j.error||"Could not sign in.";}
  catch(x){e.textContent="Could not reach the server.";}b.disabled=false;});
</script></body></html>
"""


class WebConfig:
    def __init__(self, public_url: str, password_hash: str, trust_proxy: bool = False):
        u = urlsplit(public_url)
        local = (u.hostname or "") in ("127.0.0.1", "localhost")
        if u.scheme != "https" and not local:
            raise ConfigError("VSOCIAL_PUBLIC_URL must start with https:// (logins must never cross plain HTTP).")
        if not u.hostname or u.path not in ("", "/"):
            raise ConfigError("VSOCIAL_PUBLIC_URL must look like https://posting.example.com")
        if not password_hash.startswith("scrypt:"):
            raise ConfigError("VSOCIAL_PASSWORD_HASH is missing or invalid. Make one with: python -m vsocial hash-password")
        self.origin = f"{u.scheme}://{u.netloc}".lower()
        self.host = u.netloc.lower()
        self.secure = u.scheme == "https"
        self.password_hash, self.trust_proxy = password_hash, trust_proxy


def make_web_handler(app: App, cfg: WebConfig, sessions: Sessions, limiter: LoginLimiter, lock: threading.Lock,
                     sleep=time.sleep):
    class Handler(BaseHTTPRequestHandler):
        server_version = "vsocial"
        sys_version = ""
        timeout = 30

        def log_message(self, *a):
            pass

        # -- helpers
        def _send(self, code, body: bytes, ctype="application/json", extra=None):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            for k, v in {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
                         "Cross-Origin-Resource-Policy": "same-origin", "X-Robots-Tag": "noindex, nofollow, noarchive",
                         "Strict-Transport-Security": "max-age=31536000", "X-Frame-Options": "DENY"}.items():
                self.send_header(k, v)
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code, obj, extra=None):
            self._send(code, json.dumps(obj).encode(), extra=extra)

        def _host_ok(self):
            return (self.headers.get("Host") or "").lower() == cfg.host

        def _ip(self):
            if cfg.trust_proxy:
                xff = (self.headers.get("X-Forwarded-For") or "").split(",")
                if xff and xff[-1].strip():
                    return xff[-1].strip()
            return self.client_address[0]

        def _cookie(self):
            for part in (self.headers.get("Cookie") or "").split(";"):
                k, _, v = part.strip().partition("=")
                if k == "vs_session":
                    return v
            return None

        def _page(self, html: str, csrf: str = ""):
            nonce = secrets.token_urlsafe(16)
            html = html.replace("__NONCE__", nonce).replace("__TOKEN__", csrf)
            csp = (f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self'; "
                   "img-src https:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
            self._send(200, html.encode(), "text/html; charset=utf-8", {"Content-Security-Policy": csp})

        def _body(self):
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = -1
            if not 0 <= length <= MAX_BODY:
                return None, 413
            try:
                data = json.loads(self.rfile.read(length) or b"{}")
                return (data, 200) if isinstance(data, dict) else (None, 400)
            except ValueError:
                return None, 400

        # -- routes
        def do_GET(self):
            path = urlsplit(self.path).path
            if path == "/healthz":
                return self._send(200, b"ok", "text/plain")
            if path == "/robots.txt":
                return self._send(200, b"User-agent: *\nDisallow: /\n", "text/plain")
            if not self._host_ok():
                return self._send(403, b"Forbidden", "text/plain")
            if path != "/":
                return self._send(404, b"Not found", "text/plain")
            s = sessions.get(self._cookie())
            if s:
                return self._page(PAGE.read_text(encoding="utf-8"), s["csrf"])
            self._page(LOGIN_PAGE)

        def do_POST(self):
            if not self._host_ok() or (self.headers.get("Origin") or "").lower() != cfg.origin:
                return self._json(403, {"error": "Forbidden"})
            if (self.headers.get("Content-Type") or "").split(";")[0].strip() != "application/json":
                return self._json(415, {"error": "JSON only."})
            route = urlsplit(self.path).path
            data, code = self._body()
            if data is None:
                return self._json(code, {"error": "Bad request."})
            if route == "/login":
                return self._login(data)
            s = sessions.get(self._cookie())
            if not s:
                return self._json(401, {"error": "Please sign in again."})
            if not hmac.compare_digest((self.headers.get("X-VS-Token") or "").encode(), s["csrf"].encode()):
                return self._json(403, {"error": "Forbidden"})
            if route == "/logout":
                sessions.destroy(self._cookie())
                return self._json(200, {"ok": True}, {"Set-Cookie": self._cookie_header("", 0)})
            name = route[5:] if route.startswith("/api/") else None
            if not name or name not in App.ROUTES:
                return self._json(404, {"error": "Not found."})
            with lock:  # one operation at a time: keeps schedule locks and the image counter consistent
                app.audit.actor = s["name"]
                status, obj = dispatch_api(app, name, data)
            if name == "status" and status == 200:
                obj["user"] = s["name"]
            self._json(status, obj)

        def _cookie_header(self, value, max_age):
            flags = "HttpOnly; SameSite=Strict; Path=/" + ("; Secure" if cfg.secure else "")
            return f"vs_session={value}; Max-Age={max_age}; {flags}"

        def _login(self, data):
            ip = self._ip()
            wait = limiter.blocked_for(ip)
            if wait:
                return self._json(429, {"error": f"Too many wrong passwords. Try again in {wait // 60 + 1} minutes."},
                                  {"Retry-After": str(wait)})
            name, password = data.get("name"), data.get("password")
            if not isinstance(name, str) or not APPROVER_RE.match(name.strip()):
                return self._json(400, {"error": "Enter your name (letters, spaces and . ' - only)."})
            if not isinstance(password, str) or not verify_password(cfg.password_hash, password):
                limiter.fail(ip)
                sleep(1.0)
                with lock:
                    app.audit.log(operation="login-failed", ip=ip)
                return self._json(401, {"error": "Wrong password."})
            limiter.reset(ip)
            sid, _ = sessions.create(name.strip())
            with lock:
                app.audit.actor = name.strip()
                app.audit.log(operation="login", ip=ip)
            self._json(200, {"ok": True}, {"Set-Cookie": self._cookie_header(sid, SESSION_MAX)})

        def do_OPTIONS(self):
            self._send(405, b"", "text/plain")

    return Handler


def make_web_server(app: App, cfg: WebConfig, host: str = "0.0.0.0", port: int = 8765, sessions=None, limiter=None,
                    sleep=time.sleep) -> ThreadingHTTPServer:  # nosec B104 (container port; only the proxy can reach it)
    handler = make_web_handler(app, cfg, sessions or Sessions(), limiter or LoginLimiter(), threading.Lock(), sleep)
    server = ThreadingHTTPServer((host, port), handler)
    server.daemon_threads = True
    return server


def serve_web() -> None:
    env = os.environ
    cfg = WebConfig(env.get("VSOCIAL_PUBLIC_URL", ""), env.get("VSOCIAL_PASSWORD_HASH", ""),
                    env.get("VSOCIAL_TRUST_PROXY") == "1")
    data = Path(env.get("VSOCIAL_DATA_DIR", "/data"))
    clients = data / "clients"
    clients.mkdir(parents=True, exist_ok=True)
    app = App(clients_dir=clients, audit=Audit(data / "logs"), key_path=private_dir(data / "key") / "social-posting-sord.json",
              env={}, state_dir=private_dir(data / "state"), kill_switch=data / "DISABLED", hosted=True)
    server = make_web_server(app, cfg, "0.0.0.0", int(env.get("VSOCIAL_PORT", "8765")))  # nosec B104
    print(f"Social posting is running for {cfg.origin}", flush=True)
    try:
        server.serve_forever()
    finally:
        server.server_close()


def hash_password_cli() -> int:
    pw = getpass.getpass("Choose the team password (12+ characters): ")
    if pw != getpass.getpass("Type it again: "):
        print("They did not match.", file=sys.stderr)
        return 2
    print("\nPut this line in your .env file (it is safe to store; it is not the password):\n")
    print("VSOCIAL_PASSWORD_HASH=" + make_password_hash(pw))
    return 0
