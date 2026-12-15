"""Local web page for setup and posting. Runs ONLY on 127.0.0.1 on the machine that holds the key.

Why local: a hosted page cannot safely hold the service-account key, and Vendasta's API cannot be called
from a browser tab. This server wraps the same hardened Service the command line uses, so every rule
(allowlist, dry-run, approved_by, 15-minute lead, no schedule retries, confirmation) still applies.
"""

from __future__ import annotations

import hmac
import json
import os
import secrets
import sys
import traceback
import webbrowser
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from . import __version__
from .api import Service, find_services
from .audit import Audit
from .auth import DEFAULT_KEY_PATH, Credentials, TokenProvider, load_credentials
from .config import CAPS, DEFAULT_CLIENTS_DIR, check_name, clean_profile, init_client, load_client, load_post, load_profile
from .transport import Transport
from .util import REPO_ROOT, ApiError, ConfigError, PolicyError, SecurityError, VSocialError, is_inside, sanitize

MAX_BATCH = 62  # about a month at two posts a day

MAX_BODY = 64 * 1024
PAGE = Path(__file__).with_name("ui_page.html")


class App:
    def __init__(self, clients_dir=DEFAULT_CLIENTS_DIR, transport=None, audit=None, key_path=DEFAULT_KEY_PATH,
                 env=None, state_dir=None, clock=None, kill_switch=None, hosted=False):
        self.clients_dir = Path(clients_dir)
        self.transport = transport or Transport()
        self.audit = audit or Audit()
        self.key_path = Path(key_path)
        self.env = os.environ if env is None else env
        self.state_dir = state_dir
        self.clock = clock
        self.token = secrets.token_urlsafe(32)
        self.auth_cache = None
        self.kill_switch = Path(kill_switch) if kill_switch else None
        self.hosted = hosted

    # ---------------------------------------------------------------- helpers
    def _creds(self):
        return load_credentials(self.env, default_path=self.key_path)

    def _svc(self, dry_run: bool, typed: str | None = None, confirm=None):
        out: list = []
        kw = {"clock": self.clock} if self.clock else {}
        if self.kill_switch is not None:
            kw["kill_switch"] = self.kill_switch
        svc = Service(transport=self.transport,
                      auth_factory=lambda: TokenProvider(self._creds(), self.transport, **kw),
                      audit=self.audit, clients_dir=self.clients_dir, dry_run=dry_run,
                      confirm=confirm or (lambda lines, expected: typed is not None and typed == expected),
                      out=out.append, state_dir=self.state_dir, **kw)
        return svc, out

    def _client(self, d):
        return load_client(str(d.get("client", "")), self.clients_dir)

    @staticmethod
    def _str(d, key, limit=5000):
        v = d.get(key, "")
        if not isinstance(v, str) or len(v) > limit:
            raise ConfigError(f"'{key}' is missing or too long.")
        return v

    # -------------------------------------------------------------------- api
    def api_status(self, d):
        try:
            c = self._creds()
            key = {"configured": True, "kid": c.kid[:8], "alg": c.alg,
                   "source": "environment" if (self.env.get("VENDASTA_KEY_FILE") or self.env.get("VENDASTA_KEY_JSON")) else "saved file"}
        except VSocialError as exc:
            key = {"configured": False, "problem": str(exc)}
        clients = []
        if self.clients_dir.is_dir():
            for p in sorted(self.clients_dir.iterdir()):
                if p.name.startswith("_") or not (p / "client.json").is_file():
                    continue
                try:
                    c = load_client(p.name, self.clients_dir)
                    clients.append({"slug": c.slug, "name": c.display_name, "account": c.account_group_id,
                                    "enabled": c.enabled})
                except VSocialError as exc:
                    clients.append({"slug": p.name, "name": p.name, "error": str(exc)})
        kill = os.environ.get("VSOCIAL_DISABLE") == "1" or (self.kill_switch or REPO_ROOT / "DISABLED").exists()
        return {"version": __version__, "key": key, "clients": clients, "caps": list(CAPS), "kill_switch": kill, "hosted": self.hosted}

    def api_key(self, d):
        raw = self._str(d, "json", 20000)
        try:
            data = json.loads(raw)
        except ValueError:
            raise ConfigError("That is not a valid key file (JSON).") from None
        if not isinstance(data, dict):
            raise ConfigError("That is not a valid key file.")
        Credentials(data)  # full validation: fields, algorithm, Vendasta token host, parseable private key
        path = self.key_path
        if is_inside(path, REPO_ROOT):
            raise SecurityError("Key location is inside the code repo. Refusing.")
        if path.exists() and d.get("replace") is not True:
            raise PolicyError("A key is already saved. Tick 'replace the saved key' to overwrite it.")
        private_dir_path = path.parent
        private_dir_path.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(private_dir_path, 0o700)
        except OSError:
            pass
        tmp = path.with_name(path.name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(data))
        os.replace(tmp, path)
        os.chmod(path, 0o600)
        self.audit.log(operation="key-saved", note="key file saved by the local page; contents not logged")
        return self.api_status({})

    def api_client_create(self, d):
        folder = init_client(self._str(d, "slug", 49), self._str(d, "account_group_id", 30),
                             self._str(d, "name", 80) or "Client", self.clients_dir)
        self.audit.log(operation="client-created", client=folder.name)
        return self.api_status({})

    def api_read(self, d):
        client, what = self._client(d), d.get("what")
        svc, out = self._svc(False)
        fns = {"channels": lambda: svc.list_services(client), "drafts": lambda: svc.list_drafts(client, 20),
               "posts": lambda: svc.list_posts(client, 20), "files": lambda: svc.list_files(client)}
        if what == "whoami":
            return {"result": svc.whoami(client)}
        if what not in fns:
            raise ConfigError("Unknown read.")
        data = fns[what]()
        res = {"result": sanitize(data)}
        if what == "channels":
            res["channels"] = [{"ssid": str(s.get("ssid")), "type": str(s.get("serviceType", "")),
                                "name": str(s.get("name", ""))} for s in find_services(data)]
        return res

    def _save_post_files(self, client, name, text, channels, media):
        name = check_name(name)
        posts = client.path / "posts"
        if (posts / f"{name}.receipt.json").exists() or (posts / f"{name}.scheduling.lock").exists():
            raise PolicyError("That post was already sent for scheduling. Use a new name.")
        if not isinstance(channels, list) or not isinstance(media, list):
            raise ConfigError("channels and media_urls must be lists.")
        target = posts / f"{name}.json"
        previous = target.read_text(encoding="utf-8") if target.exists() else None
        target.write_text(json.dumps({"text": text, "channels": channels, "media_urls": media}, indent=2),
                          encoding="utf-8")
        try:
            return load_post(client, name)  # validates everything
        except VSocialError:
            if previous is None:
                target.unlink(missing_ok=True)
            else:
                target.write_text(previous, encoding="utf-8")
            raise

    def api_post_save(self, d):
        client, name = self._client(d), check_name(self._str(d, "name", 61))
        post = self._save_post_files(client, name, self._str(d, "text"), d.get("channels"), d.get("media_urls", []))
        return {"saved": name, "sha256": post.sha256[:16]}

    def api_batch(self, d):
        """Several posts at once: each is saved, then drafted or scheduled one at a time. One typed confirmation."""
        client = self._client(d)
        posts_in = d.get("posts")
        if not isinstance(posts_in, list) or not 1 <= len(posts_in) <= MAX_BATCH:
            raise ConfigError(f"Add between 1 and {MAX_BATCH} posts.")
        batch_id = check_name(self._str(d, "batch_id", 40))
        approver = d.get("approved_by", "")
        live = d.get("live") is True
        items = []
        for i, p in enumerate(posts_in, 1):
            if not isinstance(p, dict) or p.get("mode") not in ("draft", "schedule"):
                raise ConfigError(f"Post {i}: choose 'save as draft' or 'schedule'.")
            when = None
            if p["mode"] == "schedule":
                try:
                    when = datetime.fromisoformat(str(p.get("at", "")).replace("Z", "+00:00"))
                except ValueError:
                    raise ConfigError(f"Post {i}: pick a valid date and time.") from None
            items.append((f"{batch_id}-{i:02d}", p, when))
        if any(w is not None for _, _, w in items) and not (isinstance(approver, str) and approver.strip()):
            raise PolicyError("Enter who approved these posts.")
        expected = f"SEND {len(items)} POSTS"
        if live and d.get("typed") != expected:
            raise PolicyError("Not confirmed. Nothing was sent.")
        svc, out = self._svc(not live, confirm=lambda lines, exp: True)  # the phrase above is the confirmation
        results, stopped = [], False
        for name, p, when in items:
            row = {"name": name, "mode": p["mode"]}
            if stopped:
                results.append(dict(row, ok=False, error="Not attempted: an earlier post had an unknown outcome."))
                continue
            try:
                self._save_post_files(client, name, str(p.get("text", "")), d.get("channels"), p.get("media_urls", []))
                post = load_post(client, name)
                res = svc.create_draft(client, post) if when is None else svc.schedule(client, post, when, approver)
                results.append(dict(row, ok=True, result=sanitize(res)))
            except ApiError as exc:
                results.append(dict(row, ok=False, error=str(exc), outcome_unknown=exc.outcome_unknown))
                stopped = stopped or exc.outcome_unknown
            except VSocialError as exc:
                results.append(dict(row, ok=False, error=str(exc)))
        self.audit.log(operation="batch", client=client.slug, live=live, count=len(items),
                       ok=sum(1 for r in results if r["ok"]))
        return {"live": live, "results": results, "log": out}

    def api_profile(self, d):
        return {"profile": load_profile(self._client(d))}

    def api_profile_save(self, d):
        client = self._client(d)
        prof = d.get("profile")
        if not isinstance(prof, dict):
            raise ConfigError("Profile is missing.")
        clean = clean_profile(prof)  # raises on anything invalid, nothing written
        (client.path / "profile.json").write_text(json.dumps(clean, indent=2) + "\n", encoding="utf-8")
        self.audit.log(operation="profile-saved", client=client.slug)
        return {"profile": clean}

    def api_post_list(self, d):
        client = self._client(d)
        posts = client.path / "posts"
        items = []
        for p in sorted(posts.glob("*.json")):
            if p.name.endswith(".receipt.json"):
                continue
            name = p.stem
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
            except ValueError:
                continue
            status = "scheduled" if (posts / f"{name}.receipt.json").exists() else (
                "check Vendasta (unknown)" if (posts / f"{name}.scheduling.lock").exists() else "saved")
            items.append({"name": name, "status": status, "text": str(data.get("text", ""))[:5000],
                          "channels": data.get("channels", []), "media_urls": data.get("media_urls", [])})
        return {"posts": items}

    def api_draft(self, d):
        client, name = self._client(d), check_name(self._str(d, "post", 61))
        live = d.get("live") is True
        svc, out = self._svc(not live, d.get("typed") if live else None)
        res = svc.create_draft(client, load_post(client, name))
        return {"result": sanitize(res), "log": out, "live": live}

    def api_schedule(self, d):
        client, name = self._client(d), check_name(self._str(d, "post", 61))
        live = d.get("live") is True
        try:
            when = datetime.fromisoformat(self._str(d, "at", 40).replace("Z", "+00:00"))
        except ValueError:
            raise ConfigError("Pick a valid date and time.") from None
        svc, out = self._svc(not live, d.get("typed") if live else None)
        res = svc.schedule(client, load_post(client, name), when, self._str(d, "approved_by", 80))
        return {"result": sanitize(res), "log": out, "live": live}

    def api_image(self, d):
        client = self._client(d)
        live = d.get("live") is True
        svc, out = self._svc(not live, d.get("typed") if live else None)
        res = svc.generate_image(client, self._str(d, "prompt", 2000), str(d.get("size", "auto")))
        return {"result": sanitize(res), "log": out, "live": live}

    def api_activity(self, d):
        files = sorted(self.audit.dir.glob("audit-*.jsonl"))
        rows = []
        for f in reversed(files[-3:]):
            for line in reversed(f.read_text(encoding="utf-8").splitlines()):
                try:
                    rows.append(json.loads(line))
                except ValueError:
                    continue
                if len(rows) >= 40:
                    return {"rows": rows}
        return {"rows": rows}

    ROUTES = {"status": "api_status", "key": "api_key", "client/create": "api_client_create", "read": "api_read",
              "post/save": "api_post_save", "batch": "api_batch", "profile": "api_profile", "profile/save": "api_profile_save", "post/list": "api_post_list", "draft": "api_draft",
              "schedule": "api_schedule", "image": "api_image", "activity": "api_activity"}


def dispatch_api(app: App, name: str, data: dict):
    """Run one API call and turn every outcome into (status, json). Never leaks internals."""
    method = App.ROUTES.get(name or "")
    if not method:
        return 404, {"error": "Not found."}
    try:
        return 200, getattr(app, method)(data)
    except ApiError as exc:
        return 400, {"error": str(exc), "outcome_unknown": exc.outcome_unknown}
    except VSocialError as exc:
        return 400, {"error": str(exc)}
    except Exception:  # never leak internals or secrets
        traceback.print_exc(file=sys.stderr)
        return 500, {"error": "Unexpected error. Nothing was sent. Check the server log."}


def make_handler(app: App, port_getter):
    class Handler(BaseHTTPRequestHandler):
        server_version = "vsocial"
        sys_version = ""
        timeout = 30

        def log_message(self, *a):  # the URL carries the access token; never write request logs
            pass

        def _host_ok(self) -> bool:
            host = (self.headers.get("Host") or "").lower()
            port = port_getter()
            return host in (f"127.0.0.1:{port}", f"localhost:{port}")

        def _send(self, code, body: bytes, ctype="application/json", extra=None):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code, obj):
            self._send(code, json.dumps(obj).encode())

        def do_GET(self):
            parts = urlsplit(self.path)
            if not self._host_ok():
                return self._send(403, b"Forbidden", "text/plain")
            given = (parse_qs(parts.query).get("t") or [""])[0]
            if parts.path != "/" or not hmac.compare_digest(given.encode(), app.token.encode()):
                return self._send(403, b"Open the full link printed in the terminal (it includes the access code).",
                                  "text/plain")
            nonce = secrets.token_urlsafe(16)
            html = PAGE.read_text(encoding="utf-8").replace("__NONCE__", nonce).replace("__TOKEN__", app.token)
            csp = (f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
                   "connect-src 'self'; img-src https:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
            self._send(200, html.encode(), "text/html; charset=utf-8", {"Content-Security-Policy": csp})

        def do_POST(self):
            if not self._host_ok():
                return self._json(403, {"error": "Forbidden"})
            origin = self.headers.get("Origin")
            if origin and origin.lower() not in (f"http://127.0.0.1:{port_getter()}", f"http://localhost:{port_getter()}"):
                return self._json(403, {"error": "Forbidden"})
            sent = self.headers.get("X-VS-Token", "")
            if not hmac.compare_digest(sent.encode(), app.token.encode()):
                return self._json(403, {"error": "Missing or wrong access code. Reopen the link from the terminal."})
            if (self.headers.get("Content-Type") or "").split(";")[0].strip() != "application/json":
                return self._json(415, {"error": "JSON only."})
            route = urlsplit(self.path).path
            name = route[5:] if route.startswith("/api/") else None
            if not name or name not in App.ROUTES:
                return self._json(404, {"error": "Not found."})
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = -1
            if not 0 <= length <= MAX_BODY:
                return self._json(413, {"error": "Request too large."})
            try:
                data = json.loads(self.rfile.read(length) or b"{}")
                if not isinstance(data, dict):
                    raise ValueError
            except ValueError:
                return self._json(400, {"error": "Bad request."})
            self._json(*dispatch_api(app, name, data))

        def do_OPTIONS(self):  # no CORS: other websites cannot call this server
            self._send(405, b"", "text/plain")

    return Handler


def make_server(app: App, port: int = 8765) -> HTTPServer:
    holder = {}
    server = HTTPServer(("127.0.0.1", port), make_handler(app, lambda: holder["port"]))
    holder["port"] = server.server_address[1]
    return server


def serve(port: int = 8765, open_browser: bool = True, clients_dir=DEFAULT_CLIENTS_DIR) -> None:
    app = App(clients_dir=clients_dir)
    server = make_server(app, port)
    url = f"http://127.0.0.1:{server.server_address[1]}/?t={app.token}"
    print("\nSocial posting page is running. Open this link in your browser:\n\n  " + url +
          "\n\nIt only works on this computer. Keep this window open. Press Ctrl+C to stop.\n")
    if open_browser:
        try:
            webbrowser.open(url)
        except Exception:  # nosec B110 (browser failed to open; the link is printed anyway)
            pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
