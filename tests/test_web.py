import http.client
import json
import socket
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_vsocial import AG, CRED, GOOD, SERVICES, USERINFO, FakeTransport, ok  # noqa: E402
from vsocial.audit import Audit  # noqa: E402
from vsocial.ui import App  # noqa: E402
from vsocial.util import ConfigError  # noqa: E402
from vsocial.web import (LoginLimiter, Sessions, WebConfig, make_password_hash, make_web_server,  # noqa: E402
                         verify_password)

PASSWORD = "correct horse battery staple"


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class TestPasswords(unittest.TestCase):
    def test_hash_and_verify(self):
        h = make_password_hash(PASSWORD)
        self.assertTrue(verify_password(h, PASSWORD))
        self.assertFalse(verify_password(h, PASSWORD + "x"))
        self.assertFalse(verify_password("garbage", PASSWORD))
        self.assertNotIn(PASSWORD, h)
        with self.assertRaises(ConfigError):
            make_password_hash("short")

    def test_config_rules(self):
        h = make_password_hash(PASSWORD)
        with self.assertRaises(ConfigError):
            WebConfig("http://posting.example.com", h)  # plain http on a real host
        with self.assertRaises(ConfigError):
            WebConfig("https://posting.example.com", "plain-text-password")
        with self.assertRaises(ConfigError):
            WebConfig("https://posting.example.com/path", h)
        self.assertTrue(WebConfig("https://posting.example.com", h).secure)


class WebTest(unittest.TestCase):
    trust_proxy = False

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.root = root
        self.clock = [1000.0]
        self.transport = FakeTransport({"list-services": [SERVICES], "user-info": [USERINFO],
                                        "social-content/create": [ok(GOOD)],
                                        "social-drafts/list": [ok({"drafts": [{"text": "Hello from the page"}]})]})
        self.audit = Audit(root / "logs")
        self.app = App(clients_dir=root / "clients", transport=self.transport, audit=self.audit,
                       key_path=root / "key" / "k.json", env={}, state_dir=root / "state", hosted=True)
        self.port = free_port()
        self.cfg = WebConfig(f"http://127.0.0.1:{self.port}", make_password_hash(PASSWORD), self.trust_proxy)
        self.sessions = Sessions(clock=lambda: self.clock[0])
        self.limiter = LoginLimiter(clock=lambda: self.clock[0])
        self.server = make_web_server(self.app, self.cfg, "127.0.0.1", self.port, self.sessions, self.limiter, sleep=lambda s: None)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.origin = f"http://127.0.0.1:{self.port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def req(self, method, path, body=None, headers=None, host=None, origin=True):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        h = {"Host": host or f"127.0.0.1:{self.port}"}
        if body is not None:
            h["Content-Type"] = "application/json"
        if origin and method == "POST":
            h["Origin"] = self.origin
        h.update(headers or {})
        c.request(method, path, body=json.dumps(body).encode() if body is not None else None, headers=h)
        r = c.getresponse()
        data = r.read()
        return r.status, r.headers, data

    def login(self, name="Kenny Montgomery", password=PASSWORD, headers=None):
        st, hdr, data = self.req("POST", "/login", {"name": name, "password": password}, headers=headers)
        cookie = (hdr.get("Set-Cookie") or "").split(";")[0] if st == 200 else None
        return st, cookie, json.loads(data), hdr

    def api(self, name, body=None, cookie=None, csrf=None, **kw):
        h = {"Cookie": cookie} if cookie else {}
        if csrf:
            h["X-VS-Token"] = csrf
        st, _, data = self.req("POST", f"/api/{name}", body or {}, headers=h, **kw)
        return st, json.loads(data or b"{}")

    def signed_in(self):
        st, cookie, _, _ = self.login()
        sid = cookie.split("=", 1)[1]
        return cookie, self.sessions._data[sid]["csrf"]


class TestLogin(WebTest):
    def test_login_page_leaks_nothing(self):
        st, hdr, body = self.req("GET", "/")
        self.assertEqual(st, 200)
        self.assertIn(b"Sign in", body)
        self.assertNotIn(b"keyBadge", body)  # the app itself is not sent before login
        self.assertIn("noindex", hdr["X-Robots-Tag"])
        self.assertIn("default-src 'none'", hdr["Content-Security-Policy"])
        self.assertEqual(self.req("GET", "/healthz")[0], 200)
        self.assertEqual(self.req("GET", "/", host="evil.com")[0], 403)
        self.assertIn(b"Disallow: /", self.req("GET", "/robots.txt")[2])

    def test_login_rules(self):
        self.assertEqual(self.req("POST", "/login", {"name": "Kenny", "password": PASSWORD}, origin=False)[0], 403)
        self.assertEqual(self.req("POST", "/login", {"name": "Kenny", "password": PASSWORD}, headers={"Origin": "https://evil.com"}, origin=False)[0], 403)
        self.assertEqual(self.login(password="nope")[0], 401)
        self.assertEqual(self.login(name="<script>")[0], 400)
        st, cookie, _, hdr = self.login()
        self.assertEqual(st, 200)
        flags = hdr["Set-Cookie"]
        self.assertIn("HttpOnly", flags)
        self.assertIn("SameSite=Strict", flags)
        self.assertIn("Path=/", flags)
        page = self.req("GET", "/", headers={"Cookie": cookie})[2]
        self.assertIn(b"keyBadge", page)  # signed in: real page
        self.assertNotIn(b"__TOKEN__", page)

    def test_lockout_after_five_failures_then_expires(self):
        for _ in range(5):
            self.assertEqual(self.login(password="wrong")[0], 401)
        st, _, body, hdr = self.login()  # correct password, but locked
        self.assertEqual(st, 429)
        self.assertIn("Retry-After", hdr)
        self.clock[0] += 16 * 60
        self.assertEqual(self.login()[0], 200)

    def test_success_resets_failure_count(self):
        for _ in range(4):
            self.login(password="wrong")
        self.assertEqual(self.login()[0], 200)
        for _ in range(4):
            self.assertEqual(self.login(password="wrong")[0], 401)
        self.assertEqual(self.login()[0], 200)


class TestApiAccess(WebTest):
    def test_api_requires_session_csrf_and_origin(self):
        self.assertEqual(self.api("status")[0], 401)
        cookie, csrf = self.signed_in()
        self.assertEqual(self.api("status", cookie=cookie)[0], 403)  # no CSRF header
        self.assertEqual(self.api("status", cookie=cookie, csrf="wrong")[0], 403)
        self.assertEqual(self.api("status", cookie=cookie, csrf=csrf, origin=False)[0], 403)
        self.assertEqual(self.api("status", cookie=cookie, csrf=csrf, host="evil.com")[0], 403)
        st, body = self.api("status", cookie=cookie, csrf=csrf)
        self.assertEqual(st, 200)
        self.assertEqual(body["user"], "Kenny Montgomery")
        self.assertTrue(body["hosted"])

    def test_session_expiry_and_logout(self):
        cookie, csrf = self.signed_in()
        self.clock[0] += 2 * 3600 + 5  # idle too long
        self.assertEqual(self.api("status", cookie=cookie, csrf=csrf)[0], 401)
        cookie, csrf = self.signed_in()
        st, _, _ = self.req("POST", "/logout", {}, headers={"Cookie": cookie, "X-VS-Token": csrf})
        self.assertEqual(st, 200)
        self.assertEqual(self.api("status", cookie=cookie, csrf=csrf)[0], 401)

    def test_audit_records_who(self):
        cookie, csrf = self.signed_in()
        self.api("client/create", {"slug": "acme", "name": "Acme", "account_group_id": AG}, cookie=cookie, csrf=csrf)
        text = "".join(p.read_text() for p in (self.root / "logs").glob("*.jsonl"))
        self.assertIn('"actor": "Kenny Montgomery"', text)
        self.assertNotIn(PASSWORD, text)

    def test_key_upload_and_batch_through_login(self):
        cookie, csrf = self.signed_in()
        st, body = self.api("key", {"json": json.dumps(CRED)}, cookie=cookie, csrf=csrf)
        self.assertEqual(st, 200)
        self.assertTrue(body["key"]["configured"])
        self.api("client/create", {"slug": "acme", "name": "Acme", "account_group_id": AG}, cookie=cookie, csrf=csrf)
        p = self.root / "clients" / "acme" / "client.json"
        d = json.loads(p.read_text())
        d["enabled"].update(read=True, drafts=True, scheduling=True)
        p.write_text(json.dumps(d))
        when = (datetime.now(timezone.utc) + timedelta(days=2)).isoformat()
        posts = [{"text": "First post", "mode": "schedule", "at": when, "media_urls": []},
                 {"text": "Second post", "mode": "draft", "media_urls": []}]
        body = {"client": "acme", "batch_id": "b1", "channels": ["FBP-abc123"], "approved_by": "Kenny Montgomery", "posts": posts}
        st, res = self.api("batch", dict(body, live=True, typed="SEND 2 POSTS"), cookie=cookie, csrf=csrf)
        self.assertEqual(st, 200, res)
        self.assertTrue(all(r["ok"] for r in res["results"]), res)


class TestProxyIp(WebTest):
    trust_proxy = True

    def test_lockout_is_per_client_address_behind_proxy(self):
        for _ in range(5):
            self.login(password="wrong", headers={"X-Forwarded-For": "9.9.9.9"})
        self.assertEqual(self.login(headers={"X-Forwarded-For": "9.9.9.9"})[0], 429)
        self.assertEqual(self.login(headers={"X-Forwarded-For": "8.8.8.8"})[0], 200)  # other people unaffected
        # a spoofed first entry does not help: only the proxy's (last) entry counts
        self.assertEqual(self.login(headers={"X-Forwarded-For": "1.1.1.1, 9.9.9.9"})[0], 429)


if __name__ == "__main__":
    unittest.main()
