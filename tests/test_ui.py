import http.client
import json
import os
import stat
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_vsocial import AG, CRED, GOOD, PEM, SERVICES, USERINFO, FakeTransport, ok  # noqa: E402
from vsocial import config  # noqa: E402
from vsocial.audit import Audit  # noqa: E402
from vsocial.ui import App, make_server  # noqa: E402


class UiTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.root = root
        self.clients = root / "clients"
        self.key_path = root / "home" / ".vendasta" / "social-posting-sord.json"
        self.transport = FakeTransport({
            "list-services": [SERVICES], "user-info": [USERINFO], "social-content/create": [ok(GOOD)],
            "social-drafts/list": [ok({"drafts": [{"text": "Hello from the page"}]})]})
        self.app = App(clients_dir=self.clients, transport=self.transport, audit=Audit(root / "logs"),
                       key_path=self.key_path, env={}, state_dir=root / "state")
        self.server = make_server(self.app, 0)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.all_text = []

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def req(self, method, path, body=None, headers=None, host=None, token=True):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        h = {"Host": host or f"127.0.0.1:{self.port}"}
        if body is not None:
            h["Content-Type"] = "application/json"
        if token and method == "POST":
            h["X-VS-Token"] = self.app.token
        h.update(headers or {})
        raw = body if isinstance(body, bytes) else (json.dumps(body).encode() if body is not None else None)
        c.request(method, path, body=raw, headers=h)
        r = c.getresponse()
        data = r.read()
        self.all_text.append(data.decode("utf-8", "replace"))
        return r.status, r.headers, data

    def api(self, name, body=None, **kw):
        st, _, data = self.req("POST", f"/api/{name}", body or {}, **kw)
        return st, json.loads(data or b"{}")

    def add_client(self, **caps):
        self.api("client/create", {"slug": "acme", "name": "Acme", "account_group_id": AG})
        p = self.clients / "acme" / "client.json"
        d = json.loads(p.read_text())
        d["enabled"].update(caps)
        p.write_text(json.dumps(d))

    def save_post(self, name="p1", text="Hello from the page"):
        return self.api("post/save", {"client": "acme", "name": name, "text": text, "channels": ["FBP-abc123"], "media_urls": []})


class TestAccess(UiTest):
    def test_page_needs_token_and_right_host(self):
        self.assertEqual(self.req("GET", "/")[0], 403)
        self.assertEqual(self.req("GET", "/?t=wrong")[0], 403)
        self.assertEqual(self.req("GET", f"/?t={self.app.token}", host="evil.com")[0], 403)  # DNS rebinding
        st, hdr, body = self.req("GET", f"/?t={self.app.token}")
        self.assertEqual(st, 200)
        csp = hdr["Content-Security-Policy"]
        self.assertIn("default-src 'none'", csp)
        self.assertNotIn("unsafe-inline", csp)
        nonce = csp.split("script-src 'nonce-")[1].split("'")[0]
        self.assertIn(nonce, body.decode())
        self.assertNotIn("__TOKEN__", body.decode())
        self.assertEqual(hdr["Cache-Control"], "no-store")

    def test_api_locked_down(self):
        self.assertEqual(self.req("POST", "/api/status", {}, token=False)[0], 403)
        self.assertEqual(self.req("POST", "/api/status", {}, headers={"X-VS-Token": "nope"})[0], 403)
        self.assertEqual(self.req("POST", "/api/status", {}, headers={"Origin": "https://evil.com"})[0], 403)
        self.assertEqual(self.req("POST", "/api/status", {}, host="evil.com")[0], 403)
        self.assertEqual(self.req("POST", "/api/status", b"{}", headers={"Content-Type": "text/plain"})[0], 415)
        self.assertEqual(self.req("POST", "/api/nope", {})[0], 404)
        st, hdr, _ = self.req("OPTIONS", "/api/status")
        self.assertEqual(st, 405)
        self.assertNotIn("Access-Control-Allow-Origin", hdr)
        self.assertEqual(self.api("status")[0], 200)

    def test_body_limits(self):
        self.assertEqual(self.req("POST", "/api/status", b"x" * 70000)[0], 413)
        self.assertEqual(self.req("POST", "/api/status", b"not json")[0], 400)
        self.assertEqual(self.req("POST", "/api/status", b"[1,2]")[0], 400)

    def test_binds_loopback_only(self):
        self.assertEqual(self.server.server_address[0], "127.0.0.1")


class TestKeyUpload(UiTest):
    def test_key_flow_and_never_echoed(self):
        st, body = self.api("status")
        self.assertFalse(body["key"]["configured"])
        self.assertEqual(self.api("key", {"json": "not json"})[0], 400)
        bad = dict(CRED, token_uri="https://evil.example.com/token")
        self.assertEqual(self.api("key", {"json": json.dumps(bad)})[0], 400)
        self.assertFalse(self.key_path.exists())
        st, body = self.api("key", {"json": json.dumps(CRED)})
        self.assertEqual(st, 200)
        self.assertTrue(body["key"]["configured"])
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(self.key_path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(self.key_path.parent.stat().st_mode), 0o700)
        st, body = self.api("key", {"json": json.dumps(CRED)})  # second time without replace
        self.assertEqual(st, 400)
        self.assertEqual(self.api("key", {"json": json.dumps(CRED), "replace": True})[0], 200)
        everything = "\n".join(self.all_text) + "".join(p.read_text() for p in (self.root / "logs").glob("*.jsonl"))
        self.assertNotIn("PRIVATE KEY", everything)
        self.assertNotIn(PEM[40:80], everything)


class TestPosting(UiTest):
    def setUp(self):
        super().setUp()
        self.api("key", {"json": json.dumps(CRED)})

    def test_everything_off_by_default(self):
        self.add_client()
        st, body = self.api("read", {"client": "acme", "what": "channels"})
        self.assertEqual(st, 400)
        self.assertIn("OFF", body["error"])

    def test_read_channels(self):
        self.add_client(read=True)
        st, body = self.api("read", {"client": "acme", "what": "channels"})
        self.assertEqual(st, 200)
        self.assertEqual(body["channels"][0]["ssid"], "FBP-abc123")

    def test_bad_post_not_left_behind(self):
        self.add_client(read=True, drafts=True)
        st, _ = self.api("post/save", {"client": "acme", "name": "bad", "text": "x", "channels": ["nope"], "media_urls": []})
        self.assertEqual(st, 400)
        self.assertFalse((self.clients / "acme" / "posts" / "bad.json").exists())
        self.assertEqual(self.api("post/save", {"client": "../etc", "name": "p1", "text": "x", "channels": [], "media_urls": []})[0], 400)

    def test_draft_needs_typed_confirmation(self):
        self.add_client(read=True, drafts=True)
        self.assertEqual(self.save_post()[0], 200)
        st, body = self.api("draft", {"client": "acme", "post": "p1", "live": False})
        self.assertEqual(st, 200)
        self.assertEqual([c for c in self.transport.api_calls() if "social-content/create" in c[1]], [])
        st, body = self.api("draft", {"client": "acme", "post": "p1", "live": True, "typed": "wrong"})
        self.assertEqual(st, 400)
        self.assertIn("Not confirmed", body["error"])
        self.assertEqual([c for c in self.transport.api_calls() if "social-content/create" in c[1]], [])
        st, body = self.api("draft", {"client": "acme", "post": "p1", "live": True, "typed": "acme"})
        self.assertEqual(st, 200, body)
        self.assertTrue(body["result"]["ok"])

    def test_live_flag_must_be_boolean_true(self):
        self.add_client(read=True, drafts=True)
        self.save_post()
        st, _ = self.api("draft", {"client": "acme", "post": "p1", "live": "true", "typed": "acme"})
        self.assertEqual(st, 200)  # treated as dry-run, not live
        self.assertEqual([c for c in self.transport.api_calls() if "social-content/create" in c[1]], [])

    def test_schedule_rules_through_the_page(self):
        self.add_client(read=True, scheduling=True)
        self.save_post()
        soon = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
        st, body = self.api("schedule", {"client": "acme", "post": "p1", "at": soon, "approved_by": "Kenny Montgomery", "live": False})
        self.assertEqual(st, 400)
        self.assertIn("15 minutes", body["error"])
        later = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()
        st, body = self.api("schedule", {"client": "acme", "post": "p1", "at": later, "approved_by": "", "live": False})
        self.assertEqual(st, 400)
        st, body = self.api("schedule", {"client": "acme", "post": "p1", "at": later, "approved_by": "Kenny Montgomery", "live": True, "typed": "acme"})
        self.assertEqual(st, 400)  # must type the POST name, not the client name
        self.assertEqual([c for c in self.transport.api_calls() if "social-content/create" in c[1]], [])
        st, body = self.api("schedule", {"client": "acme", "post": "p1", "at": later, "approved_by": "Kenny Montgomery", "live": True, "typed": "p1"})
        self.assertEqual(st, 200, body)

    def test_activity_and_post_list(self):
        self.add_client(read=True)
        self.save_post()
        st, body = self.api("post/list", {"client": "acme"})
        self.assertEqual(body["posts"][0]["name"], "p1")
        self.api("read", {"client": "acme", "what": "channels"})
        st, body = self.api("activity")
        self.assertTrue(body["rows"])
        self.assertNotIn("Hello from the page", json.dumps(body["rows"]))

    def test_unexpected_error_does_not_leak(self):
        self.add_client(read=True)
        self.app.api_read = lambda d: 1 / 0
        st, body = self.api("read", {"client": "acme", "what": "channels"})
        self.assertEqual(st, 500)
        self.assertNotIn("division", json.dumps(body))


class TestProfile(UiTest):
    GOOD_PROFILE = {"business_name": "Acme Dental", "website": "https://acme.example", "location": "Springfield",
                    "audience": "Local families", "tone": "Warm, plain English", "summary": "Family dentist.",
                    "services": ["Cleanings"], "avoid": ["Guaranteed results"], "hashtags_always": ["#AcmeDental"],
                    "hashtags_never": ["#sale"], "compliance_notes": "No before/after claims."}

    def test_profile_round_trip(self):
        self.add_client()
        self.assertEqual(self.api("profile", {"client": "acme"})[1]["profile"], None)
        st, body = self.api("profile/save", {"client": "acme", "profile": self.GOOD_PROFILE})
        self.assertEqual(st, 200, body)
        self.assertEqual(self.api("profile", {"client": "acme"})[1]["profile"]["hashtags_always"], ["#AcmeDental"])

    def test_bad_profile_rejected_and_not_written(self):
        self.add_client()
        for bad in (dict(self.GOOD_PROFILE, hashtags_always=["AcmeDental"]), dict(self.GOOD_PROFILE, hashtags_always=["#a b"]),
                    dict(self.GOOD_PROFILE, extra="x"), dict(self.GOOD_PROFILE, services="not a list"),
                    dict(self.GOOD_PROFILE, summary="x" * 2000)):
            self.assertEqual(self.api("profile/save", {"client": "acme", "profile": bad})[0], 400)
        self.assertFalse((self.clients / "acme" / "profile.json").exists())

    def test_profile_needs_no_feature_switched_on(self):
        self.add_client()  # all features OFF: editing the profile sends nothing to Vendasta
        self.assertEqual(self.api("profile/save", {"client": "acme", "profile": self.GOOD_PROFILE})[0], 200)
        self.assertEqual(self.transport.calls, [])


class TestPageSource(unittest.TestCase):
    def test_page_has_no_inline_handlers_or_unsafe_dom(self):
        html = (Path(__file__).resolve().parent.parent / "vsocial" / "ui_page.html").read_text()
        for bad in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", ' onclick=', 'style="', "http://", "localStorage"):
            self.assertNotIn(bad, html, bad)
        self.assertTrue(config.CAPS)


if __name__ == "__main__":
    unittest.main(verbosity=2)
