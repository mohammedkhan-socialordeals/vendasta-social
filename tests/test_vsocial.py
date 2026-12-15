import json
import os
import stat
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from vsocial import api, config
from vsocial.audit import Audit
from vsocial.auth import Credentials, TokenProvider, load_credentials
from vsocial.cli import build_parser, run
from vsocial.transport import Response, check_url
from vsocial.util import ApiError, ConfigError, PolicyError, SecurityError, sanitize

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PEM = KEY.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                        serialization.NoEncryption()).decode()
CRED = {"type": "service_account", "private_key_id": "k1", "private_key": PEM,  # pragma: allowlist secret (fake test value)
        "client_email": "t@partner-service-account.apigateway.co",  # pragma: allowlist secret (fake test value)
        "token_uri": "https://sso-api-prod.apigateway.co/oauth2/token",
        "assertionHeaderData": {"alg": "RS256", "kid": "k1"},
        "assertionPayloadData": {"aud": "https://iam-prod.apigateway.co",
                                 "iss": "t@partner-service-account.apigateway.co",  # pragma: allowlist secret (fake test value)
                                 "sub": "t@partner-service-account.apigateway.co"}}  # pragma: allowlist secret (fake test value)
AG = "AG-TEST123456"
NOW = datetime(2026, 12, 15, 12, 0, tzinfo=timezone.utc)


class FakeTransport:
    """Scripted responses keyed by URL substring. Records every request."""

    def __init__(self, routes=None):
        self.routes, self.calls = routes or {}, []

    def send(self, method, url, headers=None, json_body=None, form=None):
        check_url(url)
        self.calls.append((method, url, headers, json_body, form))
        if "oauth2/token" in url:
            return Response(200, {"access_token": "tok-" + str(len(self.calls)), "expires_in": 1800}, "")
        for key, val in self.routes.items():
            if key in url:
                v = val.pop(0) if isinstance(val, list) and len(val) > 1 else (val[0] if isinstance(val, list) else val)
                return v
        return Response(404, {}, "no route")

    def api_calls(self):
        return [c for c in self.calls if "oauth2/token" not in c[1]]


def ok(data):
    return Response(200, data, json.dumps(data))


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.clients = self.root / "clients"
        config.init_client("acme", AG, "Acme Test", self.clients)
        self.audit = Audit(self.root / "logs")
        self.out = []

    def tearDown(self):
        self.tmp.cleanup()

    def enable(self, **caps):
        p = self.clients / "acme" / "client.json"
        d = json.loads(p.read_text())
        d["enabled"].update(caps)
        p.write_text(json.dumps(d))

    def post(self, name="p1", channels=("FBP-abc123",), media=()):
        (self.clients / "acme" / "posts" / f"{name}.json").write_text(
            json.dumps({"text": "Hello from the test", "channels": list(channels), "media_urls": list(media)}))
        return config.load_post(config.load_client("acme", self.clients), name)

    def svc(self, transport, live=True, confirm=lambda lines, exp: True, **kw):
        provider = lambda: TokenProvider(Credentials(CRED), transport, clock=lambda: NOW.timestamp())
        return api.Service(transport=transport, auth_factory=provider, audit=self.audit, clients_dir=self.clients,
                           dry_run=not live, confirm=confirm, out=self.out.append, sleep=lambda s: None,
                           clock=lambda: NOW.timestamp(), state_dir=self.root / "state",
                           kill_switch=self.root / "DISABLED", **kw)

    def client(self):
        return config.load_client("acme", self.clients)


USERINFO = ok({"sub": "U-123"})
SERVICES = ok({"services": [{"ssid": "FBP-abc123", "serviceType": "facebook", "name": "FB"}]})
GOOD = {"results": [{"status": "success", "errorMessage": ""}]}


class TestKey(Base):
    def keyfile(self, mode=0o600, data=None, dirpath=None):
        p = (dirpath or self.root) / "key.json"
        p.write_text(json.dumps(data or CRED))
        os.chmod(p, mode)
        return p

    def test_loads_and_redacts(self):
        c = load_credentials({"VENDASTA_KEY_FILE": str(self.keyfile())}, repo_root=self.root / "repo")
        self.assertNotIn("PRIVATE", repr(c) + str(c))
        with self.assertRaises(TypeError):
            import pickle
            pickle.dumps(c)

    def test_rejects_open_permissions(self):
        with self.assertRaises(SecurityError):
            load_credentials({"VENDASTA_KEY_FILE": str(self.keyfile(0o644))}, repo_root=self.root / "repo")

    def test_rejects_key_inside_repo(self):
        with self.assertRaises(SecurityError):
            load_credentials({"VENDASTA_KEY_FILE": str(self.keyfile())}, repo_root=self.root)

    def test_rejects_foreign_token_uri(self):
        bad = dict(CRED, token_uri="https://evil.example.com/token")
        with self.assertRaises(SecurityError):
            load_credentials({"VENDASTA_KEY_FILE": str(self.keyfile(data=bad))}, repo_root=self.root / "repo")

    def test_needs_exactly_one_source(self):
        with self.assertRaises(ConfigError):
            load_credentials({}, repo_root=self.root, default_path=None)
        with self.assertRaises(ConfigError):
            load_credentials({"VENDASTA_KEY_FILE": "a", "VENDASTA_KEY_JSON": "{}"}, repo_root=self.root)

    def test_jwt_signed_correctly_and_token_cached(self):
        t = FakeTransport()
        tp = TokenProvider(Credentials(CRED), t, clock=lambda: NOW.timestamp())
        a = tp.token(("business-app", "social-mcp"))
        b = tp.token(("social-mcp", "business-app"))
        self.assertEqual(a, b)
        self.assertEqual(len(t.calls), 1)
        tp.token(("crm",))
        self.assertEqual(len(t.calls), 2)
        assertion = [kv for kv in t.calls[0][4].split("&") if kv.startswith("assertion=")][0][10:]
        claims = jwt.decode(assertion, KEY.public_key(), algorithms=["RS256"], audience="https://iam-prod.apigateway.co",
                            options={"verify_exp": False, "verify_iat": False})
        self.assertEqual(claims["scope"], "business-app social-mcp")
        self.assertEqual(jwt.get_unverified_header(assertion)["kid"], "k1")
        self.assertIn("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer", t.calls[0][4])


class TestGuards(Base):
    def test_url_guard(self):
        for bad in ("http://prod.apigateway.co/x", "https://evil.com/x", "https://prod.apigateway.co@evil.com/x",
                    "https://prod.apigateway.co:8443/x"):
            with self.assertRaises(SecurityError):
                check_url(bad)
        check_url("https://prod.apigateway.co/grpc/v1/x")

    def test_sanitize(self):
        out = sanitize({"access_token": "abc", "nextPageToken": "keep", "b64": "A" * 5000,
                        "jwt": "eyJhbGciOi12345.eyJzdWIiOi12345.sig12345", "ok": "fine"})  # pragma: allowlist secret (fake test value)
        self.assertEqual(out["access_token"], "<redacted>")
        self.assertEqual(out["nextPageToken"], "keep")
        self.assertTrue(out["b64"].startswith("<omitted"))
        self.assertEqual(out["jwt"], "<redacted>")

    def test_client_validation(self):
        for bad in ("../etc", "A B", "x", "a/b"):
            with self.assertRaises(ConfigError):
                config.load_client(bad, self.clients)
        config.init_client("other", AG, "dup", self.clients)
        with self.assertRaises(ConfigError):
            config.load_client("acme", self.clients)  # same account id in two folders

    def test_unknown_fields_rejected(self):
        p = self.clients / "acme" / "client.json"
        d = json.loads(p.read_text())
        d["enabled"]["delete_everything"] = True
        p.write_text(json.dumps(d))
        with self.assertRaises(ConfigError):
            self.client()

    def test_default_is_off(self):
        t = FakeTransport()
        s = self.svc(t)
        c = self.client()
        for fn in (lambda: s.list_services(c), lambda: s.create_draft(c, self.post()),
                   lambda: s.generate_image(c, "x"), lambda: s.create_email_draft(c, "e", None),
                   lambda: s.schedule(c, self.post(), NOW + timedelta(hours=2), "Kenny")):
            with self.assertRaises(PolicyError):
                fn()
        self.assertEqual(t.calls, [])

    def test_bad_post_files(self):
        base = self.clients / "acme" / "posts"
        (base / "bad.json").write_text(json.dumps({"text": "x", "channels": ["nope"]}))
        with self.assertRaises(ConfigError):
            config.load_post(self.client(), "bad")
        (base / "bad2.json").write_text(json.dumps({"text": "x", "channels": ["FBP-abc123"], "media_urls": ["http://x.com/a.png"]}))
        with self.assertRaises(ConfigError):
            config.load_post(self.client(), "bad2")
        (base / "bad3.json").write_text(json.dumps({"text": "x", "channels": ["FBP-abc123"], "extra": 1}))
        with self.assertRaises(ConfigError):
            config.load_post(self.client(), "bad3")

    def test_kill_switch(self):
        self.enable(read=True)
        (self.root / "DISABLED").write_text("")
        t = FakeTransport()
        with self.assertRaises(PolicyError):
            self.svc(t).list_services(self.client())
        self.assertEqual(t.calls, [])


class TestDryRun(Base):
    def test_dry_run_sends_nothing_and_needs_no_key(self):
        self.enable(read=True, drafts=True)
        t = FakeTransport()
        s = api.Service(transport=t, auth_factory=lambda: 1 / 0, audit=self.audit, clients_dir=self.clients,
                        dry_run=True, out=self.out.append)
        s.list_services(self.client())
        s.create_draft(self.client(), self.post())
        self.assertEqual(t.calls, [])
        self.assertIn("DRY-RUN", "\n".join(self.out))

    def test_cli_dry_run(self):
        self.enable(read=True)
        args = build_parser().parse_args(["--clients-dir", str(self.clients), "channels", "--client", "acme"])
        self.assertEqual(run(args, transport=FakeTransport(), audit=self.audit, out=self.out.append), 0)


class TestRead(Base):
    def test_channels_and_scope_fallback(self):
        self.enable(read=True)
        t = FakeTransport({"list-services": [SERVICES]})
        data = self.svc(t).list_services(self.client())
        self.assertEqual(data["services"][0]["ssid"], "FBP-abc123")
        method, url, headers, body, _ = t.api_calls()[0]
        self.assertTrue(headers["Authorization"].startswith("Bearer tok-"))
        self.assertEqual(body, {"businessId": AG})

    def test_scope_403_falls_back_for_drafts_only(self):
        self.enable(read=True, drafts=True)
        deny = Response(403, {"message": "missing one of the required scopes"}, "missing one of the required scopes")
        t = FakeTransport({"list-services": [SERVICES], "social-content/create": [deny, ok(GOOD)],
                           "social-drafts/list": [ok({"drafts": [{"text": "Hello from the test"}]})],
                           "user-info": [USERINFO]})
        res = self.svc(t).create_draft(self.client(), self.post())
        self.assertTrue(res["ok"] and res["read_back_found"])
        creates = [c for c in t.api_calls() if "social-content/create" in c[1]]
        self.assertEqual(len(creates), 2)  # second try used the fallback scope set


class TestDraft(Base):
    def routes(self, create=None):
        return {"list-services": [SERVICES], "user-info": [USERINFO], "social-content/create": [create or ok(GOOD)],
                "social-drafts/list": [ok({"drafts": [{"text": "Hello from the test"}]})]}

    def test_success_payload(self):
        self.enable(read=True, drafts=True)
        t = FakeTransport(self.routes())
        res = self.svc(t).create_draft(self.client(), self.post())
        self.assertTrue(res["ok"])
        body = [c for c in t.api_calls() if "social-content/create" in c[1]][0][3]
        self.assertEqual(body["userId"], "U-123")
        self.assertEqual(body["accountGroupId"], AG)
        item = body["items"][0]
        self.assertEqual(item["mode"], "PUBLISH_MODE_SAVE_DRAFT")
        self.assertEqual(item["ssidTypes"], [{"ssid": "FBP-abc123", "mediaContentType": "MEDIA_CONTENT_TYPE_TEXT"}])
        self.assertNotIn("scheduleAt", item)

    def test_http200_with_error_is_not_success(self):
        self.enable(read=True, drafts=True)
        bad = ok({"results": [{"status": "POST_STATUS_INVALID", "errorMessage": "boom"}]})
        with self.assertRaises(ApiError) as cm:
            self.svc(FakeTransport(self.routes(bad))).create_draft(self.client(), self.post())
        self.assertIn("NOT confirmed", str(cm.exception))

    def test_channel_from_another_account_refused(self):
        self.enable(read=True, drafts=True)
        t = FakeTransport(self.routes())
        with self.assertRaises(PolicyError):
            self.svc(t).create_draft(self.client(), self.post(channels=("FBP-someoneelse",)))
        self.assertFalse([c for c in t.api_calls() if "social-content/create" in c[1]])

    def test_declined_confirmation_sends_nothing(self):
        self.enable(read=True, drafts=True)
        t = FakeTransport(self.routes())
        with self.assertRaises(PolicyError):
            self.svc(t, confirm=lambda l, e: False).create_draft(self.client(), self.post())
        self.assertFalse([c for c in t.api_calls() if "social-content/create" in c[1]])

    def test_instagram_needs_image(self):
        self.enable(read=True, drafts=True)
        r = self.routes()
        r["list-services"] = [ok({"services": [{"ssid": "IGB-1234", "serviceType": "instagram"}]})]
        with self.assertRaises(PolicyError):
            self.svc(FakeTransport(r)).create_draft(self.client(), self.post(channels=("IGB-1234",)))


class TestSchedule(Base):
    def setUp(self):
        super().setUp()
        self.enable(read=True, scheduling=True)

    def routes(self, create=None):
        return {"list-services": [SERVICES], "user-info": [USERINFO], "social-content/create": [create or ok(GOOD)],
                "social-posts/list": [ok({"posts": [{"text": "Hello from the test"}]})]}

    def test_lead_time(self):
        s = self.svc(FakeTransport(self.routes()))
        with self.assertRaises(PolicyError):
            s.schedule(self.client(), self.post(), NOW + timedelta(minutes=14), "Kenny")
        with self.assertRaises(PolicyError):
            s.schedule(self.client(), self.post(), NOW + timedelta(days=400), "Kenny")
        with self.assertRaises(PolicyError):
            s.schedule(self.client(), self.post(), datetime(2026, 12, 20, 12, 0), "Kenny")  # naive time

    def test_approved_by_required(self):
        s = self.svc(FakeTransport(self.routes()))
        for who in ("", None, "<script>", "x"):
            with self.assertRaises(PolicyError):
                s.schedule(self.client(), self.post(), NOW + timedelta(hours=1), who)

    def test_success_and_no_double_schedule(self):
        t = FakeTransport(self.routes())
        s = self.svc(t)
        res = s.schedule(self.client(), self.post(), NOW + timedelta(hours=1), "Kenny Montgomery")
        self.assertTrue(res["ok"])
        body = [c for c in t.api_calls() if "social-content/create" in c[1]][0][3]
        self.assertEqual(body["items"][0]["mode"], "PUBLISH_MODE_SCHEDULE")
        self.assertEqual(body["items"][0]["scheduleAt"], "2026-12-15T13:00:00Z")
        receipt = json.loads((self.clients / "acme" / "posts" / "p1.receipt.json").read_text())
        self.assertEqual(receipt["approved_by"], "Kenny Montgomery")
        with self.assertRaises(PolicyError):
            s.schedule(self.client(), self.post(), NOW + timedelta(hours=1), "Kenny Montgomery")

    def test_failed_read_back_does_not_turn_success_into_error(self):
        r = self.routes()
        r["social-posts/list"] = [Response(500, {}, "down")]
        res = self.svc(FakeTransport(r)).schedule(self.client(), self.post(), NOW + timedelta(hours=1), "Kenny")
        self.assertTrue(res["ok"])
        self.assertIsNone(res["read_back_found"])

    def test_server_error_is_not_retried_and_keeps_lock(self):
        t = FakeTransport(self.routes(Response(503, {}, "upstream")))
        with self.assertRaises(ApiError):
            self.svc(t).schedule(self.client(), self.post(), NOW + timedelta(hours=1), "Kenny")
        self.assertEqual(len([c for c in t.api_calls() if "social-content/create" in c[1]]), 1)
        self.assertTrue((self.clients / "acme" / "posts" / "p1.scheduling.lock").exists())

    def test_4xx_rejection_releases_lock(self):
        t = FakeTransport(self.routes(Response(400, {}, "bad request")))
        with self.assertRaises(ApiError):
            self.svc(t).schedule(self.client(), self.post(), NOW + timedelta(hours=1), "Kenny")
        self.assertFalse((self.clients / "acme" / "posts" / "p1.scheduling.lock").exists())

    def test_403_scope_does_not_fall_back_on_schedule(self):
        deny = Response(403, {}, "missing one of the required scopes")
        t = FakeTransport(self.routes(deny))
        with self.assertRaises(ApiError):
            self.svc(t).schedule(self.client(), self.post(), NOW + timedelta(hours=1), "Kenny")
        self.assertEqual(len([c for c in t.api_calls() if "social-content/create" in c[1]]), 1)

    def test_must_type_post_name(self):
        seen = []
        t = FakeTransport(self.routes())
        s = self.svc(t, confirm=lambda lines, exp: seen.append(exp) or False)
        with self.assertRaises(PolicyError):
            s.schedule(self.client(), self.post(), NOW + timedelta(hours=1), "Kenny")
        self.assertEqual(seen, ["p1"])


class TestImages(Base):
    def setUp(self):
        super().setUp()
        self.enable(images=True)

    def test_base64_dropped_and_saved(self):
        resp = ok({"createdId": "img1", "generatedImages": [{"url": "https://cdn.example/i.png", "b64Json": "A" * 9000}]})
        res = self.svc(FakeTransport({"CreateImages": [resp]})).generate_image(self.client(), "a dentist office")
        self.assertEqual(res["urls"], ["https://cdn.example/i.png"])
        saved = (self.clients / "acme" / "images" / "img1.json").read_text()
        self.assertNotIn("AAAA", saved)

    def test_429_retries_then_stops(self):
        t = FakeTransport({"CreateImages": [Response(429, {}, "Resource Exhausted")]})
        with self.assertRaises(ApiError):
            self.svc(t).generate_image(self.client(), "x")
        self.assertEqual(len([c for c in t.api_calls() if "CreateImages" in c[1]]), 4)  # 1 + 3 retries

    def test_daily_cap(self):
        os.environ["VSOCIAL_IMAGE_DAILY_CAP"] = "2"
        self.addCleanup(os.environ.pop, "VSOCIAL_IMAGE_DAILY_CAP")
        resp = ok({"createdId": "i", "generatedImages": [{"url": "https://cdn.example/i.png"}]})
        s = self.svc(FakeTransport({"CreateImages": [resp]}))
        s.generate_image(self.client(), "a")
        s.generate_image(self.client(), "b")
        with self.assertRaises(PolicyError):
            s.generate_image(self.client(), "c")

    def test_prompt_limits(self):
        s = self.svc(FakeTransport())
        with self.assertRaises(ConfigError):
            s.generate_image(self.client(), "x" * 2001)
        with self.assertRaises(ConfigError):
            s.generate_image(self.client(), "ok", size="9999x9999")


class TestEmail(Base):
    def setUp(self):
        super().setUp()
        self.enable(email=True)
        e = self.clients / "acme" / "emails"
        (e / "welcome.html").write_text("<p>Hello</p>")
        (e / "welcome.json").write_text(json.dumps({"name": "Welcome", "subject": "Hi", "preview_text": "Hey", "html_file": "welcome.html"}))
        self.tpl = self.root / "tpl.json"
        self.tpl.write_text(json.dumps({"emailSetup": {"footer": {"x": 1}}}))

    def routes(self, raw="<html><body>x</body></html>"):
        return {"renderer/v1": [ok({"raw": raw})], "CreateEmailBuilderTemplate": [ok({})],
                "CreateCampaign": [ok({"campaignId": "C-1"})], "AddStepToCampaign": [ok({})]}

    def test_order_and_no_send(self):
        t = FakeTransport(self.routes())
        res = self.svc(t).create_email_draft(self.client(), "welcome", self.tpl)
        self.assertEqual(res["campaignId"], "C-1")
        order = [c[1].rsplit("/", 1)[-1] for c in t.api_calls()]
        self.assertEqual(order, ["v1", "CreateEmailBuilderTemplate", "CreateCampaign", "AddStepToCampaign"])
        self.assertNotIn("recipients", json.dumps([c[3] for c in t.api_calls()]).lower())

    def test_stops_if_render_has_no_html(self):
        t = FakeTransport(self.routes(raw="oops"))
        with self.assertRaises(ApiError):
            self.svc(t).create_email_draft(self.client(), "welcome", self.tpl)
        self.assertEqual(len(t.api_calls()), 1)  # nothing created

    def test_dangerous_html_rejected(self):
        (self.clients / "acme" / "emails" / "welcome.html").write_text("<p onclick='x()'>hi</p><script>1</script>")
        with self.assertRaises(ConfigError):
            self.svc(FakeTransport(self.routes())).create_email_draft(self.client(), "welcome", self.tpl)

    def test_html_path_traversal_rejected(self):
        p = self.clients / "acme" / "emails" / "welcome.json"
        p.write_text(json.dumps({"name": "W", "subject": "S", "preview_text": "P", "html_file": "../client.json"}))
        with self.assertRaises(ConfigError):
            self.svc(FakeTransport(self.routes())).create_email_draft(self.client(), "welcome", self.tpl)


class TestAudit(Base):
    def test_log_has_no_secrets_and_is_private(self):
        self.audit.log(operation="x", access_token="SECRET", body={"b64": "A" * 5000})
        f = next(self.audit.dir.glob("*.jsonl"))
        txt = f.read_text()
        self.assertNotIn("SECRET", txt)
        self.assertNotIn("AAAAAAAA", txt)
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(f.stat().st_mode), 0o600)


if __name__ == "__main__":
    unittest.main(verbosity=2)
