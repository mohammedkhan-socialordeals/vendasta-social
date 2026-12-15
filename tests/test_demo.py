import base64
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "demo"))
import build_demo  # noqa: E402


def decrypt(data, password):
    b = base64.b64decode
    key = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=b(data["salt"]), iterations=data["rounds"]).derive(password.encode())
    return AESGCM(key).decrypt(b(data["iv"]), b(data["ct"]), None).decode()


class TestDemo(unittest.TestCase):
    def test_round_trip_and_wrong_password(self):
        enc = build_demo.encrypt("<p>secret page</p>", "correct horse battery")
        self.assertEqual(decrypt(enc, "correct horse battery"), "<p>secret page</p>")
        with self.assertRaises(InvalidTag):
            decrypt(enc, "wrong password here")

    def test_inner_page_is_demo_only(self):
        html = build_demo.build_inner()
        self.assertNotIn("__TOKEN__", html)
        self.assertNotIn("__NONCE__", html)
        self.assertIn("window.fetch", html)  # the in-browser fake replaces the server
        self.assertIn("noindex", html)
        self.assertIn("DEMO", html)

    def test_build_output(self):
        pw = "a-long-test-password-123"
        with tempfile.TemporaryDirectory() as d:
            env = dict(os.environ, DEMO_PASSWORD=pw)
            r = subprocess.run([sys.executable, str(ROOT / "demo" / "build_demo.py"), d], env=env, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            index = (Path(d) / "index.html").read_text()
            self.assertIn("noindex", index)
            self.assertNotIn(pw, index)
            self.assertNotIn("Demo Dental", index)  # content is encrypted
            self.assertIn("Disallow: /", (Path(d) / "robots.txt").read_text())
            self.assertEqual(subprocess.run([sys.executable, str(ROOT / "demo" / "build_demo.py"), d],
                                            env=dict(os.environ, DEMO_PASSWORD="short"), capture_output=True).returncode, 2)


if __name__ == "__main__":
    unittest.main()
