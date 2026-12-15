"""Service-account key loading and token exchange. The key is never printed, logged or kept as text."""

from __future__ import annotations

import json
import os
import stat
import time
from pathlib import Path
from urllib.parse import urlencode

from .transport import Transport, check_url
from .util import REPO_ROOT, ApiError, ConfigError, SecurityError, is_inside, sanitize_text

TOKEN_GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer"  # nosec B105 (public OAuth grant name, not a secret)
_ALGS = {"RS256", "ES256"}


class Credentials:
    """Holds a parsed private-key object. repr/str reveal nothing."""

    __slots__ = ("_key", "alg", "kid", "aud", "iss", "sub", "token_uri", "client_email")

    def __init__(self, data: dict):
        from cryptography.hazmat.primitives import serialization

        try:
            if data.get("type") != "service_account":
                raise ValueError("type")
            pem = data["private_key"]
            hdr, pl = data["assertionHeaderData"], data["assertionPayloadData"]
            self.alg, self.kid = hdr["alg"], hdr["kid"]
            self.aud, self.iss, self.sub = pl["aud"], pl["iss"], pl["sub"]
            self.token_uri = data["token_uri"]
            self.client_email = data.get("client_email", self.iss)
        except (KeyError, TypeError, ValueError):
            raise ConfigError("Key file is not a valid Vendasta service-account JSON.") from None
        if self.alg not in _ALGS:
            raise ConfigError("Unsupported key algorithm.")
        try:
            check_url(self.token_uri)  # a tampered key file must not send our assertion elsewhere
        except SecurityError:
            raise SecurityError("token_uri in the key file is not a Vendasta host. Refusing to use it.") from None
        try:
            self._key = serialization.load_pem_private_key(pem.encode(), password=None)
        except Exception:
            raise ConfigError("Could not parse the private key in the key file.") from None

    def sign(self, scope: str, now: float) -> str:
        import jwt

        payload = {
            "aud": self.aud,
            "iss": self.iss,
            "sub": self.sub,
            "iat": int(now),
            "exp": int(now) + 600,
            "scope": scope,
        }
        return jwt.encode(payload, self._key, algorithm=self.alg, headers={"kid": self.kid, "alg": self.alg})

    def __repr__(self) -> str:
        return "Credentials(<redacted>)"

    __str__ = __repr__

    def __reduce__(self):  # block pickling / copying of the key
        raise TypeError("Credentials cannot be serialized.")


DEFAULT_KEY_PATH = Path.home() / ".vendasta" / "social-posting-sord.json"


def load_credentials(env=None, repo_root: Path = REPO_ROOT, default_path: Path | None = DEFAULT_KEY_PATH) -> Credentials:
    env = os.environ if env is None else env
    path, inline = env.get("VENDASTA_KEY_FILE"), env.get("VENDASTA_KEY_JSON")
    if path and inline:
        raise ConfigError("Set only one of VENDASTA_KEY_FILE (recommended) or VENDASTA_KEY_JSON, not both.")
    if not path and not inline:
        if default_path is not None and Path(default_path).exists():
            path = str(default_path)  # the place the web page saves an uploaded key
        else:
            raise ConfigError("No key added yet. Add the service account key file first.")
    if path:
        p = Path(path).expanduser()
        try:
            real = p.resolve(strict=True)
            st = real.stat()
        except OSError:
            raise ConfigError("VENDASTA_KEY_FILE does not point to a readable file.") from None
        if not stat.S_ISREG(st.st_mode):
            raise SecurityError("VENDASTA_KEY_FILE must be a regular file.")
        if is_inside(real, repo_root):
            raise SecurityError("The key file is inside the code repo. Move it outside the repo.")
        if os.name == "posix":
            if st.st_mode & 0o077:
                raise SecurityError(f"Key file permissions are too open. Run: chmod 600 '{real}'")
            if hasattr(os, "getuid") and st.st_uid != os.getuid():
                raise SecurityError("Key file must be owned by the current user.")
        if st.st_size > 16384:
            raise SecurityError("Key file is unexpectedly large.")
        raw = real.read_text(encoding="utf-8")
    else:
        raw = inline
    try:
        data = json.loads(raw)
    except ValueError:
        raise ConfigError("Key file is not valid JSON.") from None
    if not isinstance(data, dict):
        raise ConfigError("Key file is not valid.")
    return Credentials(data)


class TokenProvider:
    """Exchanges a signed assertion for a 30-minute token. Cached in memory only, per scope set."""

    def __init__(self, creds: Credentials, transport: Transport, clock=time.time):
        self._creds, self._transport, self._clock = creds, transport, clock
        self._cache: dict[str, tuple[str, float]] = {}

    def token(self, scopes) -> str:
        scope = " ".join(sorted(scopes))
        cached = self._cache.get(scope)
        now = self._clock()
        if cached and cached[1] - 120 > now:
            return cached[0]
        assertion = self._creds.sign(scope, now)
        resp = self._transport.send(
            "POST",
            self._creds.token_uri,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            form=urlencode({"grant_type": TOKEN_GRANT, "assertion": assertion}),
        )
        if resp.status != 200 or not isinstance(resp.data, dict) or "access_token" not in resp.data:
            raise ApiError(f"Token request failed (HTTP {resp.status}): {sanitize_text(resp.text, 300)}", resp.status)
        expires = float(resp.data.get("expires_in", 1800))
        self._cache[scope] = (resp.data["access_token"], now + expires)
        return resp.data["access_token"]

    def forget(self, scopes) -> None:
        self._cache.pop(" ".join(sorted(scopes)), None)
