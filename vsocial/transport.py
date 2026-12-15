"""The only code that touches the network. Locked to Vendasta hosts over HTTPS, no redirects."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from .util import ApiError, SecurityError, sanitize_text

ALLOWED_HOSTS = frozenset(
    {
        "prod.apigateway.co",
        "sso-api-prod.apigateway.co",
        "social-posts-prod.apigateway.co",
        "media-api-prod.apigateway.co",
        "email-builder-template-renderer-prod.apigateway.co",
        "email-builder-prod.apigateway.co",
        "campaigns-prod.apigateway.co",
    }
)
MAX_RESPONSE_BYTES = 25 * 1024 * 1024


def check_url(url: str) -> str:
    """Refuse anything that is not https to a known Vendasta host. Stops token leaks and SSRF."""
    parts = urlsplit(url)
    if parts.scheme != "https":
        raise SecurityError("Only https URLs are allowed.")
    if parts.username or parts.password or parts.port not in (None, 443):
        raise SecurityError("URLs with credentials or custom ports are not allowed.")
    if (parts.hostname or "").lower() not in ALLOWED_HOSTS:
        raise SecurityError(f"Host not on the allowlist: {parts.hostname}")
    return url


@dataclass
class Response:
    status: int
    data: Any
    text: str


class Transport:
    def __init__(self, session=None, timeout=(5, 60)):
        if session is None:
            import requests

            session = requests.Session()
        self.session = session
        self.timeout = timeout

    def send(self, method: str, url: str, headers=None, json_body=None, form=None) -> Response:
        check_url(url)
        hdrs = {"User-Agent": "vsocial/1.0", "Accept": "application/json"}
        hdrs.update(headers or {})
        try:
            resp = self.session.request(
                method,
                url,
                headers=hdrs,
                json=json_body,
                data=form,
                timeout=self.timeout,
                allow_redirects=False,  # a redirect could carry the bearer token elsewhere
                stream=True,
            )
            chunks, size = [], 0
            for chunk in resp.iter_content(65536):
                size += len(chunk)
                if size > MAX_RESPONSE_BYTES:
                    resp.close()
                    raise ApiError("Response too large; aborted.", resp.status_code, outcome_unknown=True)
                chunks.append(chunk)
            raw = b"".join(chunks)
        except ApiError:
            raise
        except Exception as exc:  # network errors: the server may or may not have acted
            raise ApiError(f"Network error ({type(exc).__name__}). Outcome unknown.", None, outcome_unknown=True)
        if 300 <= resp.status_code < 400:
            raise ApiError("Unexpected redirect refused.", resp.status_code)
        text = raw.decode("utf-8", "replace")
        try:
            data = json.loads(text) if text.strip() else {}
        except ValueError:
            data = None
        return Response(resp.status_code, data, sanitize_text(text, 4000) if data is None else text)
