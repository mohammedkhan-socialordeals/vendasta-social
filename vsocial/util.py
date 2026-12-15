"""Errors, redaction and small helpers shared by every module."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any


class VSocialError(Exception):
    """Base error. Messages must never contain secrets."""


class ConfigError(VSocialError):
    pass


class SecurityError(VSocialError):
    pass


class PolicyError(VSocialError):
    """A safety rule (allowlist, lead time, approval, cap, kill switch) blocked the action."""


class ApiError(VSocialError):
    def __init__(self, message: str, status: int | None = None, outcome_unknown: bool = False):
        super().__init__(message)
        self.status = status
        self.outcome_unknown = outcome_unknown


_SENSITIVE_KEY = re.compile(r"token|secret|private|authorization|password|assertion|api[-_]?key|credential", re.I)
_KEY_ALLOW = {"nextpagetoken", "next_page_token", "pagetoken", "page_token", "cursor", "nextcursor", "next_cursor"}
_BASE64ISH = re.compile(r"^[A-Za-z0-9+/=_\-\s]{400,}$")
_JWTISH = re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*")
_PEM = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
_MAX_STR = 1500


def sanitize(obj: Any, _depth: int = 0) -> Any:
    """Return a copy that is safe to print or log: no secrets, no base64 blobs, no huge strings."""
    if _depth > 12:
        return "<too deep>"
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            ks = str(k)
            if _SENSITIVE_KEY.search(ks) and ks.lower() not in _KEY_ALLOW:
                out[ks] = "<redacted>"
            else:
                out[ks] = sanitize(v, _depth + 1)
        return out
    if isinstance(obj, (list, tuple)):
        items = [sanitize(v, _depth + 1) for v in list(obj)[:50]]
        if len(obj) > 50:
            items.append(f"<{len(obj) - 50} more items omitted>")
        return items
    if isinstance(obj, str):
        if _PEM.search(obj) or _JWTISH.search(obj):
            return "<redacted>"
        if len(obj) > _MAX_STR or _BASE64ISH.match(obj):
            return f"<omitted {len(obj)} chars>"
        return obj
    return obj


def sanitize_text(text: str, limit: int = 600) -> str:
    """Sanitize free text such as an HTTP error body."""
    text = _JWTISH.sub("<redacted>", text or "")
    text = _PEM.sub("<redacted>", text)
    text = re.sub(r"[A-Za-z0-9+/=_\-]{200,}", "<omitted blob>", text)
    return text[:limit]


def is_inside(path: Path, root: Path) -> bool:
    try:
        Path(path).resolve().relative_to(Path(root).resolve())
        return True
    except ValueError:
        return False


REPO_ROOT = Path(__file__).resolve().parent.parent
