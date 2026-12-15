"""Per-client folders, the per-client allowlist (everything OFF by default) and input validation."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from .util import REPO_ROOT, ConfigError, PolicyError

CAPS = ("read", "drafts", "scheduling", "images", "email")
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,48}$")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,60}$")
AG_RE = re.compile(r"^AG-[A-Z0-9]{6,20}$")
SSID_RE = re.compile(r"^[A-Z]{2,5}-[A-Za-z0-9_.:\-]{3,200}$")
APPROVER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._@'\-]{1,79}$")
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
MAX_JSON_BYTES = 256 * 1024
DEFAULT_CLIENTS_DIR = REPO_ROOT / "clients"


def check_slug(slug: str) -> str:
    if not isinstance(slug, str) or not SLUG_RE.match(slug):
        raise ConfigError("Client slug must be lowercase letters, numbers and hyphens (2-49 chars).")
    return slug


def check_name(name: str) -> str:
    if not isinstance(name, str) or not NAME_RE.match(name):
        raise ConfigError("Names must be lowercase letters, numbers, hyphens or underscores (2-61 chars).")
    return name


def check_media_url(url: str) -> str:
    p = urlsplit(url)
    if (
        p.scheme != "https"
        or not p.hostname
        or p.username
        or p.password
        or len(url) > 2048
        or re.match(r"^[0-9.]+$|^\[", p.hostname)
    ):
        raise ConfigError("Media URLs must be https links with a normal host name.")
    return url


def _read_json(path: Path) -> dict:
    if not path.is_file() or path.is_symlink():
        raise ConfigError(f"Missing or unsafe file: {path.name}")
    if path.stat().st_size > MAX_JSON_BYTES:
        raise ConfigError(f"{path.name} is too large.")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except ValueError:
        raise ConfigError(f"{path.name} is not valid JSON.") from None
    if not isinstance(data, dict):
        raise ConfigError(f"{path.name} must contain a JSON object.")
    return data


def _only_keys(data: dict, allowed: set, what: str) -> None:
    extra = set(data) - allowed
    if extra:
        raise ConfigError(f"Unknown field(s) in {what}: {', '.join(sorted(extra))}")


@dataclass(frozen=True)
class Client:
    slug: str
    account_group_id: str
    display_name: str
    enabled: dict
    path: Path

    def require(self, cap: str) -> None:
        if cap not in CAPS:
            raise PolicyError(f"Unknown capability: {cap}")
        if self.enabled.get(cap) is not True:
            raise PolicyError(
                f"'{cap}' is OFF for client '{self.slug}'. Enable it in clients/{self.slug}/client.json "
                "through a reviewed pull request."
            )


def load_client(slug: str, clients_dir: Path = DEFAULT_CLIENTS_DIR) -> Client:
    check_slug(slug)
    root = Path(clients_dir).resolve()
    folder = (root / slug).resolve()
    if folder.parent != root or not folder.is_dir():
        raise ConfigError(f"No client folder for '{slug}'.")
    data = _read_json(folder / "client.json")
    _only_keys(data, {"slug", "display_name", "account_group_id", "enabled"}, "client.json")
    if data.get("slug") != slug:
        raise ConfigError("client.json slug does not match its folder name.")
    ag = data.get("account_group_id")
    if not isinstance(ag, str) or not AG_RE.match(ag):
        raise ConfigError("account_group_id must look like AG-XXXXXXXXXX.")
    enabled_in = data.get("enabled", {})
    if not isinstance(enabled_in, dict):
        raise ConfigError("'enabled' must be an object.")
    _only_keys(enabled_in, set(CAPS), "client.json 'enabled'")
    enabled = {}
    for cap in CAPS:
        v = enabled_in.get(cap, False)
        if not isinstance(v, bool):
            raise ConfigError(f"enabled.{cap} must be true or false.")
        enabled[cap] = v
    _assert_unique_accounts(root, slug, ag)
    return Client(slug, ag, str(data.get("display_name", slug))[:80], enabled, folder)


def _assert_unique_accounts(root: Path, slug: str, ag: str) -> None:
    """Two folders pointing at one account is how content gets mixed up. Refuse it."""
    for other in root.iterdir():
        f = other / "client.json"
        if other.name == slug or other.name.startswith("_") or not f.is_file():
            continue
        try:
            if json.loads(f.read_text(encoding="utf-8")).get("account_group_id") == ag:
                raise ConfigError(f"account {ag} is configured in two client folders ('{slug}' and '{other.name}').")
        except ValueError:
            continue


def init_client(slug: str, account_group_id: str, display_name: str, clients_dir: Path = DEFAULT_CLIENTS_DIR) -> Path:
    check_slug(slug)
    if not AG_RE.match(account_group_id):
        raise ConfigError("account_group_id must look like AG-XXXXXXXXXX.")
    root = Path(clients_dir)
    root.mkdir(parents=True, exist_ok=True)
    folder = root / slug
    if folder.exists():
        raise ConfigError(f"clients/{slug} already exists.")
    for sub in ("posts", "images", "emails"):
        (folder / sub).mkdir(parents=True)
        (folder / sub / ".gitkeep").write_text("")
    cfg = {
        "slug": slug,
        "display_name": display_name[:80],
        "account_group_id": account_group_id,
        "enabled": {c: False for c in CAPS},
    }
    (folder / "client.json").write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    return folder


@dataclass(frozen=True)
class Post:
    name: str
    text: str
    channels: tuple
    media_urls: tuple = field(default_factory=tuple)
    sha256: str = ""


def load_post(client: Client, name: str) -> Post:
    check_name(name)
    data = _read_json(client.path / "posts" / f"{name}.json")
    _only_keys(data, {"text", "channels", "media_urls"}, f"{name}.json")
    text = data.get("text")
    if not isinstance(text, str) or not text.strip() or len(text) > 5000 or _CTRL.search(text):
        raise ConfigError("Post text must be 1-5000 characters with no control characters.")
    channels = data.get("channels")
    if not isinstance(channels, list) or not (1 <= len(channels) <= 10):
        raise ConfigError("channels must be a list of 1-10 channel ids (ssid).")
    for c in channels:
        if not isinstance(c, str) or not SSID_RE.match(c):
            raise ConfigError(f"Bad channel id: {str(c)[:40]}")
    if len(set(channels)) != len(channels):
        raise ConfigError("Duplicate channel ids.")
    media = data.get("media_urls", [])
    if not isinstance(media, list) or len(media) > 10:
        raise ConfigError("media_urls must be a list of up to 10 https URLs.")
    for u in media:
        check_media_url(u)
    canon = json.dumps({"text": text, "channels": channels, "media_urls": media}, sort_keys=True)
    return Post(name, text, tuple(channels), tuple(media), hashlib.sha256(canon.encode()).hexdigest())


HASHTAG_RE = re.compile(r"^#[A-Za-z0-9_]{2,60}$")
PROFILE_TEXT = {"business_name": 120, "website": 200, "location": 200, "audience": 400, "tone": 300,
                "summary": 1500, "compliance_notes": 1500}
PROFILE_LISTS = {"services": (30, 120), "hashtags_always": (15, 61), "hashtags_never": (30, 61), "avoid": (30, 200)}


def clean_profile(data: dict) -> dict:
    """Validate a client profile (business facts + writing rules). Unknown fields are rejected."""
    _only_keys(data, set(PROFILE_TEXT) | set(PROFILE_LISTS), "profile.json")
    out = {}
    for key, limit in PROFILE_TEXT.items():
        v = data.get(key, "")
        if not isinstance(v, str) or len(v) > limit or _CTRL.search(v.replace("\n", " ")):
            raise ConfigError(f"profile '{key}' must be text up to {limit} characters.")
        out[key] = v.strip()
    for key, (count, width) in PROFILE_LISTS.items():
        v = data.get(key, [])
        if not isinstance(v, list) or len(v) > count:
            raise ConfigError(f"profile '{key}' must be a list of up to {count} items.")
        items = []
        for x in v:
            if not isinstance(x, str) or not x.strip() or len(x) > width or _CTRL.search(x):
                raise ConfigError(f"profile '{key}' has a bad item.")
            x = x.strip()
            if key.startswith("hashtags") and not HASHTAG_RE.match(x):
                raise ConfigError(f"'{x[:30]}' is not a valid hashtag (letters, numbers, underscore, starts with #).")
            items.append(x)
        out[key] = items
    return out


def load_profile(client: Client) -> dict | None:
    path = client.path / "profile.json"
    if not path.exists():
        return None
    return clean_profile(_read_json(path))
