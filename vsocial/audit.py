"""Append-only JSON-lines audit log. Never receives secrets, post text or base64 images."""

from __future__ import annotations

import getpass
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from .util import REPO_ROOT, SecurityError, is_inside, sanitize


def default_dir(env_name: str, leaf: str) -> Path:
    raw = os.environ.get(env_name)
    return Path(raw).expanduser() if raw else Path.home() / ".vsocial" / leaf


def private_dir(path: Path) -> Path:
    path = Path(path)
    if is_inside(path, REPO_ROOT):
        raise SecurityError(f"{path} is inside the code repo. Logs and state must live outside it.")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    return path


class Audit:
    def __init__(self, directory: Path | None = None):
        self.dir = private_dir(directory or default_dir("VSOCIAL_LOG_DIR", "logs"))
        try:
            self.actor = getpass.getuser()
        except Exception:  # pragma: no cover
            self.actor = "unknown"

    def log(self, **fields) -> None:
        now = datetime.now(timezone.utc)
        entry = {"ts": now.isoformat(timespec="seconds"), "actor": self.actor}
        entry.update(sanitize(fields))
        line = json.dumps(entry, sort_keys=True, default=str) + "\n"
        path = self.dir / f"audit-{now:%Y-%m-%d}.jsonl"
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(fd, line.encode("utf-8"))
        finally:
            os.close(fd)
