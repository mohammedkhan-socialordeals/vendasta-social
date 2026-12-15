"""Command line. Dry-run is the default; nothing is sent unless you pass --live."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

from .api import Service
from .audit import Audit
from .auth import TokenProvider, load_credentials
from .config import DEFAULT_CLIENTS_DIR, init_client, load_client, load_post
from .transport import Transport
from .util import VSocialError, sanitize


def tty_confirm(lines, expected) -> bool:
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise VSocialError("Writes need an interactive terminal so a person can confirm them.")
    print("\n" + "\n".join(lines) + "\n")
    return input(f"Type  {expected}  to proceed (anything else cancels): ").strip() == expected


def build_parser():
    live = argparse.ArgumentParser(add_help=False)
    live.add_argument("--live", action="store_true", default=argparse.SUPPRESS,
                      help="actually send requests (default is dry-run)")
    client = argparse.ArgumentParser(add_help=False)
    client.add_argument("--client", required=True, help="client folder name, e.g. acme-dental")
    p = argparse.ArgumentParser(prog="vsocial", description=__doc__)
    p.add_argument("--live", action="store_true", help="actually send requests (default is dry-run)")
    p.add_argument("--clients-dir", type=Path, default=DEFAULT_CLIENTS_DIR)
    p.add_argument("--scopes", help="space-separated scope override, e.g. 'business-app'")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check", help="offline self-test: config + key file (no network)")
    sub.add_parser("serve", help="run the hosted version (settings come from environment variables)")
    sub.add_parser("hash-password", help="make the hashed team password for the hosted version")
    u = sub.add_parser("ui", help="open the local setup and posting web page (127.0.0.1 only)")
    u.add_argument("--port", type=int, default=8765)
    u.add_argument("--no-open", action="store_true", help="do not open the browser automatically")
    s = sub.add_parser("init-client", help="create a client folder (everything OFF)")
    s.add_argument("--slug", required=True)
    s.add_argument("--account-group-id", required=True)
    s.add_argument("--name", required=True)
    sub.add_parser("whoami", parents=[live], help="show the service account identity")
    for name, hlp in (("channels", "list connected social channels"), ("drafts", "list drafts"),
                      ("posts", "list scheduled/published posts"), ("files", "list the AI image library"),
                      ("readonly-check", "run all read-only calls for one client")):
        sub.add_parser(name, parents=[live, client], help=hlp)
    s = sub.add_parser("draft", parents=[live, client], help="create a draft from posts/NAME.json")
    s.add_argument("--post", required=True)
    s = sub.add_parser("schedule", parents=[live, client], help="schedule posts/NAME.json")
    s.add_argument("--post", required=True)
    s.add_argument("--at", required=True, help="ISO time with timezone, e.g. 2026-12-20T15:00:00-08:00")
    s.add_argument("--approved-by", required=True)
    s = sub.add_parser("image", parents=[live, client], help="generate one AI image")
    s.add_argument("--prompt", required=True)
    s.add_argument("--size", default="auto")
    s = sub.add_parser("email", parents=[live, client], help="(experimental) create a DRAFT email campaign")
    s.add_argument("--email", required=True, help="name of emails/NAME.json")
    s.add_argument("--template-json", type=Path)
    return p


def _show(obj):
    print(json.dumps(sanitize(obj), indent=2))


def run(args, transport=None, confirm=tty_confirm, audit=None, out=print) -> int:
    if args.cmd == "check":
        creds = load_credentials()
        print(f"OK: key file loaded and validated (kid {creds.kid[:8]}..., alg {creds.alg}). Key not printed.")
        clients = [d.name for d in Path(args.clients_dir).iterdir() if (d / "client.json").is_file() and not d.name.startswith("_")] \
            if Path(args.clients_dir).is_dir() else []
        for slug in clients:
            c = load_client(slug, args.clients_dir)
            on = [k for k, v in c.enabled.items() if v] or ["nothing"]
            print(f"OK: client {slug}: enabled = {', '.join(on)}")
        return 0
    if args.cmd == "serve":
        from .web import serve_web

        serve_web()
        return 0
    if args.cmd == "hash-password":
        from .web import hash_password_cli

        return hash_password_cli()
    if args.cmd == "ui":
        from .ui import serve

        serve(args.port, not args.no_open, args.clients_dir)
        return 0
    if args.cmd == "init-client":
        folder = init_client(args.slug, args.account_group_id, args.name, args.clients_dir)
        print(f"Created {folder}. All capabilities are OFF. Turn them on through a reviewed pull request.")
        return 0
    live = bool(getattr(args, "live", False))
    transport = transport or Transport()
    svc = Service(transport=transport, auth_factory=lambda: TokenProvider(load_credentials(), transport),
                  audit=audit or Audit(), clients_dir=args.clients_dir, dry_run=not live, confirm=confirm,
                  out=out, scopes_override=args.scopes.split() if args.scopes else None)
    if not live:
        print("DRY-RUN: nothing will be sent. Add --live to send.\n")
    if args.cmd == "whoami":
        _show(svc.whoami())
        return 0
    client = load_client(args.client, args.clients_dir)
    if args.cmd == "channels":
        _show(svc.list_services(client))
    elif args.cmd == "drafts":
        _show(svc.list_drafts(client))
    elif args.cmd == "posts":
        _show(svc.list_posts(client))
    elif args.cmd == "files":
        _show(svc.list_files(client))
    elif args.cmd == "readonly-check":
        for label, fn in (("whoami", lambda: svc.whoami(client)), ("channels", lambda: svc.list_services(client)),
                          ("drafts", lambda: svc.list_drafts(client)), ("files", lambda: svc.list_files(client))):
            print(f"\n## {label}")
            _show(fn())
    elif args.cmd == "draft":
        _show(svc.create_draft(client, load_post(client, args.post)))
    elif args.cmd == "schedule":
        when = datetime.fromisoformat(args.at.replace("Z", "+00:00"))
        _show(svc.schedule(client, load_post(client, args.post), when, args.approved_by))
    elif args.cmd == "image":
        _show(svc.generate_image(client, args.prompt, args.size))
    elif args.cmd == "email":
        _show(svc.create_email_draft(client, args.email, args.template_json))
    return 0


def main(argv=None) -> int:
    import os

    os.umask(0o077)
    try:  # no core dumps that could contain key material
        import resource

        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ImportError, ValueError, OSError):
        pass
    try:
        return run(build_parser().parse_args(argv))
    except VSocialError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:  # e.g. bad --at format
        print(f"ERROR: invalid value: {exc}", file=sys.stderr)
        return 2
