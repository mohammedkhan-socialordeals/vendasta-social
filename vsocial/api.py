"""Vendasta operations with every safety rule enforced in code, not by convention."""

from __future__ import annotations

import json
import os
import re
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

from .audit import default_dir, private_dir
from .config import APPROVER_RE, Client, Post, check_name
from .transport import check_url
from .util import ApiError, ConfigError, PolicyError, REPO_ROOT, sanitize, sanitize_text

BASE = "https://prod.apigateway.co/grpc"
SOCIAL_SCOPES = (("business-app", "social-mcp"), ("business-app",))
READ_SCOPES = (("business-app",),)
FILES_SCOPES = (("crm",),)
EMAIL_SCOPES = [("business-app",), ("business-app", "campaigns")]
USERINFO_URL = "https://sso-api-prod.apigateway.co/oauth2/user-info"
IMAGES_URL = "https://social-posts-prod.apigateway.co/socialposts.v2.SocialPostsV2/CreateImages"
FILES_URL = "https://media-api-prod.apigateway.co/media.v3.Files/ListFiles"
RENDER_URL = "https://email-builder-template-renderer-prod.apigateway.co/renderer/v1"
TEMPLATE_URL = "https://email-builder-prod.apigateway.co/emailbuilder.v1.Templates/CreateEmailBuilderTemplate"
CAMPAIGN_URL = "https://campaigns-prod.apigateway.co/campaigns.v1.Campaigns/CreateCampaign"
STEP_URL = "https://campaigns-prod.apigateway.co/campaigns.v1.Campaigns/AddStepToCampaign"

MIN_LEAD = timedelta(minutes=15)
MAX_LEAD = timedelta(days=180)
IMAGE_SIZES = {"auto", "1024x1024", "1536x1024", "1024x1536"}
OK_DRAFT = ("success",)
OK_SCHEDULE = ("success", "in progress", "scheduled")
IMAGE_BACKOFF = (5, 15, 45)
_BAD_HTML = re.compile(r"<\s*(script|iframe|object|embed|form)\b|javascript:|\son[a-z]+\s*=", re.I)


def _norm(s) -> str:
    return re.sub(r"[\s_\-]+", " ", str(s or "")).strip().lower()


def evaluate_results(resp, ok_statuses) -> list:
    """HTTP 200 is not success. Return a list of problems; empty list means every channel was accepted."""
    problems = []
    results = resp.get("results") if isinstance(resp, dict) else None
    if not isinstance(results, list) or not results:
        return ["Response had no per-channel results[]."]
    for i, r in enumerate(results):
        status = _norm(r.get("status") if isinstance(r, dict) else "")
        err = (r.get("errorMessage") if isinstance(r, dict) else "") or ""
        if not any(status == ok or status.endswith(" " + ok) for ok in ok_statuses):
            problems.append(f"channel #{i + 1}: status '{status or 'missing'}'")
        if err:
            problems.append(f"channel #{i + 1}: {sanitize_text(str(err), 200)}")
    return problems


def find_services(data) -> list:
    """Find the list of channels (dicts with an 'ssid') anywhere in a response."""
    if isinstance(data, list):
        if data and all(isinstance(x, dict) and "ssid" in x for x in data):
            return data
        for x in data:
            found = find_services(x)
            if found:
                return found
    elif isinstance(data, dict):
        for v in data.values():
            found = find_services(v)
            if found:
                return found
    return []


class Service:
    def __init__(
        self,
        *,
        transport,
        auth_factory,
        audit,
        clients_dir: Path,
        dry_run: bool = True,
        confirm=None,
        out=print,
        sleep=time.sleep,
        clock=time.time,
        state_dir: Path | None = None,
        kill_switch: Path | None = None,
        scopes_override=None,
    ):
        self.transport, self._auth_factory, self.audit = transport, auth_factory, audit
        self.clients_dir = Path(clients_dir)
        self.dry_run, self.confirm, self.out = dry_run, confirm, out
        self.sleep, self.clock = sleep, clock
        self.state_dir = state_dir
        self.kill_switch = kill_switch if kill_switch is not None else REPO_ROOT / "DISABLED"
        self.scopes_override = tuple(scopes_override) if scopes_override else None
        self._auth = None
        self._user_id = None
        self._chan_cache: dict = {}

    # ------------------------------------------------------------------ core
    def _token_provider(self):
        if self._auth is None:
            self._auth = self._auth_factory()
        return self._auth

    def _now(self) -> datetime:
        return datetime.fromtimestamp(self.clock(), tz=timezone.utc)

    def call(self, op, client, url, body=None, scope_options=SOCIAL_SCOPES, *, method="POST",
             retry_429=0, allow_scope_fallback=True):
        check_url(url)
        if self.scopes_override:
            scope_options = (self.scopes_override,)
        parts = urlsplit(url)
        meta = {"operation": op, "account": client.account_group_id if client else None,
                "method": method, "host": parts.hostname, "path": parts.path}
        if self.dry_run:
            self.audit.log(**meta, dry_run=True)
            self.out(f"[DRY-RUN] {method} {url}\n  scopes: {[' '.join(s) for s in scope_options]}"
                     f"\n  body: {json.dumps(sanitize(body), indent=2)}")
            return {"dry_run": True}
        if os.environ.get("VSOCIAL_DISABLE") == "1" or (self.kill_switch and Path(self.kill_switch).exists()):
            raise PolicyError("Kill switch is ON (VSOCIAL_DISABLE=1 or a file named DISABLED). No live calls allowed.")
        auth = self._token_provider()
        resp, used, backoffs = None, None, 0
        try:
            options = list(scope_options) if allow_scope_fallback else [scope_options[0]]
            for idx, scopes in enumerate(options):
                while True:
                    token = auth.token(scopes)
                    resp = self.transport.send(method, url, headers={"Authorization": f"Bearer {token}"},
                                               json_body=body if method != "GET" else None)
                    if resp.status == 429 and backoffs < retry_429:
                        self.sleep(IMAGE_BACKOFF[min(backoffs, len(IMAGE_BACKOFF) - 1)])
                        backoffs += 1
                        continue
                    break
                used = scopes
                if resp.status == 403 and "scope" in resp.text.lower() and idx + 1 < len(options):
                    continue  # rejected by authorization before anything ran; try the next scope set
                break
        except ApiError as exc:
            self.audit.log(**meta, status=exc.status, outcome_unknown=exc.outcome_unknown, error=str(exc))
            raise
        if resp.status == 401:
            auth.forget(used)
        log = dict(meta, status=resp.status, scopes=" ".join(used or ()))
        if resp.status >= 400 or resp.data is None:
            self.audit.log(**log, error=sanitize_text(resp.text, 300))
            raise ApiError(f"{op} failed: HTTP {resp.status}: {sanitize_text(resp.text, 500)}", resp.status)
        self.audit.log(**log)
        return resp.data

    # ----------------------------------------------------------------- reads
    def whoami(self, client=None):
        data = self.call("userinfo", client, USERINFO_URL, method="GET", scope_options=(("profile", "email"),))
        return sanitize(data)

    def user_id(self) -> str:
        if self.dry_run:
            return "<service-account-user-id>"
        if self._user_id is None:
            data = self.call("userinfo", None, USERINFO_URL, method="GET", scope_options=(("profile", "email"),))
            for key in ("user_id", "userId", "sub", "id"):
                if isinstance(data, dict) and isinstance(data.get(key), str) and data[key]:
                    self._user_id = data[key]
                    break
            else:
                raise ApiError(f"Could not find the user id in the userinfo response. Fields seen: "
                               f"{sorted(data) if isinstance(data, dict) else type(data).__name__}")
        return self._user_id

    def list_services(self, client: Client):
        client.require("read")
        return self.call("list-services", client, f"{BASE}/v2/social-posts/list-services",
                         {"businessId": client.account_group_id}, READ_SCOPES)

    def list_drafts(self, client: Client, page_size=20, cursor=None):
        client.require("read")
        body = {"accountGroupId": client.account_group_id, "pageSize": int(page_size)}
        if cursor:
            body["cursor"] = cursor
        return self.call("drafts-list", client, f"{BASE}/v1/social-drafts/list", body, READ_SCOPES)

    def list_posts(self, client: Client, page_size=20, cursor=None):
        client.require("read")
        body = {"accountGroupId": client.account_group_id, "pageSize": int(page_size)}
        if cursor:
            body["cursor"] = cursor
        return self.call("posts-list", client, f"{BASE}/v1/social-posts/list", body, READ_SCOPES)

    def list_files(self, client: Client, path="ai-generated/images", page_size=20, cursor=None):
        client.require("read")
        if path not in ("", "ai-generated/images"):
            raise PolicyError("Only the root and ai-generated/images can be listed.")
        paging = {"pageSize": int(page_size)}
        if cursor:
            paging["cursor"] = cursor
        body = {"namespace": client.account_group_id, "path": path,
                "sortOrder": "FILE_SORT_ORDER_CREATED_DESC", "paging": paging}
        return self.call("files-list", client, FILES_URL, body, FILES_SCOPES)

    def _verified_channels(self, client: Client) -> dict:
        """Confirm every channel id really belongs to THIS client's account (never mix clients)."""
        if client.slug in self._chan_cache:
            return self._chan_cache[client.slug]
        data = self.list_services(client) if client.enabled.get("read") else self._services_unchecked(client)
        found = {s["ssid"]: str(s.get("serviceType", "")) for s in find_services(data)}
        if not self.dry_run:
            self._chan_cache[client.slug] = found
        return found

    def _services_unchecked(self, client):
        return self.call("list-services", client, f"{BASE}/v2/social-posts/list-services",
                         {"businessId": client.account_group_id}, READ_SCOPES)

    # ---------------------------------------------------------------- drafts
    def _item(self, mode, post: Post, schedule_at=None):
        has_media = bool(post.media_urls)
        mct = "MEDIA_CONTENT_TYPE_IMAGE" if has_media else "MEDIA_CONTENT_TYPE_TEXT"
        item = {"mode": mode, "type": "SOCIAL_CONTENT_TYPE_SOCIAL_POST", "text": post.text,
                "ssidTypes": [{"ssid": s, "mediaContentType": mct} for s in post.channels]}
        if has_media:
            item["media"] = [{"url": u, "mediaType": "MEDIA_TYPE_IMAGE"} for u in post.media_urls]
        if schedule_at is not None:
            item["scheduleAt"] = schedule_at.strftime("%Y-%m-%dT%H:%M:%SZ")
        return item

    def _precheck_channels(self, client: Client, post: Post):
        if self.dry_run:
            self.out("[DRY-RUN] would verify each channel belongs to this account via list-services first.")
            return
        known = self._verified_channels(client)
        for ssid in post.channels:
            if ssid not in known:
                raise PolicyError(f"Channel {ssid} is not connected to account {client.account_group_id}. "
                                  "Refusing to post.")
            if "instagram" in known[ssid].lower() and not post.media_urls:
                raise PolicyError("Instagram posts need an image.")

    def _summary(self, title, client, post, extra=()):
        lines = [f"=== {title} ===", f"Client:   {client.display_name} ({client.slug}, {client.account_group_id})",
                 f"Channels: {', '.join(post.channels)}", f"Media:    {', '.join(post.media_urls) or 'none'}",
                 f"Content id (sha256): {post.sha256[:16]}", "Text:", post.text, *extra]
        return lines

    def _confirm(self, lines, expected):
        if self.confirm is None or not self.confirm(lines, expected):
            raise PolicyError("Not confirmed. Nothing was sent.")

    def create_draft(self, client: Client, post: Post):
        client.require("drafts")
        self._precheck_channels(client, post)
        body = {"accountGroupId": client.account_group_id, "userId": self.user_id(),
                "username": "Social Ordeals Automation",
                "items": [self._item("PUBLISH_MODE_SAVE_DRAFT", post)]}
        if not self.dry_run:
            self._confirm(self._summary("CREATE DRAFT (Vendasta notifies the client)", client, post), client.slug)
        resp = self.call("draft-create", client, f"{BASE}/v1/social-content/create", body, SOCIAL_SCOPES)
        if self.dry_run:
            return resp
        problems = evaluate_results(resp, OK_DRAFT)
        self.audit.log(operation="draft-create-result", account=client.account_group_id, post=post.name,
                       ok=not problems, problems=problems)
        if problems:
            raise ApiError("Draft NOT confirmed: " + "; ".join(problems) + " (HTTP was 200 but that is not success).")
        seen = self._read_back(lambda: self.list_drafts(client, 50), post.text)
        return {"ok": True, "read_back_found": seen, "results": sanitize(resp.get("results"))}

    def _read_back(self, fetch, text):
        """True/False if the item was found; None if the read-back itself failed. Never turns a success into an error."""
        try:
            return text[:40] in json.dumps(fetch())
        except ApiError:
            return None

    # -------------------------------------------------------------- schedule
    def schedule(self, client: Client, post: Post, schedule_at: datetime, approved_by: str):
        client.require("scheduling")
        if not isinstance(approved_by, str) or not APPROVER_RE.match(approved_by or ""):
            raise PolicyError("approved_by is required: the name of the person who approved this exact post.")
        if schedule_at.tzinfo is None:
            raise PolicyError("Schedule time must include a timezone (e.g. 2026-12-20T15:00:00-08:00).")
        self._check_lead(schedule_at)
        self._precheck_channels(client, post)
        body = {"accountGroupId": client.account_group_id, "userId": self.user_id(),
                "username": "Social Ordeals Automation",
                "items": [self._item("PUBLISH_MODE_SCHEDULE", post, schedule_at.astimezone(timezone.utc))]}
        posts_dir = client.path / "posts"
        lock, receipt = posts_dir / f"{post.name}.scheduling.lock", posts_dir / f"{post.name}.receipt.json"
        if self.dry_run:
            return self.call("schedule", client, f"{BASE}/v1/social-content/create", body, SOCIAL_SCOPES,
                             allow_scope_fallback=False)
        if lock.exists() or receipt.exists():
            raise PolicyError(f"'{post.name}' was already sent for scheduling (see {lock.name}/{receipt.name}). "
                              "Check Vendasta with the 'posts' command. Delete the lock only after confirming "
                              "nothing was scheduled.")
        self._confirm(self._summary("SCHEDULE PUBLIC POST", client, post,
                                    [f"When:     {schedule_at.astimezone(timezone.utc):%Y-%m-%d %H:%M} UTC",
                                     f"Approved by: {approved_by}"]), post.name)
        self._check_lead(schedule_at)  # time passed while the human was reading
        fd = os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)  # fails if another run got here first
        with os.fdopen(fd, "w") as fh:
            fh.write(json.dumps({"started": self._now().isoformat(), "approved_by": approved_by}))
        self.audit.log(operation="schedule-attempt", account=client.account_group_id, post=post.name,
                       approved_by=approved_by, content_sha256=post.sha256,
                       schedule_at=schedule_at.astimezone(timezone.utc).isoformat())
        try:
            resp = self.call("schedule", client, f"{BASE}/v1/social-content/create", body, SOCIAL_SCOPES,
                             allow_scope_fallback=False)  # exactly one attempt, never retried
        except ApiError as exc:
            if exc.status is not None and 400 <= exc.status < 500:
                lock.unlink(missing_ok=True)  # definitively rejected, nothing scheduled
                raise
            raise ApiError(f"{exc} The post MAY have been scheduled. Lock kept. Check with the 'posts' command "
                           "before doing anything else.", exc.status, True) from None
        problems = evaluate_results(resp, OK_SCHEDULE)
        receipt.write_text(json.dumps({
            "post": post.name, "content_sha256": post.sha256, "approved_by": approved_by,
            "schedule_at_utc": schedule_at.astimezone(timezone.utc).isoformat(),
            "recorded_at": self._now().isoformat(), "ok": not problems, "problems": problems,
            "results": sanitize(resp.get("results")) if isinstance(resp, dict) else None}, indent=2),
            encoding="utf-8")
        self.audit.log(operation="schedule-result", account=client.account_group_id, post=post.name,
                       ok=not problems, problems=problems)
        if problems:
            raise ApiError("Schedule NOT confirmed: " + "; ".join(problems) + " Lock kept. Check the 'posts' "
                           "command before trying again.")
        seen = self._read_back(lambda: self.list_posts(client, 50), post.text)
        return {"ok": True, "read_back_found": seen, "receipt": receipt.name}

    def _check_lead(self, when: datetime):
        delta = when.astimezone(timezone.utc) - self._now()
        if delta < MIN_LEAD:
            raise PolicyError("Schedule time must be at least 15 minutes from now.")
        if delta > MAX_LEAD:
            raise PolicyError("Schedule time is more than 180 days away. Check the date.")

    # ---------------------------------------------------------------- images
    def _reserve_image(self, client: Client) -> int:
        cap = min(max(int(os.environ.get("VSOCIAL_IMAGE_DAILY_CAP", "20")), 1), 50)
        state = private_dir(self.state_dir or default_dir("VSOCIAL_STATE_DIR", "state"))
        path = state / f"images-{client.account_group_id}-{self._now():%Y%m%d}.count"
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            try:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX)
            except ImportError:  # Windows
                pass
            raw = os.read(fd, 32).decode() or "0"
            used = int(raw) if raw.isdigit() else 0
            if used >= cap:
                raise PolicyError(f"Daily image cap reached for this account ({used}/{cap}).")
            os.lseek(fd, 0, os.SEEK_SET)
            os.ftruncate(fd, 0)
            os.write(fd, str(used + 1).encode())
            return used + 1
        finally:
            os.close(fd)

    def generate_image(self, client: Client, prompt: str, size="auto"):
        client.require("images")
        if not isinstance(prompt, str) or not prompt.strip() or len(prompt) > 2000:
            raise ConfigError("Prompt must be 1-2000 characters.")
        if size not in IMAGE_SIZES:
            raise ConfigError(f"size must be one of {sorted(IMAGE_SIZES)}")
        body = {"businessId": client.account_group_id, "prompt": prompt, "imageAmount": 1, "size": size,
                "quality": "medium", "metadata": [{"name": "sm_context", "value": "single-location"}]}
        if self.dry_run:
            return self.call("image-generate", client, IMAGES_URL, body, SOCIAL_SCOPES)
        self._confirm(["=== GENERATE 1 IMAGE (uses the daily quota) ===",
                       f"Client: {client.display_name} ({client.slug})", f"Prompt: {prompt}"], client.slug)
        n = self._reserve_image(client)
        resp = self.call("image-generate", client, IMAGES_URL, body, SOCIAL_SCOPES, retry_429=3)
        images = resp.get("generatedImages") if isinstance(resp, dict) else None
        urls = [i.get("url") for i in (images or []) if isinstance(i, dict) and isinstance(i.get("url"), str)]
        if not urls:
            raise ApiError("No image URL in the response.")
        for u in urls:
            if not u.startswith("https://"):
                raise ApiError("Image URL was not https. Discarded.")
        record = {"createdId": resp.get("createdId"), "urls": urls, "prompt": prompt, "size": size,
                  "created_at": self._now().isoformat()}  # base64 copy is deliberately dropped
        folder = client.path / "images"
        stem = re.sub(r"[^A-Za-z0-9_-]", "", str(record["createdId"] or uuid.uuid4().hex))[:40] or uuid.uuid4().hex
        (folder / f"{stem}.json").write_text(json.dumps(record, indent=2), encoding="utf-8")
        record["images_used_today"] = n
        return record

    # ----------------------------------------------------------------- email
    def create_email_draft(self, client: Client, name: str, template_file: Path | None):
        """Experimental (internal Vendasta calls). Creates a DRAFT campaign with no recipients. Never sends."""
        client.require("email")
        check_name(name)
        spec_path = client.path / "emails" / f"{name}.json"
        spec = json.loads(spec_path.read_text(encoding="utf-8")) if spec_path.is_file() else None
        if not isinstance(spec, dict) or set(spec) - {"name", "subject", "preview_text", "html_file"}:
            raise ConfigError(f"emails/{name}.json missing or has unknown fields.")
        html_path = (client.path / "emails" / str(spec.get("html_file", ""))).resolve()
        if html_path.parent != (client.path / "emails").resolve() or not html_path.is_file():
            raise ConfigError("html_file must be a file inside the client's emails folder.")
        html = html_path.read_text(encoding="utf-8")
        if len(html) > 200_000 or _BAD_HTML.search(html):
            raise ConfigError("Email HTML is too large or contains script/iframe/form/event-handler content.")
        for key in ("name", "subject", "preview_text"):
            if not isinstance(spec.get(key), str) or not spec[key].strip() or len(spec[key]) > 200:
                raise ConfigError(f"emails/{name}.json: '{key}' must be 1-200 characters.")
        setup = {}
        if template_file is not None:
            captured = json.loads(Path(template_file).read_text(encoding="utf-8"))
            setup = captured.get("emailSetup") if isinstance(captured, dict) else None
            if not isinstance(setup, dict):
                raise ConfigError("Template file must contain an 'emailSetup' object captured from the Business App.")
        elif not self.dry_run:
            raise ConfigError("--template-json is required for a live run (copy a real template from the Business "
                              "App email builder; do not invent emailSetup).")
        template = {"subjectLine": spec["subject"], "name": spec["name"], "previewText": spec["preview_text"],
                    "emailSetup": setup,
                    "emailContentBlocks": [{"type": "html", "showPadding": False, "content": {"rawHtml": html}}],
                    "basicSetupValid": True}
        ag = client.account_group_id
        scopes = list(EMAIL_SCOPES)
        if os.environ.get("VSOCIAL_ALLOW_ADMIN_SCOPE") == "1":
            scopes.append(("admin",))
        if self.dry_run:
            self.call("email-render", client, RENDER_URL, template, scopes)
            template_id = "EMAIL-BUILDER-<uuid>"
            self.call("email-template-save", client, TEMPLATE_URL, self._template_body(ag, template_id, template, "<rendered>"), scopes)
            sender = {"type": "SENDER_TYPE_BUSINESS", "id": ag}
            self.call("campaign-create", client, CAMPAIGN_URL, {"sender": sender, "focus": "FOCUSES_NONE", "name": spec["name"], "locale": "en"}, scopes)
            return self.call("campaign-add-step", client, STEP_URL, {"campaignId": "<campaignId>", "stepType": "CAMPAIGN_STEP_TYPE_EMAIL", "contentId": template_id, "sender": sender, "name": spec["name"]}, scopes)
        self._confirm(["=== CREATE DRAFT EMAIL CAMPAIGN (no recipients, will NOT send) ===",
                       f"Client: {client.display_name} ({client.slug})", f"Name: {spec['name']}",
                       f"Subject: {spec['subject']}", f"HTML size: {len(html)} chars"], client.slug)
        rendered = self.call("email-render", client, RENDER_URL, template, scopes)
        raw = rendered.get("raw") if isinstance(rendered, dict) else None
        if not isinstance(raw, str) or "<html" not in raw.lower():
            raise ApiError("Render step did not return HTML. Stopped before creating anything.")
        template_id = f"EMAIL-BUILDER-{uuid.uuid4()}"
        self.call("email-template-save", client, TEMPLATE_URL, self._template_body(ag, template_id, template, raw), scopes)
        sender = {"type": "SENDER_TYPE_BUSINESS", "id": ag}
        camp = self.call("campaign-create", client, CAMPAIGN_URL,
                         {"sender": sender, "focus": "FOCUSES_NONE", "name": spec["name"], "locale": "en"}, scopes)
        cid = camp.get("campaignId") if isinstance(camp, dict) else None
        if not cid:
            raise ApiError("CreateCampaign returned no campaignId.")
        try:
            self.call("campaign-add-step", client, STEP_URL, {"campaignId": cid, "stepType": "CAMPAIGN_STEP_TYPE_EMAIL",
                                                           "contentId": template_id, "sender": sender, "name": spec["name"]}, scopes)
        except ApiError as exc:
            raise ApiError(f"{exc} An EMPTY campaign {cid} now exists in Vendasta. Delete it in the app.", exc.status) from None
        return {"ok": True, "campaignId": cid, "templateId": template_id, "note": "Draft only. Sending is a human click in the app."}

    @staticmethod
    def _template_body(ag, template_id, template, rendered):
        return {"ownerType": "OWNER_TYPE_ACCOUNT_GROUP", "ownerId": ag, "appNamespace": "campaigns",
                "templateId": template_id, "templateDisplayName": template["name"],
                "templateJson": json.dumps(template), "templateHtml": rendered,
                "templateSubject": template["subjectLine"]}
