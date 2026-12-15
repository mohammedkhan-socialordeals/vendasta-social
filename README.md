# Vendasta Social Tool (vsocial)

Lets Social Ordeals stage social posts, AI images and Campaigns Pro draft emails for clients through Vendasta's API, with safety rules enforced in code.

## What Kenny asked for, and where it lives

| Request | Where |
|---|---|
| GitHub repo + one folder per client | This repo. `clients/<client-slug>/` holds `client.json`, `posts/`, `images/`, `emails/` |
| API wrapper, one function per call | `vsocial/api.py` (`list_services`, `list_drafts`, `list_posts`, `list_files`, `create_draft`, `schedule`, `generate_image`, `create_email_draft`) |
| Key kept out of chat, code, repos, logs | `vsocial/auth.py` reads it from a file path outside the repo (or an env var) |
| Per-client allowlist, off by default | `clients/<slug>/client.json` `enabled` block |
| `approved_by` on every schedule | Required by `schedule`; saved in a receipt and the audit log |
| 15-minute minimum lead time | Checked twice: before the confirmation and right before sending |
| No automatic retries on scheduling | One attempt only; a lock file stops accidental repeats |
| Dry-run mode | **The default.** Nothing is sent unless you add `--live` |

Blog posts are intentionally not included. Brett's notes say the blog scheduling calls are unreliable.

---

## Security model

- **Key**: read from `VENDASTA_KEY_FILE`. The tool refuses to run if the file is inside the repo, readable by other users, owned by someone else, or if its `token_uri` is not a Vendasta host. The key is parsed into memory and never printed, logged, pickled or placed in an error message.
- **Network**: HTTPS only, to 7 named Vendasta hosts. Redirects are refused (they could carry the token elsewhere). Certificates are always verified.
- **Tokens**: kept in memory only, per scope set, refreshed before the 30-minute expiry.
- **Allowlist**: every capability (`read`, `drafts`, `scheduling`, `images`, `email`) is OFF for every client until someone changes `client.json`. Unknown fields are rejected. Two folders pointing to one account are rejected.
- **No cross-client mixing**: the account ID comes only from the client's folder, never from the command line. Before any post, the tool asks Vendasta which channels the account has and refuses channel IDs that are not on it.
- **Human confirmation**: every write needs a person at a real terminal to type a confirmation (the post's name for scheduling, the client name otherwise). It cannot be run from a script or by Claude unattended.
- **Success checking**: HTTP 200 is not treated as success. Every channel result must be accepted with an empty error, then the tool reads the item back.
- **Logs**: `~/.vsocial/logs/` (outside the repo, owner-only). They hold time, who ran it, operation, account, HTTP status and per-channel results. They never hold post text, tokens or base64 images.
- **Limits**: image prompts at 2000 characters, a daily image cap per account (default 20, maximum 50), size limits on posts, email HTML and responses.
- **Email HTML**: rejected if it contains script, iframe, form, object, embed, `javascript:` or `on...=` handlers.
- **Kill switch**: create a file named `DISABLED` in the repo folder, or set `VSOCIAL_DISABLE=1`, and all live calls stop.
- **Tests**: 76 automated tests cover each rule above, including checks that the tool fails safe.

What this cannot protect against: someone who already controls the computer where the key lives, or a stolen GitHub account that can approve its own pull requests. The steps below reduce both risks.

---

## The web page (easiest way to use this)

```
./run-ui.sh          # Mac/Linux. Windows: double-click run-ui.bat
```
This sets up Python, starts the page on **your own computer only** (`127.0.0.1`) and opens it in your browser. The Setup tab walks through: create the service account, **upload the key file** (it is saved to `~/.vendasta/` with owner-only permissions and never shown again), add a client, switch features on, and test the connection. The Create & post tab lets you pick channels, write the post, generate an image, preview, save a draft and schedule. Activity shows the audit log.

### Claude writes the posts, a person approves them
Ask Claude (with this repo open): "Fill in the profile for <client> and write 5 posts." Claude saves `clients/<slug>/profile.json` and draft files in `clients/<slug>/posts/`, following `docs/WRITING_POSTS.md`. Open the page, review each post, correct the profile if anything is wrong, add the image, then preview, draft and schedule. Claude never schedules anything itself, and the page never calls an AI service, so no extra key is needed.

**Why it is not a shared web link:** a hosted page cannot safely hold the service-account key, and a browser tab cannot call Vendasta's API directly. So each person who uses it runs it on their own computer. To share it with a colleague:
1. Add them as a collaborator on this **private** GitHub repo.
2. They clone it and run `./run-ui.sh`.
3. They get the key file from the team password manager and upload it on the Setup tab (or you run the tool once on a shared web-team machine instead, which keeps the key in one place).

The page has the same safety rules as the command line: everything is off per client until `client.json` is changed through a reviewed pull request (the page cannot turn features on), nothing is sent without a typed confirmation, scheduling needs the approver's name and a time at least 15 minutes away, and it is locked to your computer by an access code in the link printed in the terminal, a host check, and a strict content policy.

---

## Hosted version (one link for the whole team)

For a company link instead of installing on each computer, the web team deploys the app on a small server. Colleagues open `https://<your-domain>`, enter their name and the **team password**, upload the Vendasta key (it stays on the server), add clients, write **several posts at once** (up to 62, about a month) or import a CSV plan, give each a date and time (or save it as a draft) and send them all to Vendasta. Vendasta publishes each scheduled post at its time.

Step-by-step for the web team: [`deploy/DEPLOY.md`](deploy/DEPLOY.md). Protections: HTTPS only, slow password hashing, lockout after 5 wrong passwords, short sessions, CSRF and Host/Origin checks, strict content policy, `noindex`, the name typed at sign-in recorded in the audit log, a kill switch, and the same allowlist, dry-run, approval and no-retry rules as everything else. A shared password cannot prove who did what, so keep it inside the team.

---

## What you need

1. A Partner Center admin with the **Can create and manage admins** permission (to create the service account).
2. A computer or server to run this on. **Recommended:** one locked-down machine owned by the web team (Mac or Linux). Account managers send post files by pull request and the web team runs them, so the key is stored in one place only.
3. Python 3.10 or newer (`python3 --version`).
4. A GitHub organization account, with the ability to make a **private** repo.
5. A team password manager (1Password, Bitwarden or similar) for the backup copy of the key.
6. One **test** client account in Vendasta where a mistake is harmless, with at least one social channel connected.

---

## Step by step

### Step 1: Create the service account (admin)
1. Partner Center → **Administration** → **Advanced** → **Service Accounts**. If the tile is missing, you lack the permission.
2. Click **Create Account**. Title: `Social Posting`. Email ID: `social-posting-sord` (lowercase letters, numbers, hyphens). Click **Create**. Leave the 5 existing accounts alone.
3. On **Manage Keys**, click **Generate Private Key (RS256)**. A JSON file downloads once. Vendasta cannot give it to you again.

### Step 2: Store the key safely
1. Right away, add the file to the team password manager as a secure note or attachment.
2. On the machine that will run the tool, create a private folder and move the file there. Do not put it in the repo folder, Downloads, Dropbox or a synced drive.
   ```
   mkdir -p ~/.vendasta && chmod 700 ~/.vendasta
   mv ~/Downloads/<the-key-file>.json ~/.vendasta/social-posting-sord.json
   chmod 600 ~/.vendasta/social-posting-sord.json
   ```
3. Empty the Downloads trash. Never email, message or paste the key anywhere, including to Claude.

### Step 3: Create the GitHub repo
1. GitHub → New repository → name `vendasta-social` → **Private**.
2. Upload this folder. Locally: `git init`, `git add .`, `git commit`, then add the remote and push.
3. In the repo **Settings**:
   - Branches → protect `main`: require a pull request, 1 approval, require the `ci` check, and block force pushes.
   - Code security → turn on **Secret scanning** and **Push protection**.
   - Replace `@your-org/web-team` in `.github/CODEOWNERS` with the real team name, then turn on "Require review from Code Owners".
4. On every computer that edits the repo, enable the secret-blocking hook: `git config core.hooksPath .githooks`

### Step 4: Install
```
cd vendasta-social
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m unittest discover -s tests    # expect: Ran 76 tests ... OK
```

### Step 5: Point the tool at the key
```
export VENDASTA_KEY_FILE=~/.vendasta/social-posting-sord.json
python -m vsocial check
```
Expect `OK: key file loaded and validated`. Any `ERROR` tells you what to fix (permissions, location, bad file).

### Step 6: Add the test client
```
python -m vsocial init-client --slug test-account --account-group-id AG-XXXXXXXXXX --name "Test Account"
```
Use the real Account Group ID from Vendasta. This creates `clients/test-account/` with everything OFF. Open `clients/test-account/client.json`, change `"read": false` to `true`, and submit that change as a pull request for review. This is the allowlist. The tool never edits it itself.

### Step 7: First run, read-only
```
python -m vsocial channels --client test-account             # dry-run: shows the request only
python -m vsocial --live readonly-check --client test-account # real, reads only
```
The second command shows the service account identity, connected channels, drafts and the AI image library. Nothing is created. If something fails, copy the **ERROR line** (it contains no secrets) and send it to the team. See "Things to verify" below.

### Step 8: Generate an image and make a draft (test account only)
1. Turn on `images` and `drafts` in `client.json` through a pull request.
2. `python -m vsocial --live image --client test-account --prompt "a friendly dentist office reception, natural light"`. You type the client name to confirm. The image link is saved in `clients/test-account/images/`.
3. Create `clients/test-account/posts/hello-1.json` (copy `clients/_example/posts/example-post.json`). Use a channel ID from Step 7 and the image link in `media_urls`.
4. `python -m vsocial draft --client test-account --post hello-1` (dry-run first), then add `--live`.
5. Open the draft in the Business App to confirm it looks right. Note that **Vendasta notifies the client when a draft is created**, so only do this on the test account.

### Step 9: Scheduling
1. Turn on `scheduling` for the test account via pull request.
2. The person approving reads the post, then:
   ```
   python -m vsocial --live schedule --client test-account --post hello-1 --at 2026-12-20T15:00:00-08:00 --approved-by "Kenny Montgomery"
   ```
3. The tool shows the exact post and time and asks you to type the post's name. It saves `hello-1.receipt.json`. Commit the receipt for the record.
4. If it ever says the outcome is unknown, do not rerun it. Run `posts` and look in Vendasta first.

### Step 10: Campaigns Pro email drafts (experimental)
These use internal Vendasta calls that are not in the public docs. Treat as test-first.
1. In the Business App's email builder, capture one real template and save its JSON as `template.json` outside the repo. It must contain `emailSetup`.
2. Create `emails/<name>.json` and `<name>.html` (see `clients/_example/emails/`). Do not add a footer or unsubscribe link.
3. `python -m vsocial --live email --client test-account --email <name> --template-json /path/template.json`
4. The result is a draft campaign with no recipients. Sending is always a person's click in the app.

### Step 11: Real clients
Per client: `init-client`, then a pull request turning on only what is needed, reviewed by someone other than the author. Use `drafts` before `scheduling`.

---

## Things to verify on the first live run (honest list)

The code follows Brett's notes and Vendasta's docs, but I could not call your real Vendasta account from here. These details came from notes, not confirmed docs, so check them in Step 7 and 8:
- The `userinfo` response field holding the service account's user ID. The tool tries `user_id`, `userId`, `sub`, `id` and tells you which fields it saw if none match.
- The request shape for `social-posts/list` (assumed to match `social-drafts/list`).
- That `businessId` equals the Account Group ID.
- The image generator, file library and Campaigns Pro calls (Kenny also flagged these as not public).
- Scopes: the tool tries `business-app` + `social-mcp`, then `business-app`. If you see a 403 naming a scope, use `--scopes "that-scope"`. For schedule calls the tool never falls back automatically. The broad `admin` scope for email is off unless you set `VSOCIAL_ALLOW_ADMIN_SCOPE=1`.

In testing, a live call with a made-up key reached Vendasta's real token server and was rejected with `invalid_grant`, which shows the network, TLS and signing path work.

## If the key leaks or you are unsure
1. Partner Center → the service account → **Manage Keys** → generate a new key, update the stored file, then delete the old key.
2. Create a file named `DISABLED` in the repo folder to stop all live calls meanwhile.
3. Check `~/.vsocial/logs/` for unexpected activity.

## Windows note
The permission check on the key file only works on Mac and Linux. On Windows, store the key in a folder only your user can read, and prefer running this on a Mac or Linux machine.

## Commands
```
python -m vsocial [--live] [--clients-dir DIR] [--scopes "a b"] <command>
check | init-client | whoami | channels | drafts | posts | files | readonly-check | draft | schedule | image | email
```
