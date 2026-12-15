# Deploying the hosted version (for the web team, about 30 minutes)

Result: colleagues open `https://<your-domain>`, sign in with their name and the team password, upload the Vendasta key, add clients, and send several posts with schedule times. The key lives only on this server.

## What you need
- A small Linux server (for example a DigitalOcean droplet, 1 GB is enough) with Docker and the Docker Compose plugin.
- A domain name you control (for example `posting.socialordeals.com`) with an **A record** pointing to the server's IP.
- Ports 80 and 443 open to the internet. **Nothing else** (close 22 to the world if you can; use a VPN or an allowed-IP list for SSH).

## Steps
1. Get the code on the server: `git clone https://github.com/mohammedkhan-socialordeals/vendasta-social && cd vendasta-social/deploy`
2. `cp .env.example .env` and set `DOMAIN` and `VSOCIAL_PUBLIC_URL`.
3. Make the team password hash and paste the line into `.env`:
   `docker compose run --rm app python -m vsocial hash-password`
   Use 12+ random characters or a long passphrase. Give the password to colleagues through the password manager, not email or chat.
4. Lock the file: `chmod 600 .env`
5. Start it: `docker compose up -d --build`
6. Check: open `https://<your-domain>`. You should see the sign-in page with a padlock. `docker compose ps` should show both services healthy/running.
7. Sign in, open **Setup**, upload the service account key, add the first client.
8. First real run: use one **test** client, switch on only `read`, press "Run read-only test". Only then try drafts, then scheduling.

## Turning features on for a client
Features are OFF for each new client. On this hosted version the people with the password can add clients, so an allowlist review step is the team's own process: agree who may switch on `scheduling`. To switch features on, edit the client file on the server:
`docker compose exec app sh -c "vi /data/clients/<client>/client.json"` (set the feature to `true`). The page itself never turns features on.

## Day-to-day
- **Stop everything instantly:** `docker compose exec app touch /data/DISABLED` (all live calls refuse). Remove with `rm /data/DISABLED`.
- **Logs (who did what, no secrets or post text):** `docker compose exec app sh -c "cat /data/logs/*.jsonl"`
- **Update:** `git pull && docker compose up -d --build`
- **Back up** the `vsocial-data` volume (client folders, profiles, receipts). It also contains the key, so encrypt the backup.
- **Change the password:** repeat step 3, then `docker compose up -d` (everyone is signed out).
- **If the key may have leaked:** in Partner Center generate a new key, upload it here with "replace the saved key", then delete the old key in Partner Center.

## Security notes
- One shared password means the audit log shows the name people type, not a verified identity. Keep the password inside the team and change it when someone leaves.
- After 5 wrong passwords an address is locked out for 15 minutes. Sessions end after 2 hours idle or 8 hours total.
- The app container is read-only, runs as an unprivileged user with no extra capabilities, and is not reachable from the internet except through Caddy.
- Keep the server patched (`unattended-upgrades`) and enable DigitalOcean backups or snapshots.
- Individual logins (Google sign-in) are a worthwhile upgrade later.
