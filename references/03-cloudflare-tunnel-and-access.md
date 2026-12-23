# Phase 3 — Cloudflare Tunnel & Zero Trust Access (`panel.<domain>` & `router.<domain>`)

This phase exposes both dashboards over HTTPS so you can manage your OCI server from **any phone or laptop** — with **zero public ports opened on OCI** and **two independent layers of authentication**.

## Security Architecture
1. **Edge Layer (Cloudflare Zero Trust Access):**
   - `https://panel.<domain>` → `http://127.0.0.1:6780` (`paseo-panel.service`)
   - `https://router.<domain>` → `http://127.0.0.1:20128` (`paseo-9router.service`)
   - Human access requires **Owner Email One-Time PIN + MFA** (TOTP / Passkey / Biometrics).
   - Session duration: **`720h` (30 days)** — convenient on your own laptop/phone (log in once a month), while any unknown device still hits the full Email OTP + MFA wall.
   - **Service Token (optional, recommended):** scoped **ONLY** to `router.<domain>` (`non_identity` policy) so your local MacBook/IDE can use `https://router.<domain>/v1` as a private AI API Gateway without ever unlocking `panel.<domain>`.
2. **Origin Layer (Fail-Closed RS256 JWKS inside `server.py`):**
   - When `Host == panel.<domain>`, `server.py` requires a valid `Cf-Access-Jwt-Assertion` header (or `CF_Authorization` cookie).
   - Verifies `alg=RS256`, RSA signature against `https://<team>.cloudflareaccess.com/cdn-cgi/access/certs`, `iss`, `aud == panel_aud`, `exp`/`nbf`, and `email in allowed_emails`.
   - Missing or forged JWT → **`HTTP 403 {"error": "cf_access_required"}`**.
   - Local loopback SSH tunnel (`http://127.0.0.1:6780`) continues working without JWT as a local fallback.

## Prerequisites
1. A domain managed on Cloudflare DNS (Free plan is sufficient).
2. Cloudflare Zero Trust enabled (Free tier covers up to 50 users).
3. Owner MFA device enrolled at `https://<your-team>.cloudflareaccess.com/AddMfaDevice`.
4. A scoped Cloudflare API Token (with **Account: Cloudflare Tunnel Edit**, **Account: Access: Apps and Policies Edit**, **Account: Access: Service Tokens Edit**, **Account: Access: Organizations Read**, **Zone: DNS Edit**) stored in a `0600` file (never commit or echo it).

## Step 1 — Run the Provisioning Script (Creates Access FIRST, then Tunnel & DNS)
On your local machine:

```bash
export CLOUDFLARE_API_TOKEN="<from your 0600 credentials file>"
export CF_ACCOUNT_ID="<your Cloudflare account ID>"
export CF_ZONE_NAME="example.com"
export OWNER_EMAIL="you@example.com"
export SESSION_DURATION="720h"
export CREATE_SERVICE_TOKEN="1"

python3 templates/cloudflare/setup-cf-access-and-tunnel.py
```

This creates three `0600` files in `./.cf-provision-out/`:
- `paseo-panel.env` (`TUNNEL_TOKEN=...`)
- `cf-access.json` (team domain, panel/router hosts, AUDs, allowed email)
- `cf-access-9router.env` (Service Token for local MacBook HTTPS AI Gateway)

## Step 2 — Install `cloudflared` (ARM64) & Deploy Config on OCI
Run on OCI (`ssh oci-paseo`):

```bash
# Install official cloudflared ARM64 package
curl -fsSL https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-arm64.deb -o /tmp/cloudflared.deb
sudo dpkg -i /tmp/cloudflared.deb && rm -f /tmp/cloudflared.deb
cloudflared --version

# Prepare root-only env directory
sudo install -d -m 0700 -o root -g root /etc/cloudflared
```

Copy the two OCI files securely from your laptop (never echo their contents):
```bash
# 1. Tunnel token (root-only 0600)
ssh oci-paseo 'sudo tee /etc/cloudflared/paseo-panel.env >/dev/null && sudo chmod 0600 /etc/cloudflared/paseo-panel.env && sudo chown root:root /etc/cloudflared/paseo-panel.env' \
  < ./.cf-provision-out/paseo-panel.env

# 2. Access JWT verification metadata (paseo-only 0600)
ssh oci-paseo 'sudo -u paseo tee /home/paseo/.local/share/paseo-panel/cf-access.json >/dev/null && sudo -u paseo chmod 0600 /home/paseo/.local/share/paseo-panel/cf-access.json' \
  < ./.cf-provision-out/cf-access.json
```

Install & start `cloudflared-paseo-panel.service` and restart `paseo-panel.service`:
```bash
ssh oci-paseo '
  sudo install -m 0644 -o root -g root /tmp/paseo-oci-panel-skill/templates/systemd/cloudflared-paseo-panel.service /etc/systemd/system/cloudflared-paseo-panel.service
  sudo systemctl daemon-reload
  sudo systemctl enable --now cloudflared-paseo-panel.service
  sudo systemctl restart paseo-panel.service
'
```

*(Delete `./.cf-provision-out/paseo-panel.env` and `./.cf-provision-out/cf-access.json` from your laptop once installed on OCI; move `cf-access-9router.env` to `~/.codex/secrets/cf-access-9router.env` with `chmod 600`.)*

## Dynamic UI Behavior
Because `server.py` exposes non-secret `cf_access` metadata (`panel_host` and `router_host`) in `/api/status/system`:
- Opening `https://panel.<domain>` automatically switches the header chip to **`CF Access`** and rewrites every 9Router link in the dashboard to `https://router.<domain>/dashboard` and `/dashboard/providers`.
- Opening `http://127.0.0.1:6780` keeps the header chip as **`Loopback`** and points 9Router links to `http://127.0.0.1:20129/dashboard`.

## Phase 3 Verification Gate
```bash
# 1. Both domains redirect unauthenticated visitors to Cloudflare Access login (HTTP 302)
curl -sI https://panel.<domain>/ | grep -iE "^(HTTP/|location:)"
curl -sI https://router.<domain>/dashboard | grep -iE "^(HTTP/|location:)"

# 2. Origin rejects spoofed Host header without valid RS256 JWT (HTTP 403)
ssh oci-paseo 'curl -sS -i -H "Host: panel.<domain>" http://127.0.0.1:6780/api/status | head -n 10'

# 3. Scope isolation: Router Service Token MUST be rejected by panel.<domain> (HTTP 403)
set -a; source ~/.codex/secrets/cf-access-9router.env; set +a
curl -sS -o /dev/null -w "PANEL_WITH_ROUTER_TOKEN=%{http_code}\n" \
  -H "CF-Access-Client-Id: $CF_ACCESS_9ROUTER_CLIENT_ID" \
  -H "CF-Access-Client-Secret: $CF_ACCESS_9ROUTER_CLIENT_SECRET" \
  https://panel.<domain>/
# Expected: 403

# 4. Tunnel registered 4/4 QUIC connections
ssh oci-paseo 'sudo journalctl -u cloudflared-paseo-panel.service -n 20 --no-pager | grep -c "Registered tunnel connection"'
```
