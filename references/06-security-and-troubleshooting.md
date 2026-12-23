# Security Hardening Checklist & Field-Tested Troubleshooting

## Final Security Checklist
Run `scripts/verify-stack.sh` and confirm every item:
- [ ] **Zero public app ports:** `sudo ss -tlnp` on OCI shows `6767`, `6780`, `20128`, `40000`, `40001`, `16767` bound **strictly to `127.0.0.1`**.
- [ ] **SSH locked down:** OCI Security List allows `TCP 22` only from your `/32` IP; `ubuntu` & `paseo` passwords are locked (`passwd -S` shows `L`).
- [ ] **Least-privilege sudoers:** `paseo` has no full `sudo`, only `/etc/sudoers.d/paseo-panel` (`0440`, passes `visudo -cf`).
- [ ] **Cloudflare Access active on both domains:** Unauthenticated requests to `https://panel.<domain>/` and `https://router.<domain>/dashboard` return `HTTP/2 302` to `*.cloudflareaccess.com`.
- [ ] **Origin RS256 fail-closed:** `curl -H "Host: panel.<domain>" http://127.0.0.1:6780/api/status` returns `403 cf_access_required`.
- [ ] **Service Token isolated:** Router Service Token succeeds on `https://router.<domain>/v1/responses` and returns `403` on `https://panel.<domain>/`.
- [ ] **Secret file permissions:** `/etc/cloudflared/paseo-panel.env` (`0600 root:root`), `/home/paseo/.local/share/paseo-panel/cf-access.json` (`0600 paseo:paseo`), `~/.codex/secrets/cf-access-9router.env` (`0600`).

---

## Field-Tested Troubleshooting (Real Failure Modes & Fixes)

### 1. Control Panel shows `"sudo: a password is required"` for a service
- **Cause:** A unit in `ALLOWED_UNITS` (`server.py`) is missing from `/etc/sudoers.d/paseo-panel`.
- **Fix:** Add the exact `systemctl` (`restart/stop/start/is-active`) and `journalctl` lines to `/etc/sudoers.d/paseo-panel`, verify with `sudo visudo -cf /etc/sudoers.d/paseo-panel`, and reload the panel.

### 2. Antigravity (`agy`) switches accounts in the panel, but running agent tabs still hit quota 429
- **Cause:** Running `agy acp` child processes cache the previous OAuth token in RAM and refresh it back onto disk, overwriting the newly switched token. Also `agy >= 1.5.30` uses `antigravity-oauth-token-unified` (not the legacy `antigravity-oauth-token`).
- **Fix:** Already built into `templates/panel/server.py` (`_recycle_agy_acp()` terminates stale `agy acp` processes before swapping tokens and uses `antigravity-oauth-token-unified` + `agy login --no-browser`).

### 3. 9Router OpenAI/Codex OAuth login redirects to `localhost:1455` (`ERR_CONNECTION_REFUSED`)
- **Cause:** OpenAI Codex OAuth binds the callback strictly to `http://localhost:1455/auth/callback` (which may resolve to IPv6 `[::1]:1455` or IPv4 `127.0.0.1:1455`).
- **Fix:** Keep `templates/client-mac/oci-paseo-tunnel-daemon.sh` running (forwards both `127.0.0.1:1455` and `[::1]:1455`), and add/relog Codex accounts from `http://127.0.0.1:20129/dashboard`. If doing it from a phone via `https://router.<domain>/dashboard`, copy the failed `localhost:1455/auth/callback?...` URL and paste it into the Control Panel's **OAuth Callback Helper**.

### 4. Rotating Codex OAuth tokens turn `unavailable` when copied to both laptop and VPS
- **Cause:** OpenAI Codex refresh tokens are single-use rotating tokens. Running the same account actively in two separate 9Router instances invalidates one side on the first refresh.
- **Fix:** Never duplicate active Codex tokens across two 9Router SQLite DBs. Keep all active accounts in **OCI 9Router only**, and point your laptop's Codex to OCI via `router9-cf-gateway` (`http://127.0.0.1:20130/v1`).

### 5. `codex-9router` fails with `stream closed before response.completed` after switching to `https://router.<domain>/v1`
- **Cause:** Paseo's internal `buildCodexCustomProviderConfig` only passes `OPENAI_BASE_URL` and `OPENAI_API_KEY` to `codex app-server` — it ignores `env_http_headers` from `~/.codex/config.toml`, so Cloudflare Access returns an HTML login redirect instead of SSE.
- **Fix:** Always point `OPENAI_BASE_URL` to `http://127.0.0.1:20130/v1` (`router9-cf-gateway.mjs`), which injects the Cloudflare Service Token headers transparently.

### 6. Edited `env` in `~/.paseo/config.json`, ran `paseo daemon reload`, yet spawned Codex still uses old `OPENAI_BASE_URL`
- **Cause:** `paseo daemon reload` refreshes model lists, but does **not** reload cached provider `env` maps inside daemon RAM.
- **Fix:** Run **`paseo daemon restart`** (or quit & reopen Paseo Desktop once) after modifying any provider `env` field.

### 7. `codex-9router` image generation fails with `HTTP 400: No credentials for provider: openai`
- **Cause:** Codex's built-in `.system/imagegen/scripts/image_gen.py` sends unprefixed `gpt-image-2` and calls `/v1/images/edits` (multipart), whereas 9Router routes pooled Codex accounts via `cx/` models on `/v1/images/generations` (JSON `images: ["data:...;base64,..."]`).
- **Fix:** Install `templates/codex-9router/router9-image/` and add the `gpt-image-* -> cx/gpt-image-*` aliases to 9Router's `kv` table (see [`04-client-macbook-and-mobile.md`](04-client-macbook-and-mobile.md)).
