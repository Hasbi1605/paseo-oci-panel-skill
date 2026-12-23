# Phase 4 — MacBook / Desktop Companion, HTTPS AI Gateway & 2-Way Paseo Fleet

This phase connects your laptop to the OCI server cleanly while solving three real-world pain points:
1. **No rotating OAuth token conflicts:** Keep all pooled Codex/ChatGPT accounts managed in **one place** (OCI 9Router) instead of copying tokens to your laptop.
2. **Wi-Fi / hotspot drop resilience:** Route local `codex-9router` API traffic over **HTTPS + Cloudflare Tunnel (QUIC)** via a lightweight local proxy (`127.0.0.1:20130`), not a single fragile SSH TCP port forward.
3. **2-way Paseo fleet (`MacBook <-> OCI`):** Your laptop can control OCI agents, and OCI agents can also invoke local MacBook agents whenever your laptop is awake.

---

## 1. Local Loopback HTTPS AI Gateway (`127.0.0.1:20130`)
**Why a local proxy instead of `env_http_headers`?**
Paseo's `buildCodexCustomProviderConfig` dynamically builds `paseo:codex-9router` from only `OPENAI_BASE_URL` and `OPENAI_API_KEY` — it does **not** forward custom `env_http_headers` from `~/.codex/config.toml`. Running `router9-cf-gateway.mjs` on `127.0.0.1:20130` injects `CF-Access-Client-Id` and `CF-Access-Client-Secret` transparently for every client (Paseo, Codex CLI, OpenCode, scripts) with zero SSE buffering.

Install on macOS:
```bash
mkdir -p ~/.local/bin ~/.codex/secrets ~/Library/LaunchAgents

# Place the 0600 Service Token file generated in Phase 3:
#   ROUTER9_UPSTREAM_HOST=router.example.com
#   CF_ACCESS_9ROUTER_CLIENT_ID=...
#   CF_ACCESS_9ROUTER_CLIENT_SECRET=...
chmod 600 ~/.codex/secrets/cf-access-9router.env

install -m 0700 templates/client-mac/router9-cf-gateway.mjs ~/.local/bin/router9-cf-gateway.mjs
sed "s|REPLACE_HOME|$HOME|g" templates/client-mac/com.user.router9-cf-gateway.plist \
  > ~/Library/LaunchAgents/com.user.router9-cf-gateway.plist

launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/com.user.router9-cf-gateway.plist
curl -fsS http://127.0.0.1:20130/_gw/health && echo ""
```

## 2. macOS `launchd` SSH Tunnel (Fallback + OAuth Callbacks + 2-Way Reverse Tunnel)
This keeps loopback fallback (`6780`, `20129`), forwards 9Router OAuth callbacks (`1455` IPv4+IPv6 for Codex, `56121` for xAI), and opens reverse loopback `127.0.0.1:16767` on OCI → MacBook Paseo daemon `127.0.0.1:6767`:

```bash
install -m 0700 templates/client-mac/oci-paseo-tunnel-daemon.sh ~/.local/bin/oci-paseo-tunnel-daemon
sed "s|REPLACE_HOME|$HOME|g" templates/client-mac/com.user.oci-paseo-panel.plist \
  > ~/Library/LaunchAgents/com.user.oci-paseo-panel.plist

launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/com.user.oci-paseo-panel.plist
```

Verify on OCI that `GatewayPorts no` is active (so `16767` binds **only** to `127.0.0.1`):
```bash
ssh oci-paseo 'sudo sshd -T | grep -iE "gatewayports|allowtcpforwarding"; sudo ss -tlnp | grep :16767'
```

## 3. Connect Bidirectional Paseo Fleet (`MacBook <-> OCI`)
```bash
# On MacBook (MacBook -> OCI):
paseo host add --label "OCI - Paseo" ssh://oci-paseo

# On OCI (OCI -> MacBook via reverse loopback tunnel):
ssh oci-paseo 'sudo -u paseo bash -lc "paseo host add --label \"MacBook Local\" 127.0.0.1:16767"'

# Verify both directions show online:
paseo host ls
ssh oci-paseo 'sudo -u paseo bash -lc "paseo host ls"'
```

### Connecting Mobile (Android / iOS Paseo App)
1. On OCI, pair once via `ssh oci-paseo 'sudo -u paseo bash -lc "paseo daemon pair"'`.
2. Scan the QR code from the Paseo mobile app. Because `paseo-oci.service` runs 24/7 on OCI with Paseo Relay enabled, you can control OCI agents from your phone even when your MacBook is completely powered off.
3. Bookmark `https://panel.<domain>` and `https://router.<domain>/dashboard` in your phone browser for 1-tap auth/quota/service control.

## 4. Configure `codex-9router` + `router9-image` Skill (Generate & Edit Images via `cx/` Pool)
1. Merge `templates/codex-9router/paseo-provider-snippet.json` into `~/.paseo/config.json` (`agents.providers["codex-9router"]`):
   - On OCI: set `OPENAI_BASE_URL` to `http://127.0.0.1:20128/v1`.
   - On MacBook: set `OPENAI_BASE_URL` to `http://127.0.0.1:20130/v1` (via `router9-cf-gateway`).
   - Always include `"-c", "model_provider=\"9router\""` in `command` so Codex does not attempt to refresh an expired native `~/.codex/auth.json` token.
2. Add `templates/codex-9router/codex-config-snippet.toml` to `~/.codex/config.toml` (MacBook) and `~/.codex-oci-router/config.toml` (OCI).
3. **Critical:** After changing `env` in `~/.paseo/config.json`, run **`paseo daemon restart`** (not just `paseo daemon reload`), because `reload` updates model lists but keeps old `env` values cached in daemon RAM.
4. Install the `router9-image` skill so `codex-9router` can generate & edit images through 9Router's `/v1/images/generations` (`cx/` prefix + JSON `images: ["data:...;base64,..."]`):
   ```bash
   # MacBook
   mkdir -p ~/.codex/skills
   cp -R templates/codex-9router/router9-image ~/.codex/skills/router9-image
   chmod 755 ~/.codex/skills/router9-image/scripts/router9_image.py

   # OCI
   tar -C templates/codex-9router -cf - router9-image | ssh oci-paseo \
     'sudo -u paseo mkdir -p /home/paseo/.codex-oci-router/skills && sudo -u paseo tar -C /home/paseo/.codex-oci-router/skills -xf -'
   ```
5. Add bare `gpt-image-*` model aliases in OCI 9Router SQLite (`kv` table, `scope='modelAliases'`) so unprefixed calls like `gpt-image-2` route to the `cx/` Codex pool instead of failing with `No credentials for provider: openai`:
   ```bash
   ssh oci-paseo 'sudo -u paseo python3 - << "PY"
   import json, sqlite3
   con = sqlite3.connect("/home/paseo/.9router/db/data.sqlite", timeout=15)
   aliases = {
       "gpt-image-2": "cx/gpt-image-2.6-sunburst",
       "gpt-image-2.6-sunburst": "cx/gpt-image-2.6-sunburst",
       "gpt-image-2.6-flare": "cx/gpt-image-2.6-flare",
       "gpt-image-1.5": "cx/gpt-image-1.5",
       "gpt-image-1": "cx/gpt-image-2.6-flare",
       "gpt-image-1-mini": "cx/gpt-image-2.6-flare",
   }
   for k, v in aliases.items():
       con.execute(
           "INSERT INTO kv (scope, key, value) VALUES (?, ?, ?) "
           "ON CONFLICT(scope, key) DO UPDATE SET value = excluded.value",
           ("modelAliases", k, json.dumps(v)),
       )
   con.commit()
   con.close()
   print("Added 9Router image aliases OK")
   PY'
   ```
