---
name: paseo-oci-panel
description: End-to-end agent blueprint and ready-to-deploy templates to build a 24/7 OCI Always Free ARM64 Paseo daemon + 9Router multi-account AI router + Private Web Control Panel (with Antigravity/Claude/Codex/Kiro multi-account auth, live quota & auto-switch, CLI updater, service manager, GitHub/AWS/Tailscale integration) behind Cloudflare Tunnel & Zero Trust Access (Email OTP + MFA, 0 open ports) plus a resilient MacBook HTTPS AI Gateway and 2-way OCI<->Local Paseo fleet. Use whenever asked to replicate, deploy, troubleshoot, or extend this OCI Paseo + Control Panel + 9Router stack.
---

# Paseo OCI Control Panel & AI Gateway Stack — Agent Build Skill

This skill equips an AI coding agent to build an exact, production-hardened replica of a **24/7 OCI ARM64 Paseo + 9Router + Private Control Panel** stack accessible from any laptop or phone over HTTPS with **zero public ports opened on the VPS**.

## Architecture Overview

```text
  [Phone / Laptop Browser]
      │  HTTPS (Cloudflare Access: Email OTP + MFA, 30-day session)
      ▼
  Cloudflare Edge ──(Outbound QUIC Tunnel: 0 open VPS ports)──▶ OCI VM (Ubuntu ARM64)
      ├── https://panel.<domain>  ──▶ 127.0.0.1:6780  (paseo-panel.service — RS256 JWKS fail-closed)
      └── https://router.<domain> ──▶ 127.0.0.1:20128 (paseo-9router.service — AI router & account pool)

  [MacBook / Desktop Client]
      ├── Local Paseo + Codex via 9Router ──▶ 127.0.0.1:20130 (router9-cf-gateway.mjs)
      │                                   ──▶ https://router.<domain>/v1 (CF Service Token + Bearer Key)
      └── launchd SSH Tunnel (fallback + OAuth callbacks + 2-way fleet)
            ├── L 127.0.0.1:6780  -> OCI 6780  (Control Panel loopback)
            ├── L 127.0.0.1:20129 -> OCI 20128 (9Router Dashboard loopback)
            ├── L 127.0.0.1:1455  -> OCI 1455  (OpenAI/Codex OAuth callback IPv4+IPv6)
            ├── L 127.0.0.1:56121 -> OCI 56121 (xAI OAuth callback)
            └── R 127.0.0.1:16767 <- MacBook 6767 (lets OCI Paseo control Local MacBook Paseo)
```

## Required User Inputs (Ask Once Before Building)

Collect these values from the user before executing any mutation (never ask for or echo raw secrets in chat — instruct the user to put credentials in `0600` local env files):

1. **SSH target for OCI VM** (e.g., `ssh oci-paseo` using an admin `ubuntu` user with passwordless `sudo`).
2. **Domain on Cloudflare** (optional; required for HTTPS `panel.<domain>` & `router.<domain>` and mobile access without VPN).
3. **Owner email** for Cloudflare Zero Trust Access allowlist.
4. **Optional components to include:**
   - Cloudflare Zero Trust HTTPS domains (`panel.<domain>` + `router.<domain>`)? *(Recommended)*
   - MacBook local HTTPS AI Gateway (`127.0.0.1:20130`) + 2-way OCI↔MacBook Paseo fleet? *(Recommended)*
   - `router9-image` skill so `codex-9router` can generate & edit images via the 9Router `cx/` pool? *(Recommended)*
   - Optional Cloudflare WARP (`127.0.0.1:40000`) + Privoxy (`127.0.0.1:40001`) egress proxy & daily Meta key audit timer?

## Non-Negotiable Security Invariants

Follow these rules in every phase:
1. **Zero public service ports on OCI:** Every daemon (`6767`, `6780`, `20128`, `8083`, `8084`, `40000`, `40001`) MUST bind strictly to `127.0.0.1`. Only `TCP 22` (restricted to the owner's `/32` IP) may be open in OCI Security List.
2. **Least-privilege `paseo` OS user:** Run all agents, 9Router, and the Control Panel under dedicated non-sudo user `paseo` (password locked `L`). Grant ONLY an explicit command allowlist via `/etc/sudoers.d/paseo-panel` validated with `visudo -cf`.
3. **Access BEFORE Tunnel:** Always create Cloudflare Access applications and owner-only MFA policies **before** starting `cloudflared`, so neither subdomain is ever reachable unauthenticated.
4. **Defense-in-depth JWT verification:** Always install `/home/paseo/.local/share/paseo-panel/cf-access.json` (`0600`) so `server.py` enforces fail-closed RS256 JWKS verification of `Cf-Access-Jwt-Assertion` / `CF_Authorization` on `Host: panel.<domain>`.
5. **Scope isolation for Service Tokens:** Any Cloudflare Access Service Token created for local Codex/IDE API usage MUST be attached ONLY to `router.<domain>` (never `panel.<domain>` or any other admin app).
6. **Zero secret leakage:** Store credentials strictly in `0600` files (`.cf-credentials`, `/etc/cloudflared/paseo-panel.env`, `~/.codex/secrets/cf-access-9router.env`). Never echo tokens, API keys, or OAuth cookies to stdout, logs, or git commits.

---

## Step-by-Step Agent Execution Plan

Read the corresponding reference guide in `references/` before executing each phase:

### Phase 1 — Provision OCI VM & Base Tooling
Read [`references/01-oci-vm-and-tools.md`](references/01-oci-vm-and-tools.md).
- Create Ubuntu 24.04 ARM64 (`VM.Standard.A1.Flex`, e.g. 2 OCPU / 12 GB RAM / 100 GB boot volume) on Oracle Cloud Always Free.
- Create locked user `paseo` (`UMask=0077`), install Python `cryptography` (`python3-cryptography`), Node.js 22 LTS, `git`, `ripgrep`, `gh`, `aws` CLI v2, and AI CLIs (`@getpaseo/cli`, `9router`, `@openai/codex`, `@anthropic-ai/claude-code`, Antigravity `agy`, `kiro-cli`, `opencode`).
- Install and enable `paseo-oci.service` and `paseo-9router.service` from `templates/systemd/`.
- **Gate:** `paseo` listens on `127.0.0.1:6767`, `9router` listens on `127.0.0.1:20128`, `ss -tlnp` shows zero `0.0.0.0` bindings for app ports.

### Phase 2 — Install the Private Control Panel (`127.0.0.1:6780`)
Read [`references/02-control-panel-setup.md`](references/02-control-panel-setup.md).
- Run `scripts/install-panel-on-oci.sh` (or deploy `templates/panel/{server.py,index.html,prune_meta_keys.py,run_scheduled_meta_audit.py}` to `/home/paseo/.local/share/paseo-panel/`).
- Install `templates/systemd/paseo-panel.service` and `templates/systemd/sudoers-paseo-panel` (validated with `visudo -cf`, `0440 root:root`).
- **Gate:** `GET http://127.0.0.1:6780/api/health` → `200`, `GET http://127.0.0.1:6780/api/status` returns live services with zero `sudo: a password is required` errors.

### Phase 3 — Cloudflare Tunnel & Zero Trust Access (`panel.<domain>` & `router.<domain>`)
Read [`references/03-cloudflare-tunnel-and-access.md`](references/03-cloudflare-tunnel-and-access.md).
- Run `templates/cloudflare/setup-cf-access-and-tunnel.py` with user's Cloudflare credentials and domain.
- Install `cloudflared` (arm64) on OCI, place `paseo-panel.env` at `/etc/cloudflared/paseo-panel.env` (`0600 root:root`), place `cf-access.json` at `/home/paseo/.local/share/paseo-panel/cf-access.json` (`0600 paseo:paseo`), and start `cloudflared-paseo-panel.service`.
- Restart `paseo-panel.service` so it loads `cf-access.json`.
- **Gate:**
  - `curl -sI https://panel.<domain>/` → `HTTP/2 302` to `*.cloudflareaccess.com`.
  - `curl -sI https://router.<domain>/dashboard` → `HTTP/2 302` to `*.cloudflareaccess.com`.
  - Direct origin test `curl -H "Host: panel.<domain>" http://127.0.0.1:6780/api/status` → `HTTP 403 cf_access_required`.
  - Cloudflare Tunnel status → `healthy` (4/4 QUIC connections).

### Phase 4 — MacBook / Desktop Companion, HTTPS AI Gateway & 2-Way Fleet
Read [`references/04-client-macbook-and-mobile.md`](references/04-client-macbook-and-mobile.md).
- Install `templates/client-mac/oci-paseo-tunnel-daemon.sh` + `com.user.oci-paseo-panel.plist` via `launchd` (gives loopback fallback `6780`/`20129`, OAuth callback forwards `1455`/`56121`, and reverse tunnel `16767 -> 6767`).
- Install `templates/client-mac/router9-cf-gateway.mjs` + `com.user.router9-cf-gateway.plist` (`127.0.0.1:20130 -> https://router.<domain>`) so local `codex-9router` streams over Cloudflare QUIC instead of fragile SSH TCP.
- Configure `codex-9router` using `templates/codex-9router/` + install `router9-image` skill on both OCI and MacBook (plus add `gpt-image-* -> cx/gpt-image-*` aliases in 9Router SQLite `kv`).
- Register **2-way Paseo hosts:**
  - On MacBook: `paseo host add --label "OCI - Paseo" ssh://oci-paseo`
  - On OCI: `paseo host add --label "MacBook Local" 127.0.0.1:16767`
- **Important:** When changing `env` inside `~/.paseo/config.json`, run **`paseo daemon restart`** (not just `reload`, because `reload` refreshes model lists but does not refresh cached provider env vars in daemon RAM).
- **Gate:** Local `codex-9router` completes a live turn via `http://127.0.0.1:20130/v1`, `router9_image.py generate` returns a valid PNG, and both hosts show `online`.

### Phase 5 — Optional WARP + Privoxy & Daily Meta Audit
Read [`references/05-warp-privoxy-and-meta-audit.md`](references/05-warp-privoxy-and-meta-audit.md).
- Only install if the user needs Cloudflare WARP egress SOCKS5 (`127.0.0.1:40000`) + Privoxy HTTP proxy (`127.0.0.1:40001`) or automated 9Router Meta key auditing (`paseo-meta-audit.timer`).

### Phase 6 — End-to-End Verification
Run `scripts/verify-stack.sh` and confirm every check in [`references/06-security-and-troubleshooting.md`](references/06-security-and-troubleshooting.md) passes before handing off to the user.
