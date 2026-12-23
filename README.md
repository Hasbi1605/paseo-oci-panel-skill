# Paseo OCI Control Panel & AI Gateway — Agent Skill

A complete, production-hardened **Agent Skill + turnkey templates** for building a 24/7 **Oracle Cloud (OCI) Always Free ARM64** AI coding server with:

- **Paseo Daemon** (`paseo-oci.service`, `127.0.0.1:6767`) — control coding agents from desktop or mobile (Android/iOS) even when your laptop is off.
- **Private Web Control Panel** (`paseo-panel.service`, `127.0.0.1:6780`) — single-page dashboard for:
  - **2×2 AI CLI Auth & Multi-Account Profiles:** Antigravity (`agy`), Claude Code (`claude`), Codex Native (`codex`), and Kiro CLI (`kiro-cli`) with live quota gauges, reset ETA countdowns, and 1-click profile switching.
  - **Antigravity Auto-Switch Watcher:** proactively switches accounts at `<= 5%` quota (when idle) or reactively on HTTP 429, recycles stale `agy acp` processes, applies per-account cooldowns, and optionally sends `"lanjutkan"` to resume interrupted tabs.
  - **9Router Manager & OAuth Callback Helper:** SQLite backup/restore, provider summary, and remote OAuth callback forwarding (including `1455` Codex & `56121` xAI callbacks).
  - **GitHub CLI (`gh`) + Auto SSH Key Sync**, **AWS CLI (`aws login --remote`)**, and **Tailscale** cards.
  - **1-Click CLI Updater & Rollback** (`9router`, `paseo`, `codex`, `claude`, `cmd`, `agy`, `kiro-cli`).
  - **Systemd Service Manager & Live Log Viewer** backed by a strict `visudo`-validated `NOPASSWD` command allowlist.
- **9Router Multi-Account Pool** (`paseo-9router.service`, `127.0.0.1:20128`) — round-robin OpenAI/Codex & multi-provider API gateway + `router9-image` skill for image generation & editing via the `cx/` pool.
- **Zero-Open-Port HTTPS Access (Cloudflare Tunnel + Zero Trust Access):**
  - `https://panel.<your-domain>` → Control Panel (Email OTP + MFA, 30-day session, **plus fail-closed RS256 JWKS verification in `server.py`**).
  - `https://router.<your-domain>` → 9Router Dashboard (Email OTP + MFA for humans + scoped **Service Token** for local AI API Gateway).
- **Resilient MacBook / Desktop Companion:**
  - Local loopback HTTPS gateway proxy (`127.0.0.1:20130` → `https://router.<your-domain>`) so local Codex/IDE streams never break on Wi-Fi hiccups.
  - Bidirectional **OCI ↔ Local MacBook** Paseo fleet over a `launchd`-managed SSH tunnel.

> **Security note:** This repository contains **zero personal data, domains, IPs, emails, or secrets**. Every template is parameterized and enforces loopback-only bindings + fail-closed authentication.

---

## Install as an Agent Skill

### Option A — Universal Skills CLI (`npx skills`)
```bash
npx skills add Hasbi1605/paseo-oci-panel-skill
```

### Option B — Antigravity / Claude Code / Codex / OpenCode (Manual Clone)
Clone into your agent's skills directory:

```bash
# Antigravity
git clone https://github.com/Hasbi1605/paseo-oci-panel-skill ~/.gemini/config/skills/paseo-oci-panel

# Codex CLI
git clone https://github.com/Hasbi1605/paseo-oci-panel-skill ~/.codex/skills/paseo-oci-panel

# Claude Code
git clone https://github.com/Hasbi1605/paseo-oci-panel-skill ~/.claude/skills/paseo-oci-panel

# OpenCode
git clone https://github.com/Hasbi1605/paseo-oci-panel-skill ~/.config/opencode/skills/paseo-oci-panel
```

### How to Use with Your AI Agent
Once installed, simply prompt your agent:

> *"Gunakan skill `paseo-oci-panel` untuk membangun stack Paseo OCI + Control Panel + 9Router + Cloudflare Tunnel & Access di VPS OCI saya (`ssh oci-paseo`), domain `<domain-kamu.com>`, email `<email-kamu>`."*

The agent will read [`SKILL.md`](SKILL.md), ask only for any missing parameters, and walk through all 6 verified phases automatically.

---

## Repository Contents

| Path | Description |
|---|---|
| [`SKILL.md`](SKILL.md) | Master Agent Skill instructions, architecture, security invariants, and 6-phase build gates |
| [`references/01-oci-vm-and-tools.md`](references/01-oci-vm-and-tools.md) | OCI Always Free ARM64 VM setup, locked `paseo` user, Node 22, Paseo, 9Router, and AI CLIs |
| [`references/02-control-panel-setup.md`](references/02-control-panel-setup.md) | Control Panel installation, scoped `sudoers`, AGY auto-switch, Kiro/Claude/Codex auth |
| [`references/03-cloudflare-tunnel-and-access.md`](references/03-cloudflare-tunnel-and-access.md) | Cloudflare Tunnel (`0` open ports), Zero Trust Access (30d MFA), RS256 JWKS origin check, Service Token |
| [`references/04-client-macbook-and-mobile.md`](references/04-client-macbook-and-mobile.md) | MacBook `launchd` SSH tunnel, local HTTPS CF gateway (`127.0.0.1:20130`), 2-way Paseo fleet, `router9-image` |
| [`references/05-warp-privoxy-and-meta-audit.md`](references/05-warp-privoxy-and-meta-audit.md) | Optional Cloudflare WARP SOCKS5 + Privoxy HTTP egress proxy and scheduled Meta key audit |
| [`references/06-security-and-troubleshooting.md`](references/06-security-and-troubleshooting.md) | Hardening audit, live verification checklist, and field-tested fixes for real edge cases |
| [`templates/panel/`](templates/panel/) | Complete sanitized `server.py`, `index.html`, `cf-access.json.example`, and optional audit scripts |
| [`templates/systemd/`](templates/systemd/) | Hardened `systemd` unit files and `visudo`-clean `sudoers-paseo-panel` |
| [`templates/client-mac/`](templates/client-mac/) | macOS `launchd` plists, SSH tunnel daemon, and `router9-cf-gateway.mjs` HTTPS proxy |
| [`templates/codex-9router/`](templates/codex-9router/) | `codex-9router` Paseo/Codex snippets + `router9-image` skill for `cx/` image generate & edit |
| [`templates/cloudflare/`](templates/cloudflare/) | `setup-cf-access-and-tunnel.py` API automation script |
| [`scripts/`](scripts/) | `install-panel-on-oci.sh` and `verify-stack.sh` |

## License

MIT — see [`LICENSE`](LICENSE).
