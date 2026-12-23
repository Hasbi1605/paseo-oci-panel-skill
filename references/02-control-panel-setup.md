# Phase 2 — Installing the Private Web Control Panel (`127.0.0.1:6780`)

The Control Panel is a zero-build Python (`ThreadingHTTPServer`) + single-file HTML/CSS/JS application located at `/home/paseo/.local/share/paseo-panel/`.

## What the Control Panel Provides
1. **2×2 AI CLI Auth & Quota Grid:**
   - **Antigravity CLI (`agy`):** OAuth login (`--no-browser`), live Gemini & Claude/GPT 5-hour + weekly quota bars with visible reset ETA countdowns, last-good quota caching, saved profile vault (auto-saved on login & before switching), and automatic `agy acp` process recycle on account switch/login/logout.
   - **Antigravity Auto-Switch Watcher:** background monitor supporting proactive switch at `<= 5%` (when idle) + reactive switch on HTTP `429` detected from `acp-server-*.log`, per-account cooldowns, and optional 1× auto-resume (`paseo send --no-wait --behavior queue "lanjutkan"`).
   - **Claude Code (`claude`):** OAuth login, live usage bars, multi-account profile vault.
   - **Codex Native (`codex`):** Device/OAuth login, multi-account profile vault.
   - **Kiro CLI (`kiro-cli`):** 3 device-flow login modes (Builder ID, Google, GitHub), live `getUsageLimits` credit gauge, and `auth_kv` multi-account profile vault.
2. **GitHub CLI (`gh`) + Auto SSH Key Sync:** Device-flow login + generates/registers a dedicated `paseo-oci` SSH key for `git pull/push`.
3. **AWS CLI (`aws login --remote`):** Browser authorization-code flow without needing a localhost callback port + `sts get-caller-identity` check.
4. **9Router & OAuth Callback Helper:** SQLite backup/restore, account/key summary, and manual OAuth callback forwarder (accepts `1455` Codex & `56121` xAI callbacks from a phone or remote browser).
5. **CLI Updater & Rollback:** Checks latest npm/release versions and upgrades/rolls back tools cleanly.
6. **Systemd Service Manager & Log Viewer:** Restart/status/logs for all allowlisted units via least-privilege `sudo -n`.

## Installation

### Automated (Recommended)
Copy this skill repository to the OCI VM (e.g. `/tmp/paseo-oci-panel-skill`) and run:

```bash
bash /tmp/paseo-oci-panel-skill/scripts/install-panel-on-oci.sh
```

The installer:
1. Ensures `python3-cryptography` is installed (required for RS256 JWKS verification in Phase 3).
2. Copies `templates/panel/{server.py,index.html,prune_meta_keys.py,run_scheduled_meta_audit.py}` into `/home/paseo/.local/share/paseo-panel/` with `0700`/`0600` permissions owned by `paseo:paseo`.
3. Syntax-checks all Python files (`python3 -W error -m py_compile`).
4. Installs `/etc/sudoers.d/paseo-panel` (`0440 root:root`) **only after `visudo -cf` passes**.
5. Installs and enables `/etc/systemd/system/paseo-panel.service`.

### Optional Environment Overrides in `paseo-panel.service`
`templates/panel/server.py` reads these optional environment variables:
- `PASEO_PANEL_HOME`: defaults to `Path.home()` (`/home/paseo`).
- `PASEO_PANEL_WORKDIR`: working directory used when launching interactive auth PTYs (defaults to `$HOME`, set to `/home/paseo/src` in the unit file).
- `PASEO_TOOLING_DIR`: optional custom tooling root (defaults to `$HOME/.session-import/tooling`).
- `AWS_IAM_CREDENTIALS_FILE`: optional path to check for a local `.aws-credentials` file (defaults to `$HOME/.aws-credentials`).

## Sudoers Discipline
Whenever you add a new unit to `ALLOWED_UNITS` in `server.py`, you **MUST** also add its exact `systemctl` and `journalctl` commands to `/etc/sudoers.d/paseo-panel` and validate with `sudo visudo -cf /etc/sudoers.d/paseo-panel`. Otherwise `/api/status` will report `"sudo: a password is required"` for that unit.

## Phase 2 Verification Gate
```bash
ssh oci-paseo '
  curl -fsS http://127.0.0.1:6780/api/health && echo ""
  curl -fsS http://127.0.0.1:6780/api/status/system | python3 -m json.tool | head -n 35
'
```
Confirm:
- `GET http://127.0.0.1:6780/` returns `200 OK`.
- `GET http://127.0.0.1:6780/api/status/system` shows `active` for every enabled service and **zero** `"sudo: a password is required"` strings.
- `sudo ss -tlnp | grep :6780` shows strictly `127.0.0.1:6780`.
