# Phase 1 — OCI Always Free ARM64 VM & Base Tooling

## 1. OCI Compute Instance Specs (Always Free Eligible)
Oracle Cloud Always Free gives up to **4 OCPU / 24 GB RAM / 200 GB Block Storage** across your tenancy. Recommended sizing for this server:

- **Shape:** `VM.Standard.A1.Flex` (ARM64 / `aarch64`)
- **Resources:** `2 OCPU`, `12 GB RAM`, `100 GB` Boot Volume *(leaves 2 OCPU / 12 GB RAM / 100 GB free for a second VM)*
- **OS Image:** Ubuntu 24.04 Minimal / Standard (`aarch64`)
- **Network / VCN Security List:**
  - Ingress: **ONLY** `TCP 22` from `<YOUR_HOME_IP>/32` (no `0.0.0.0/0` SSH, no open web ports!).
  - Egress: `0.0.0.0/0` all protocols.

> **Online disk resize tip (if provisioned at 47 GB initially):** Increase Boot Volume to `100 GB` in OCI Console (or `oci bv boot-volume update --size-in-gbs 100`), then expand online with zero reboot:
> ```bash
> sudo growpart /dev/sda 1 && sudo resize2fs /dev/sda1 && df -h /
> ```

## 2. SSH Config on Your Laptop (`~/.ssh/config`)
```sshconfig
Host oci-paseo
    HostName <YOUR_OCI_PUBLIC_IP>
    User ubuntu
    IdentityFile ~/.ssh/oci-paseo-ed25519
    IdentitiesOnly yes
    BatchMode yes
    ServerAliveInterval 15
    ServerAliveCountMax 3
```

## 3. Create Locked Service User `paseo` & Install System Packages
Run on OCI via `ssh oci-paseo`:

```bash
# 1. Create dedicated non-sudo service user with locked password
sudo useradd -m -s /bin/bash paseo
sudo passwd -l paseo
sudo -u paseo mkdir -p /home/paseo/{.local/bin,.local/share/paseo-panel,src}

# 2. Core packages (includes python3-cryptography for Cloudflare Access RS256 JWKS verification)
sudo apt-get update
sudo apt-get install -y curl git unzip ripgrep jq sqlite3 python3 python3-venv python3-cryptography ca-certificates gnupg

# 3. Node.js 22 LTS (ARM64)
curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash -
sudo apt-get install -y nodejs

# 4. GitHub CLI (gh)
sudo mkdir -p -m 755 /etc/apt/keyrings
curl -fsSL https://cli.github.com/packages/githubcli-archive-keyring.gpg | sudo tee /etc/apt/keyrings/githubcli-archive-keyring.gpg >/dev/null
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/githubcli-archive-keyring.gpg] https://cli.github.com/packages/stable main" \
  | sudo tee /etc/apt/sources.list.d/github-cli.list >/dev/null
sudo apt-get update && sudo apt-get install -y gh

# 5. AWS CLI v2 (ARM64 — optional, enables the AWS CLI remote login card in the panel)
curl -fsSL "https://awscli.amazonaws.com/awscli-exe-linux-aarch64.zip" -o /tmp/awscliv2.zip
unzip -q /tmp/awscliv2.zip -d /tmp && sudo /tmp/aws/install && rm -rf /tmp/aws /tmp/awscliv2.zip
```

## 4. Install Paseo CLI, 9Router, and AI Coding CLIs (as user `paseo`)
Keep user-scoped npm globals under `/home/paseo/.local` so `paseo-panel`'s built-in updater can manage versions cleanly without root:

```bash
sudo -u paseo bash -lc '
npm config set prefix "$HOME/.local"
export PATH="$HOME/.local/bin:$PATH"

# Core daemon & multi-account router
npm install -g @getpaseo/cli 9router

# AI Coding CLIs (install whichever you use)
npm install -g @openai/codex @anthropic-ai/claude-code

# Verify binaries exist in /home/paseo/.local/bin
ls -la ~/.local/bin/{paseo,9router,codex,claude}
'
```

### Optional Additional AI CLIs Supported by the Control Panel
- **Antigravity CLI (`agy`):** Install per Antigravity Linux ARM64 docs so `agy` is on `/home/paseo/.local/bin/agy`. The panel supports `agy >= 1.5.30` unified OAuth (`antigravity-oauth-token-unified`), `agy login --no-browser`, live quota + reset ETA, ACP process recycling on switch, and the background Auto-Switch Watcher.
- **Kiro CLI (`kiro-cli`):** Install the ARM64 binary into `/home/paseo/.local/bin/kiro-cli`. The panel supports Builder ID / Google / GitHub device-flow login, live credit quota (`getUsageLimits`), and multi-account `auth_kv` profile switching.
- **OpenCode (`opencode`)** and **Command Code (`cmd`):** Install into `/home/paseo/.local/bin/` if desired.

## 5. Enable `paseo-oci.service` and `paseo-9router.service`
Install both unit files from `templates/systemd/`:

```bash
sudo install -m 0644 -o root -g root templates/systemd/paseo-oci.service /etc/systemd/system/paseo-oci.service
sudo install -m 0644 -o root -g root templates/systemd/paseo-9router.service /etc/systemd/system/paseo-9router.service
sudo systemctl daemon-reload
sudo systemctl enable --now paseo-oci.service paseo-9router.service
```

## Phase 1 Verification Gate
```bash
sudo systemctl is-active paseo-oci.service paseo-9router.service
sudo ss -tlnp | grep -E ":(6767|20128)\b"
# Both MUST show 127.0.0.1:6767 and 127.0.0.1:20128 (never 0.0.0.0)
```
