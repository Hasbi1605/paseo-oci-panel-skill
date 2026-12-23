#!/usr/bin/env bash
set -euo pipefail

# Idempotent installer for the Paseo OCI Control Panel on an Ubuntu ARM64 OCI VM.
# Run as an admin user with passwordless sudo (e.g. ubuntu) from the cloned skill repo directory,
# or copy the skill repo onto the VM and execute:
#   bash scripts/install-panel-on-oci.sh

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
PASEO_USER="${PASEO_USER:-paseo}"
PANEL_DIR="/home/${PASEO_USER}/.local/share/paseo-panel"

if ! id "$PASEO_USER" >/dev/null 2>&1; then
  echo "[INFO] Creating locked service user '$PASEO_USER'..."
  sudo useradd -m -s /bin/bash "$PASEO_USER"
  sudo passwd -l "$PASEO_USER" >/dev/null
fi

echo "[INFO] Ensuring python3-cryptography (needed for RS256 Cloudflare Access JWT verification)..."
if ! python3 -c "import cryptography" >/dev/null 2>&1; then
  sudo apt-get update -qq
  sudo apt-get install -y -qq python3-cryptography
fi

echo "[INFO] Installing Control Panel files into ${PANEL_DIR}..."
sudo -u "$PASEO_USER" mkdir -p "$PANEL_DIR" "/home/${PASEO_USER}/src" "/home/${PASEO_USER}/.local/bin"
sudo install -m 0700 -o "$PASEO_USER" -g "$PASEO_USER" "${REPO_ROOT}/templates/panel/server.py" "${PANEL_DIR}/server.py"
sudo install -m 0600 -o "$PASEO_USER" -g "$PASEO_USER" "${REPO_ROOT}/templates/panel/index.html" "${PANEL_DIR}/index.html"
sudo install -m 0700 -o "$PASEO_USER" -g "$PASEO_USER" "${REPO_ROOT}/templates/panel/prune_meta_keys.py" "${PANEL_DIR}/prune_meta_keys.py"
sudo install -m 0700 -o "$PASEO_USER" -g "$PASEO_USER" "${REPO_ROOT}/templates/panel/run_scheduled_meta_audit.py" "${PANEL_DIR}/run_scheduled_meta_audit.py"

echo "[INFO] Validating Python syntax..."
sudo -u "$PASEO_USER" python3 -W error -m py_compile \
  "${PANEL_DIR}/server.py" \
  "${PANEL_DIR}/prune_meta_keys.py" \
  "${PANEL_DIR}/run_scheduled_meta_audit.py"

echo "[INFO] Installing least-privilege sudoers (/etc/sudoers.d/paseo-panel)..."
TMP_SUDO="$(mktemp)"
sed "s/\bpaseo\b/${PASEO_USER}/g" "${REPO_ROOT}/templates/systemd/sudoers-paseo-panel" > "$TMP_SUDO"
sudo visudo -cf "$TMP_SUDO"
sudo install -m 0440 -o root -g root "$TMP_SUDO" /etc/sudoers.d/paseo-panel
rm -f "$TMP_SUDO"

echo "[INFO] Installing systemd unit paseo-panel.service..."
TMP_UNIT="$(mktemp)"
sed "s|/home/paseo|/home/${PASEO_USER}|g; s|User=paseo|User=${PASEO_USER}|g; s|Group=paseo|Group=${PASEO_USER}|g" \
  "${REPO_ROOT}/templates/systemd/paseo-panel.service" > "$TMP_UNIT"
sudo install -m 0644 -o root -g root "$TMP_UNIT" /etc/systemd/system/paseo-panel.service
rm -f "$TMP_UNIT"

sudo systemctl daemon-reload
sudo systemctl enable --now paseo-panel.service
sleep 1

echo "[INFO] Verifying Control Panel health on 127.0.0.1:6780..."
curl -fsS --max-time 5 http://127.0.0.1:6780/api/health
echo ""
echo "[OK] Paseo OCI Control Panel is active on 127.0.0.1:6780"
