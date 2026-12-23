#!/usr/bin/env bash
set -euo pipefail

# End-to-end verification for the Paseo OCI Control Panel + 9Router + Cloudflare Access stack.
# Usage (from MacBook/client):
#   SSH_HOST=oci-paseo PANEL_HOST=panel.example.com ROUTER_HOST=router.example.com bash scripts/verify-stack.sh
# Usage (loopback-only without Cloudflare domains):
#   SSH_HOST=oci-paseo bash scripts/verify-stack.sh

SSH_HOST="${SSH_HOST:-oci-paseo}"
PANEL_HOST="${PANEL_HOST:-}"
ROUTER_HOST="${ROUTER_HOST:-}"

echo "=== 1. OCI Systemd Services & Loopback-Only Port Audit ==="
ssh -o BatchMode=yes "$SSH_HOST" '
set -euo pipefail
for u in paseo-oci.service paseo-panel.service paseo-9router.service cloudflared-paseo-panel.service; do
  if systemctl list-unit-files "$u" 2>/dev/null | grep -q "$u"; then
    printf "  %-34s => %s\n" "$u" "$(systemctl is-active "$u" || true)"
  fi
done
echo "--- Listening ports check (6767/6780/20128 must be 127.0.0.1 only) ---"
BAD=$(sudo ss -tlnp | grep -E ":(6767|6780|20128)\b" | grep -v "127\.0\.0\.1:" || true)
if [ -n "$BAD" ]; then
  echo "[FAIL] Non-loopback binding detected:"
  echo "$BAD"
  exit 1
fi
sudo ss -tlnp | grep -E ":(6767|6780|20128)\b" || true
echo "[OK] All core ports strictly bound to 127.0.0.1"

echo "--- Control Panel /api/health & /api/status ---"
curl -fsS --max-time 8 http://127.0.0.1:6780/api/health && echo ""
python3 - << "PY"
import json, urllib.request
with urllib.request.urlopen("http://127.0.0.1:6780/api/status/system", timeout=15) as r:
    d = json.loads(r.read().decode())
svcs = d.get("data", {}).get("services", {})
for k, v in svcs.items():
    print("  panel_svc %-34s => %s" % (k, v))
    if "password is required" in str(v).lower():
        raise SystemExit("FAIL: sudoers missing unit " + k)
print("[OK] Panel sudoers verified with zero password prompts")
PY
'

if [ -n "$PANEL_HOST" ]; then
  echo ""
  echo "=== 2. Cloudflare Access Gate & Origin Fail-Closed Checks ==="
  P_CODE=$(curl -sS -o /dev/null -w "%{http_code}" --max-time 10 "https://${PANEL_HOST}/")
  echo "  GET https://${PANEL_HOST}/ (unauth) => HTTP ${P_CODE}"
  test "$P_CODE" = "302" -o "$P_CODE" = "403"

  if [ -n "$ROUTER_HOST" ]; then
    R_CODE=$(curl -sS -o /dev/null -w "%{http_code}" --max-time 10 "https://${ROUTER_HOST}/dashboard")
    echo "  GET https://${ROUTER_HOST}/dashboard (unauth) => HTTP ${R_CODE}"
    test "$R_CODE" = "302" -o "$R_CODE" = "403"
  fi

  # Verify origin rejects spoofed Host without valid Cloudflare Access RS256 JWT
  ORIG_CODE=$(ssh -o BatchMode=yes "$SSH_HOST" "curl -sS -o /dev/null -w '%{http_code}' -H 'Host: ${PANEL_HOST}' http://127.0.0.1:6780/api/status")
  echo "  Origin http://127.0.0.1:6780/api/status with Host=${PANEL_HOST} (no JWT) => HTTP ${ORIG_CODE}"
  test "$ORIG_CODE" = "403"
  echo "[OK] Cloudflare Access gate + origin RS256 fail-closed verified"
fi

echo ""
echo "[ALL CHECKS PASSED]"
