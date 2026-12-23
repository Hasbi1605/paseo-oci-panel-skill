#!/usr/bin/env bash
set -euo pipefail

# Foreground SSH port-forward managed by macOS launchd (KeepAlive=true).
# Set SSH_HOST to your ~/.ssh/config alias for the OCI VM (default: oci-paseo).
#
# Forwarded ports:
#   L 6780  -> OCI Control Panel (http://127.0.0.1:6780)
#   L 20129 -> OCI 9Router Dashboard (http://127.0.0.1:20129/dashboard)
#   L 1455  -> OCI 9Router OpenAI/Codex OAuth callback (IPv4 + IPv6 localhost)
#   L 56121 -> OCI 9Router xAI OAuth callback
#   R 16767 <- Reverse loopback tunnel so OCI Paseo can reach MacBook Paseo daemon (127.0.0.1:6767)
SSH_HOST="${SSH_HOST:-oci-paseo}"

exec /usr/bin/ssh \
  -N \
  -o BatchMode=yes \
  -o ExitOnForwardFailure=yes \
  -o ServerAliveInterval=15 \
  -o ServerAliveCountMax=3 \
  -o ControlMaster=no \
  -L 127.0.0.1:6780:127.0.0.1:6780 \
  -L 127.0.0.1:20129:127.0.0.1:20128 \
  -L 127.0.0.1:1455:127.0.0.1:1455 \
  -L [::1]:1455:127.0.0.1:1455 \
  -L 127.0.0.1:56121:127.0.0.1:56121 \
  -R 127.0.0.1:16767:127.0.0.1:6767 \
  "$SSH_HOST"
