# Phase 5 (Optional) — Cloudflare WARP SOCKS5 + Privoxy HTTP Proxy & Daily Meta Key Audit

Skip this phase if you do not need a loopback WARP egress proxy or automated 9Router Meta API key pruning. The Control Panel gracefully marks unused optional services as inactive without affecting core Paseo or 9Router operation.

## 1. Cloudflare WARP in Local Proxy Mode (`127.0.0.1:40000`)
Running WARP in **`proxy` mode** (NOT full-tunnel mode!) ensures SSH and all server traffic stay untouched while specific services can opt into Cloudflare egress via `socks5h://127.0.0.1:40000`:

```bash
curl -fsSL https://pkg.cloudflareclient.com/pubkey.gpg | sudo gpg --yes --dearmor --output /usr/share/keyrings/cloudflare-warp-archive-keyring.gpg
echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/cloudflare-warp-archive-keyring.gpg] https://pkg.cloudflareclient.com/ $(lsb_release -cs) main" \
  | sudo tee /etc/apt/sources.list.d/cloudflare-client.list
sudo apt-get update && sudo apt-get install -y cloudflare-warp

sudo systemctl enable --now warp-svc.service
warp-cli registration new
warp-cli mode proxy
warp-cli proxy port 40000
warp-cli connect
warp-cli status
```

## 2. Privoxy HTTP-to-SOCKS5 Bridge (`127.0.0.1:40001 -> 127.0.0.1:40000`)
Many Python/Node HTTP clients work best with `HTTPS_PROXY=http://127.0.0.1:40001`. Configure Privoxy strictly on loopback:

```bash
sudo apt-get install -y privoxy
sudo tee /etc/privoxy/config >/dev/null << 'EOF'
confdir /etc/privoxy
logdir /var/log/privoxy
listen-address 127.0.0.1:40001
toggle 1
enable-remote-toggle 0
enable-remote-http-toggle 0
enable-edit-actions 0
enforce-blocks 0
buffer-limit 4096
forwarded-connect-retries 0
accept-intercepted-requests 0
allow-cgi-request-crunching 0
split-large-forms 0
keep-alive-timeout 60
tolerate-pipelining 1
socket-timeout 300
forward-socks5t / 127.0.0.1:40000 .
EOF
sudo systemctl enable --now privoxy.service
curl --proxy http://127.0.0.1:40001 -fsS https://www.cloudflare.com/cdn-cgi/trace | grep -E "^(ip|warp)="
```

## 3. Scheduled Daily Meta Key Audit (`paseo-meta-audit.timer`)
If you manage a large OpenAI-compatible Meta key pool in 9Router, install the daily audit timer (`03:00 WIB / 20:00 UTC`) from `templates/systemd/`:

```bash
sudo install -m 0644 -o root -g root templates/systemd/paseo-meta-audit.service /etc/systemd/system/paseo-meta-audit.service
sudo install -m 0644 -o root -g root templates/systemd/paseo-meta-audit.timer /etc/systemd/system/paseo-meta-audit.timer
sudo systemctl daemon-reload
sudo systemctl enable --now paseo-meta-audit.timer
```
You can toggle this schedule and trigger manual audits directly from the Control Panel's **9Router & Meta Keys** tab.
