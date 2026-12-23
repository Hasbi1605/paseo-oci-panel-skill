#!/usr/bin/env python3
"""
Provision Cloudflare Zero Trust Access + Named Tunnel + Proxied DNS CNAMEs
for Paseo OCI Control Panel (panel.<domain>) and 9Router (router.<domain>).

Security design:
  1. Creates Cloudflare Access apps FIRST (before starting cloudflared), so
     neither subdomain is ever exposed unauthenticated.
  2. Protects both apps with Owner Email OTP + MFA (30-day session by default).
  3. Optionally creates a scoped Service Token ONLY for router.<domain> so
     local Codex/IDE clients can use it as a private HTTPS AI Gateway.
  4. Writes secrets ONLY to 0600 files (never prints tokens/keys to stdout).

Required environment variables:
  CLOUDFLARE_API_TOKEN (recommended, scoped) OR (CLOUDFLARE_EMAIL + CLOUDFLARE_API_KEY)
  CF_ACCOUNT_ID        Cloudflare Account ID
  CF_ZONE_NAME         Root zone domain (e.g. example.com)
  OWNER_EMAIL          Owner email allowed through Cloudflare Access
  PANEL_HOST           (default: panel.<CF_ZONE_NAME>)
  ROUTER_HOST          (default: router.<CF_ZONE_NAME>)
  TUNNEL_NAME          (default: paseo-oci-panel)
  SESSION_DURATION     (default: 720h = 30 days)
  CREATE_SERVICE_TOKEN (default: 1 — creates Service Auth token for router host)
"""

from __future__ import annotations

import json
import os
import secrets
import sys
import urllib.error
import urllib.request
from pathlib import Path

BASE = "https://api.cloudflare.com/client/v4"


def build_headers() -> dict[str, str]:
    tok = os.environ.get("CLOUDFLARE_API_TOKEN", "").strip()
    if tok:
        return {"Authorization": f"Bearer {tok}", "Content-Type": "application/json"}
    email = os.environ.get("CLOUDFLARE_EMAIL", "").strip()
    key = os.environ.get("CLOUDFLARE_API_KEY", "").strip()
    if email and key:
        return {"X-Auth-Email": email, "X-Auth-Key": key, "Content-Type": "application/json"}
    raise SystemExit("Set CLOUDFLARE_API_TOKEN or (CLOUDFLARE_EMAIL + CLOUDFLARE_API_KEY).")


HEADERS = build_headers()


def cf(method: str, path: str, body: dict | None = None) -> dict:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, headers=HEADERS, method=method)
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        err = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"Cloudflare API HTTP {exc.code} {method} {path}: {err[:500]}") from exc


def write_secret_file(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(content)
    os.chmod(str(path), 0o600)


def main() -> int:
    account_id = os.environ["CF_ACCOUNT_ID"].strip()
    zone_name = os.environ["CF_ZONE_NAME"].strip().lower()
    owner_email = os.environ["OWNER_EMAIL"].strip().lower()
    panel_host = os.environ.get("PANEL_HOST", f"panel.{zone_name}").strip().lower()
    router_host = os.environ.get("ROUTER_HOST", f"router.{zone_name}").strip().lower()
    tunnel_name = os.environ.get("TUNNEL_NAME", "paseo-oci-panel").strip()
    session_duration = os.environ.get("SESSION_DURATION", "720h").strip()
    create_svc_tok = os.environ.get("CREATE_SERVICE_TOKEN", "1").strip() not in ("0", "false", "no")
    out_dir = Path(os.environ.get("OUT_DIR", "./.cf-provision-out")).resolve()

    # 1. Resolve Zone ID & Zero Trust Org team domain + OTP IdP
    zones = cf("GET", f"/zones?name={zone_name}")["result"]
    if not zones:
        raise RuntimeError(f"Zone not found in Cloudflare account: {zone_name}")
    zone_id = zones[0]["id"]

    org = cf("GET", f"/accounts/{account_id}/access/organizations")["result"]
    team_domain = org["auth_domain"]
    idps = cf("GET", f"/accounts/{account_id}/access/identity_providers")["result"]
    otp_idps = [i["id"] for i in idps if i.get("type") == "onetimepin"]
    if not otp_idps:
        raise RuntimeError("No One-Time PIN identity provider found in Zero Trust org.")
    idp_id = otp_idps[0]

    mfa_cfg = {
        "allowed_authenticators": ["totp", "biometrics", "security_key"],
        "session_duration": session_duration,
        "mfa_disabled": False,
    }

    # 2. Create Access Applications FIRST (fail-closed before tunnel starts)
    def ensure_access_app(name: str, domain: str) -> dict:
        existing = cf("GET", f"/accounts/{account_id}/access/apps")["result"]
        for a in existing:
            if a.get("domain") == domain:
                print(f"[SKIP] Access app already exists for {domain} (id={a['id']})")
                return a
        app = cf("POST", f"/accounts/{account_id}/access/apps", {
            "name": name,
            "domain": domain,
            "type": "self_hosted",
            "session_duration": session_duration,
            "auto_redirect_to_identity": True,
            "allowed_idps": [idp_id],
            "http_only_cookie_attribute": True,
            "same_site_cookie_attribute": "lax",
            "mfa_config": mfa_cfg,
        })["result"]
        cf("POST", f"/accounts/{account_id}/access/apps/{app['id']}/policies", {
            "name": "Owner only with MFA",
            "decision": "allow",
            "precedence": 1,
            "include": [{"email": {"email": owner_email}}],
            "mfa_config": mfa_cfg,
        })
        print(f"[OK] Created Access app '{name}' for {domain} (id={app['id']})")
        return app

    panel_app = ensure_access_app("Paseo OCI Control Panel", panel_host)
    router_app = ensure_access_app("Paseo OCI 9Router", router_host)

    # 3. Optionally create Service Token scoped ONLY to router_host
    if create_svc_tok:
        tok = cf("POST", f"/accounts/{account_id}/access/service_tokens", {
            "name": f"codex-local-{tunnel_name}",
            "duration": "8760h",
        })["result"]
        cf("POST", f"/accounts/{account_id}/access/apps/{router_app['id']}/policies", {
            "name": "Allow local Codex AI Gateway via Service Token",
            "decision": "non_identity",
            "precedence": 2,
            "include": [{"service_token": {"token_id": tok["id"]}}],
        })
        write_secret_file(
            out_dir / "cf-access-9router.env",
            f"ROUTER9_UPSTREAM_HOST={router_host}\n"
            f"CF_ACCESS_9ROUTER_CLIENT_ID={tok['client_id']}\n"
            f"CF_ACCESS_9ROUTER_CLIENT_SECRET={tok['client_secret']}\n",
        )
        print(f"[OK] Created Service Token for {router_host} -> saved 0600 to {out_dir / 'cf-access-9router.env'}")

    # 4. Create Named Cloudflare Tunnel + Remote Ingress Config
    tunnel = cf("POST", f"/accounts/{account_id}/cfd_tunnel", {
        "name": tunnel_name,
        "config_src": "cloudflare",
        "tunnel_secret": secrets.token_hex(32),
    })["result"]
    tunnel_id = tunnel["id"]
    tunnel_token = cf("GET", f"/accounts/{account_id}/cfd_tunnel/{tunnel_id}/token")["result"]

    cf("PUT", f"/accounts/{account_id}/cfd_tunnel/{tunnel_id}/configurations", {
        "config": {
            "ingress": [
                {"hostname": panel_host, "service": "http://127.0.0.1:6780"},
                {"hostname": router_host, "service": "http://127.0.0.1:20128"},
                {"service": "http_status:404"},
            ]
        }
    })
    print(f"[OK] Created Tunnel '{tunnel_name}' (id={tunnel_id}) with ingress for {panel_host} & {router_host}")

    # 5. Create Proxied DNS CNAME Records
    cname_target = f"{tunnel_id}.cfargotunnel.com"
    for host in (panel_host, router_host):
        existing_dns = cf("GET", f"/zones/{zone_id}/dns_records?type=CNAME&name={host}")["result"]
        if existing_dns:
            print(f"[SKIP] DNS CNAME already exists for {host}")
        else:
            cf("POST", f"/zones/{zone_id}/dns_records", {
                "type": "CNAME",
                "name": host,
                "content": cname_target,
                "proxied": True,
                "ttl": 1,
            })
            print(f"[OK] Created proxied CNAME {host} -> {cname_target}")

    # 6. Write OCI provisioning files (0600, never printed)
    write_secret_file(out_dir / "paseo-panel.env", f"TUNNEL_TOKEN={tunnel_token}\n")
    write_secret_file(
        out_dir / "cf-access.json",
        json.dumps({
            "team_domain": team_domain,
            "panel_host": panel_host,
            "router_host": router_host,
            "panel_aud": panel_app["aud"],
            "router_aud": router_app["aud"],
            "allowed_emails": [owner_email],
        }, indent=2) + "\n",
    )

    print("\nProvisioning files written (chmod 600):")
    print(f"  1. {out_dir / 'paseo-panel.env'}  -> copy to OCI /etc/cloudflared/paseo-panel.env (0600 root:root)")
    print(f"  2. {out_dir / 'cf-access.json'}   -> copy to OCI /home/paseo/.local/share/paseo-panel/cf-access.json (0600 paseo:paseo)")
    if create_svc_tok:
        print(f"  3. {out_dir / 'cf-access-9router.env'} -> copy to MacBook ~/.codex/secrets/cf-access-9router.env (0600)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
