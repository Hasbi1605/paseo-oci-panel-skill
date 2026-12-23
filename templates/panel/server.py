#!/usr/bin/env python3
"""Private loopback-only OCI Paseo Control Panel (127.0.0.1:6780)."""

from __future__ import annotations
from urllib.parse import urlencode
import urllib.request

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import base64
import fcntl
from functools import wraps
import hashlib
import hmac
import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import pty
import re
import secrets
import select
import shutil
import socket
import sqlite3
import struct
import subprocess
import termios
import threading
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen

HOST = "127.0.0.1"
PORT = 6780
BASE_DIR = Path(__file__).resolve().parent
HOME = Path(os.environ.get("PASEO_PANEL_HOME") or Path.home())
TOOLING_DIR = Path(os.environ.get("PASEO_TOOLING_DIR") or (HOME / ".session-import" / "tooling"))
LOCAL_BIN = HOME / ".local" / "bin"
DB_PATH = HOME / ".9router" / "db" / "data.sqlite"
BACKUPS_DIR = HOME / ".9router" / "backups"
OPENCODE_CFG = HOME / ".config" / "opencode" / "opencode.json"
META_REPORT_PATH = BASE_DIR / "last-meta-audit.json"
INDEX_PATH = BASE_DIR / "index.html"

CSRF_TOKEN = secrets.token_hex(32)
BASE_ALLOWED_HOSTS = {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}
BASE_ALLOWED_ORIGINS = {f"http://127.0.0.1:{PORT}", f"http://localhost:{PORT}"}
ALLOWED_UNITS = (
    "paseo-oci.service",
    "paseo-9router.service",
    "paseo-muse-meta.service",
    "paseo-muse-opencode.service",
    "warp-svc.service",
    "privoxy.service",
    "cloudflared-paseo-panel.service",
)
UNIT_SET = set(ALLOWED_UNITS)
LOG_UNIT_SET = set((*ALLOWED_UNITS, "paseo-panel.service", "paseo-meta-audit.service"))
META_TIMER_UNIT = "paseo-meta-audit.timer"

PROFILE_NAME_RE = re.compile(r"^[a-zA-Z0-9._-]{1,40}$")
BACKUP_NAME_RE = re.compile(r"^data\.sqlite\.[A-Za-z0-9._-]{1,80}$")
SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$")
ANSI_RE = re.compile(r"\x1b\[[0-9;?<>]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
URL_RE = re.compile(r"https://[^\s<>\x00-\x1f\"'`]+")
DEVICE_CODE_RE = re.compile(r"\b[A-Z0-9]{4,5}-[A-Z0-9]{4,5}\b")

SECRET_REDACT_PATTERNS = (
    (re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}"), r"\1[REDACTED]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{8,}\b"), "sk-[REDACTED]"),
    (re.compile(r"(?i)\b(x-api-key|authorization|cookie|set-cookie)\s*([:=])\s*[^\s,;\"']+"), r"\1\2 [REDACTED]"),
    (re.compile(r"(?i)([?&](?:code|access_token|refresh_token|id_token|token|key|api_key|secret)=)[^&\s\"'<>]+"), r"\1[REDACTED]"),
)

TOOL_ENV = {
    **os.environ,
    "HOME": str(HOME),
    "PASEO_HOME": str(HOME / ".paseo"),
    "PATH": ":".join(
        [str(LOCAL_BIN)]
        + [str(p) for p in sorted(TOOLING_DIR.glob("node-*/bin"), reverse=True) if p.is_dir()]
        + [p for p in os.environ.get("PATH", "").split(":") if p]
        + ["/usr/local/bin", "/usr/bin", "/bin"]
    ),
}

NPM_TOOLS = {
    "9router": {"pkg": "9router", "prefix": "9router", "bin": "9router", "post": "restart_9router"},
    "paseo": {"pkg": "@getpaseo/cli", "prefix": "paseo-cli", "bin": "paseo", "post": "restart_paseo"},
    "codex": {"pkg": "@openai/codex", "prefix": "codex", "bin": "codex", "post": "reload_paseo"},
    "claude": {"pkg": "@anthropic-ai/claude-code", "prefix": "claude-code", "bin": "claude", "post": "reload_paseo"},
    "cmd": {"pkg": "command-code", "prefix": "command-code", "bin": "cmd", "post": "reload_paseo"},
}

AUTH_TOOLS = {
    "agy": {
        "active_file": HOME / ".gemini" / "antigravity-cli" / "antigravity-oauth-token-unified",
        "legacy_file": HOME / ".gemini" / "antigravity-cli" / "antigravity-oauth-token",
        "profiles_dir": HOME / ".gemini" / "antigravity-cli" / "saved-profiles",
    },
    "claude": {
        "active_file": HOME / ".claude" / ".credentials.json",
        "meta_file": HOME / ".claude.json",
        "profiles_dir": HOME / ".claude" / "saved-profiles",
    },
    "codex": {
        "active_file": HOME / ".codex" / "auth.json",
        "profiles_dir": HOME / ".codex" / "saved-profiles",
    },
    "kiro": {
        "active_file": HOME / ".local" / "share" / "kiro-cli" / "data.sqlite3",
        "profiles_dir": HOME / ".kiro" / "saved-profiles",
    },
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _strip_ansi(text: str) -> str:
    cleaned = ANSI_RE.sub("", text).replace("\r", "")
    return re.sub(r"─{41,}", "─" * 40, cleaned)


def _sanitize_log(text: str) -> str:
    out = _strip_ansi(text)
    for pat, repl in SECRET_REDACT_PATTERNS:
        out = pat.sub(repl, out)
    return out


def _semver_key(ver: str) -> tuple[int, int, int, str]:
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)(.*)$", ver)
    if not m:
        return (0, 0, 0, ver)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), m.group(4) or "~")


def _run(cmd: list[str], timeout: float = 10.0, env: dict[str, str] | None = None) -> tuple[int, str, str]:
    try:
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env or TOOL_ENV,
        )
        return res.returncode, res.stdout.strip(), res.stderr.strip()
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except Exception as exc:
        return 1, "", str(exc)


def _systemctl(action: str, unit: str) -> tuple[int, str]:
    if action not in {"is-active", "restart", "stop", "start"} or unit not in UNIT_SET:
        return 1, "invalid unit/action"
    rc, out, err = _run(["sudo", "-n", "/usr/bin/systemctl", action, unit], timeout=20.0)
    return rc, (out or err)


# --- Tailscale Status, Serve, and Dynamic Host Allowlist ---

_TS_CACHE: dict[str, Any] = {"ts": 0.0, "data": None}
_TS_LOCK = threading.Lock()


def _invalidate_ts_cache() -> None:
    with _TS_LOCK:
        _TS_CACHE["ts"] = 0.0


def _get_tailscale_status(force: bool = False) -> dict[str, Any]:
    with _TS_LOCK:
        if not force and _TS_CACHE["data"] and (time.time() - _TS_CACHE["ts"]) < 12.0:
            return dict(_TS_CACHE["data"])

    ts_bin = shutil.which("tailscale") or "/usr/bin/tailscale"
    if not Path(ts_bin).exists():
        data = {
            "installed": False,
            "backend_state": "NotInstalled",
            "connected": False,
            "ip": None,
            "dns_name": None,
            "hostname": None,
            "tailnet": None,
            "key_expiry": None,
            "serve_active": False,
            "urls": {},
        }
        with _TS_LOCK:
            _TS_CACHE["ts"] = time.time()
            _TS_CACHE["data"] = dict(data)
        return data

    rc, out, _ = _run([ts_bin, "status", "--json"], timeout=4.0)
    backend = "Unknown"
    ip_v4 = None
    dns_name = None
    host_name = None
    tailnet = None
    key_expiry = None
    if rc == 0 and out:
        try:
            st = json.loads(out)
            backend = str(st.get("BackendState") or "Unknown")
            self_info = st.get("Self") or {}
            ips = self_info.get("TailscaleIPs") or []
            for candidate in ips:
                if "." in str(candidate):
                    ip_v4 = str(candidate)
                    break
            raw_dns = str(self_info.get("DNSName") or "").rstrip(".")
            dns_name = raw_dns or None
            host_name = str(self_info.get("HostName") or "") or None
            key_expiry = self_info.get("KeyExpiry")
            cur_tailnet = st.get("CurrentTailnet") or {}
            tailnet = cur_tailnet.get("Name") or None
        except Exception:
            pass

    connected = backend == "Running" and bool(ip_v4)
    serve_active = False
    if connected:
        rc2, out2, _ = _run([ts_bin, "serve", "status", "--json"], timeout=4.0)
        if rc2 == 0 and out2:
            try:
                sv = json.loads(out2)
                serve_active = bool(sv.get("Web") or sv.get("TCP"))
            except Exception:
                serve_active = False

    urls: dict[str, str] = {}
    if connected and ip_v4:
        base_host = dns_name or ip_v4
        urls = {
            "panel": f"http://{ip_v4}:6780",
            "panel_dns": f"http://{base_host}:6780",
            "router9": f"http://{ip_v4}:20129/dashboard",
            "paseo_tcp": f"tcp://{ip_v4}:6767",
        }

    data = {
        "installed": True,
        "backend_state": backend,
        "connected": connected,
        "ip": ip_v4,
        "dns_name": dns_name,
        "hostname": host_name,
        "tailnet": tailnet,
        "key_expiry": key_expiry,
        "serve_active": serve_active,
        "urls": urls,
    }
    with _TS_LOCK:
        _TS_CACHE["ts"] = time.time()
        _TS_CACHE["data"] = dict(data)
    return data


CF_ACCESS_PATH = BASE_DIR / "cf-access.json"
_CF_JWKS_CACHE: dict[str, Any] = {"ts": 0.0, "keys": {}}
_CF_JWKS_LOCK = threading.Lock()


def _load_cf_access_cfg() -> dict[str, Any] | None:
    if not CF_ACCESS_PATH.is_file():
        return None
    try:
        d = json.loads(CF_ACCESS_PATH.read_text(encoding="utf-8"))
        if isinstance(d, dict) and d.get("team_domain") and d.get("panel_host") and d.get("panel_aud"):
            return d
    except Exception:
        pass
    return None


def _b64url_decode(s: str) -> bytes:
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode(s + pad)


def _get_cf_jwks(team_domain: str, force: bool = False) -> dict[str, Any]:
    with _CF_JWKS_LOCK:
        if not force and _CF_JWKS_CACHE["keys"] and (time.time() - _CF_JWKS_CACHE["ts"]) < 3600.0:
            return dict(_CF_JWKS_CACHE["keys"])
    from cryptography.hazmat.primitives.asymmetric import rsa
    url = f"https://{team_domain}/cdn-cgi/access/certs"
    req = urllib.request.Request(url, headers={"User-Agent": "Paseo-Panel-Access/1.0"})
    with urllib.request.urlopen(req, timeout=8) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    keys: dict[str, Any] = {}
    for jwk in (data.get("keys") or []):
        if jwk.get("kty") != "RSA" or not jwk.get("kid") or not jwk.get("n") or not jwk.get("e"):
            continue
        n_int = int.from_bytes(_b64url_decode(jwk["n"]), "big")
        e_int = int.from_bytes(_b64url_decode(jwk["e"]), "big")
        pub = rsa.RSAPublicNumbers(e_int, n_int).public_key()
        keys[str(jwk["kid"])] = pub
    with _CF_JWKS_LOCK:
        _CF_JWKS_CACHE["ts"] = time.time()
        _CF_JWKS_CACHE["keys"] = dict(keys)
    return keys


def _cf_access_public_info() -> dict[str, Any]:
    cfg = _load_cf_access_cfg()
    if not cfg:
        return {"enabled": False, "panel_host": None, "router_host": None}
    return {
        "enabled": True,
        "panel_host": str(cfg.get("panel_host") or "").strip().lower() or None,
        "router_host": str(cfg.get("router_host") or "").strip().lower() or None,
    }


def _verify_cf_access_jwt(token: str, cfg: dict[str, Any]) -> tuple[bool, str]:
    token = (token or "").strip()
    if not token or token.count(".") != 2:
        return False, "missing_or_malformed_jwt"
    try:
        h_b64, p_b64, s_b64 = token.split(".")
        header = json.loads(_b64url_decode(h_b64).decode("utf-8"))
        payload = json.loads(_b64url_decode(p_b64).decode("utf-8"))
        sig = _b64url_decode(s_b64)
    except Exception:
        return False, "invalid_jwt_encoding"

    if header.get("alg") != "RS256" or not header.get("kid"):
        return False, "unsupported_jwt_alg"

    team_domain = str(cfg["team_domain"]).strip()
    kid = str(header["kid"])
    try:
        keys = _get_cf_jwks(team_domain, force=False)
        if kid not in keys:
            keys = _get_cf_jwks(team_domain, force=True)
    except Exception:
        return False, "jwks_fetch_failed"

    pub = keys.get(kid)
    if pub is None:
        return False, "unknown_kid"

    try:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
        pub.verify(sig, signing_input, padding.PKCS1v15(), hashes.SHA256())
    except Exception:
        return False, "invalid_signature"

    now_ts = time.time()
    iss = str(payload.get("iss") or "")
    if iss != f"https://{team_domain}":
        return False, "invalid_issuer"

    aud_val = payload.get("aud")
    aud_list = aud_val if isinstance(aud_val, list) else ([aud_val] if aud_val else [])
    if str(cfg["panel_aud"]) not in [str(a) for a in aud_list]:
        return False, "invalid_audience"

    exp = float(payload.get("exp") or 0)
    if exp <= now_ts - 30:
        return False, "token_expired"
    nbf = payload.get("nbf")
    if nbf is not None and float(nbf) > now_ts + 60:
        return False, "token_not_yet_valid"

    allowed = {str(e).strip().lower() for e in (cfg.get("allowed_emails") or []) if str(e).strip()}
    email = str(payload.get("email") or "").strip().lower()
    if allowed and email not in allowed:
        return False, "email_not_allowed"

    return True, email or "ok"


def _allowed_hosts_and_origins() -> tuple[set[str], set[str]]:
    hosts = set(BASE_ALLOWED_HOSTS)
    origins = set(BASE_ALLOWED_ORIGINS)
    ts = _get_tailscale_status()
    if ts.get("connected"):
        ip_v4 = ts.get("ip")
        dns_name = ts.get("dns_name")
        host_name = ts.get("hostname")
        for h in (ip_v4, dns_name, host_name):
            if h:
                hosts.add(f"{h}:{PORT}")
                hosts.add(h)
                origins.add(f"http://{h}:{PORT}")
                origins.add(f"https://{h}")
                origins.add(f"https://{h}:{PORT}")
    cf_cfg = _load_cf_access_cfg()
    if cf_cfg and cf_cfg.get("panel_host"):
        ph = str(cf_cfg["panel_host"]).strip().lower()
        hosts.add(ph)
        origins.add(f"https://{ph}")
    return hosts, origins


def _configure_tailscale_serve() -> tuple[bool, list[str]]:
    ts_bin = shutil.which("tailscale") or "/usr/bin/tailscale"
    cmds = [
        [ts_bin, "serve", "--bg", "--http=6780", "http://127.0.0.1:6780"],
        [ts_bin, "serve", "--bg", "--http=20129", "http://127.0.0.1:20128"],
        [ts_bin, "serve", "--bg", "--tcp=6767", "tcp://127.0.0.1:6767"],
    ]
    logs: list[str] = []
    ok = True
    for cmd in cmds:
        rc, out, err = _run(cmd, timeout=15.0)
        logs.append(f"$ {' '.join(cmd)} -> rc={rc} {(out or err)[:180]}")
        if rc != 0:
            ok = False
    _invalidate_ts_cache()
    return ok, logs


def _tailscale_logout() -> tuple[bool, str]:
    ts_bin = shutil.which("tailscale") or "/usr/bin/tailscale"
    _run([ts_bin, "serve", "reset"], timeout=10.0)
    rc, out, err = _run([ts_bin, "logout"], timeout=15.0)
    _invalidate_ts_cache()
    return rc == 0, (out or err)


# --- Versions, Installed Rollback Targets, and Updates ---

def _first_version(cmd: list[str]) -> str:
    rc, out, err = _run(cmd, timeout=6.0)
    raw = (out or err).splitlines()[0] if (out or err) else "error"
    if rc != 0 and raw == "error":
        return "unknown"
    m = re.search(r"([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?)", raw)
    return m.group(1) if m else raw[:40]


_VER_CACHE: dict[str, Any] = {"ts": 0.0, "data": None}
_VER_LOCK = threading.Lock()


def _get_versions(force: bool = False) -> dict[str, str]:
    with _VER_LOCK:
        if not force and _VER_CACHE["data"] and (time.time() - _VER_CACHE["ts"]) < 30.0:
            return dict(_VER_CACHE["data"])
    specs = {
        "9router": [str(LOCAL_BIN / "9router"), "--version"],
        "paseo": [str(LOCAL_BIN / "paseo"), "--version"],
        "codex": [str(LOCAL_BIN / "codex"), "--version"],
        "claude": [str(LOCAL_BIN / "claude"), "--version"],
        "opencode": [str(LOCAL_BIN / "opencode"), "--version"],
        "agy": [str(LOCAL_BIN / "agy"), "--version"],
        "cmd": [str(LOCAL_BIN / "cmd"), "--version"],
    }
    out: dict[str, str] = {}
    with ThreadPoolExecutor(max_workers=7) as pool:
        futs = {pool.submit(_first_version, cmd): name for name, cmd in specs.items()}
        for fut, name in futs.items():
            out[name] = fut.result()
    with _VER_LOCK:
        _VER_CACHE["ts"] = time.time()
        _VER_CACHE["data"] = dict(out)
    return out


def _list_installed_versions() -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    if not TOOLING_DIR.is_dir():
        return result

    for tool, spec in NPM_TOOLS.items():
        prefix = spec["prefix"]
        bin_name = spec["bin"]
        link = TOOLING_DIR / f"{prefix}-current"
        active_ver = None
        if link.is_symlink():
            target_name = Path(os.readlink(link)).name
            if target_name.startswith(prefix + "-"):
                active_ver = target_name[len(prefix) + 1 :]
        vers = []
        for entry in TOOLING_DIR.iterdir():
            if not entry.is_dir() or not entry.name.startswith(prefix + "-"):
                continue
            ver = entry.name[len(prefix) + 1 :]
            if ver == "current" or not SEMVER_RE.match(ver):
                continue
            if (entry / "bin" / bin_name).exists():
                vers.append(ver)
        vers.sort(key=_semver_key, reverse=True)
        result[tool] = {"active": active_ver, "versions": vers, "rollback_supported": True}

    oc_link = TOOLING_DIR / "opencode-current"
    oc_active = None
    if oc_link.is_symlink():
        tname = Path(os.readlink(oc_link)).name
        if tname.startswith("opencode-"):
            oc_active = tname[len("opencode-") :]
    oc_vers = []
    for entry in TOOLING_DIR.iterdir():
        if entry.is_file() and entry.name.startswith("opencode-"):
            ver = entry.name[len("opencode-") :]
            if ver != "current" and SEMVER_RE.match(ver):
                oc_vers.append(ver)
    oc_vers.sort(key=_semver_key, reverse=True)
    result["opencode"] = {"active": oc_active, "versions": oc_vers, "rollback_supported": True}
    result["agy"] = {"active": None, "versions": [], "rollback_supported": False}
    return result


_UPDATE_CACHE: dict[str, Any] = {"ts": 0.0, "data": None}
_UPDATE_LOCK = threading.Lock()


def _fetch_json(url: str, timeout: float = 7.0) -> dict[str, Any]:
    req = Request(url, headers={"User-Agent": "Paseo-Panel/1.0"})
    with urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _check_latest_versions(force: bool = False) -> dict[str, Any]:
    with _UPDATE_LOCK:
        if not force and _UPDATE_CACHE["data"] and (time.time() - _UPDATE_CACHE["ts"]) < 60.0:
            return _UPDATE_CACHE["data"]

    urls = {
        "9router": "https://registry.npmjs.org/9router/latest",
        "paseo": "https://registry.npmjs.org/@getpaseo%2fcli/latest",
        "codex": "https://registry.npmjs.org/@openai%2fcodex/latest",
        "claude": "https://registry.npmjs.org/@anthropic-ai%2fclaude-code/latest",
        "cmd": "https://registry.npmjs.org/command-code/latest",
        "opencode": "https://registry.npmjs.org/@opencode%2fcli/latest",
        "agy": "https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/manifests/linux_arm64.json",
    }
    latest: dict[str, str] = {}
    with ThreadPoolExecutor(max_workers=8) as pool:
        versions = pool.submit(_get_versions, force)
        futs = {pool.submit(_fetch_json, u): k for k, u in urls.items()}
        installed = versions.result()
        for fut, name in futs.items():
            try:
                latest[name] = str(fut.result().get("version") or "unknown")
            except Exception:
                latest[name] = "error"

    items = {}
    for name in ("9router", "paseo", "codex", "claude", "opencode", "agy", "cmd"):
        cur = installed.get(name, "unknown")
        lat = latest.get(name, "error")
        can_update = (
            SEMVER_RE.match(cur or "") is not None
            and SEMVER_RE.match(lat or "") is not None
            and _semver_key(lat) > _semver_key(cur)
        )
        items[name] = {
            "installed": cur,
            "latest": lat,
            "update_available": can_update,
        }

    result = {"checked_at": _now(), "tools": items}
    with _UPDATE_LOCK:
        _UPDATE_CACHE["ts"] = time.time()
        _UPDATE_CACHE["data"] = result
    return result


# --- Auth & Profiles ---

_AGY_USAGE_CACHE: dict[str, Any] = {"ts": 0.0, "email": None, "ttl": 60.0, "data": None}
_AGY_USAGE_LAST_GOOD: dict[str, dict[str, Any]] = {}
_AGY_USAGE_LOCK = threading.Lock()

_CLAUDE_USAGE_CACHE: dict[str, Any] = {"ts": 0.0, "email": None, "data": None}
_CLAUDE_USAGE_LOCK = threading.Lock()


def _invalidate_agy_usage() -> None:
    with _AGY_USAGE_LOCK:
        _AGY_USAGE_CACHE["ts"] = 0.0
        _AGY_USAGE_CACHE["data"] = None


def _profile_slug_from_email(email: str) -> str:
    local = email.strip().lower().split("@", 1)[0]
    slug = re.sub(r"[^a-zA-Z0-9._-]+", "-", local).strip("._-")
    return (slug or "account")[:40]


# Serialize profile writes, including those made by the rotation thread.
_PROFILE_LOCKS = {tool: threading.RLock() for tool in AUTH_TOOLS}


def _profile_operation(fn):
    @wraps(fn)
    def locked(tool, *args, **kwargs):
        if tool not in AUTH_TOOLS:
            raise ValueError("Invalid tool")
        with _PROFILE_LOCKS[tool]:
            return fn(tool, *args, **kwargs)
    return locked


def _deleted_marker(tool: str, email: str) -> Path:
    # Do not store login details in the marker. Survives restarts and token refresh.
    key = hashlib.sha256(email.strip().lower().encode()).hexdigest()
    return AUTH_TOOLS[tool]["profiles_dir"] / f".deleted-{key}"


def _auto_save_agy_profile(*, new_login: bool = False) -> str | None:
    with _PROFILE_LOCKS["agy"]:
        return _save_agy_snapshot(new_login)


def _save_agy_snapshot(new_login: bool) -> str | None:
    active = AUTH_TOOLS["agy"]["active_file"]
    if not active.is_file():
        return None
    try:
        d = json.loads(active.read_text(encoding="utf-8"))
        if not isinstance(d, dict) or not d.get("token"):
            return None
        email = str(d.get("id_token_email") or "").strip().lower()
        if not email:
            return None
    except Exception:
        return None

    pdir = AUTH_TOOLS["agy"]["profiles_dir"]
    pdir.mkdir(parents=True, exist_ok=True)
    os.chmod(pdir, 0o700)

    # Reuse existing profile filename if this email is already saved under a custom name
    target_name = None
    for existing in sorted(pdir.glob("*.json")):
        if existing.name.endswith(".meta.json"):
            continue
        try:
            ed = json.loads(existing.read_text(encoding="utf-8"))
            if isinstance(ed, dict) and str(ed.get("id_token_email") or "").strip().lower() == email:
                target_name = existing.stem
                break
        except Exception:
            continue

    marker = _deleted_marker("agy", email)
    if not target_name and not new_login and marker.exists():
        return None
    if not target_name:
        base = _profile_slug_from_email(email)
        target_name = base
        idx = 2
        while (pdir / f"{target_name}.json").exists():
            target_name = f"{base[:35]}-{idx}"
            idx += 1

    dst = pdir / f"{target_name}.json"
    tmp = pdir / f".{target_name}.json.tmp"
    shutil.copy2(active, tmp)
    os.chmod(tmp, 0o600)
    os.replace(tmp, dst)
    marker.unlink(missing_ok=True)
    return target_name


def _get_agy_usage(active_email: str | None, force: bool = False) -> dict[str, Any] | None:
    if not active_email:
        return None
    norm_email = active_email.strip().lower()
    with _AGY_USAGE_LOCK:
        ttl = float(_AGY_USAGE_CACHE.get("ttl") or 60.0)
        if (
            not force
            and _AGY_USAGE_CACHE["data"] is not None
            and _AGY_USAGE_CACHE["email"] == norm_email
            and (time.time() - _AGY_USAGE_CACHE["ts"]) < ttl
        ):
            return dict(_AGY_USAGE_CACHE["data"])

    env = {k: v for k, v in TOOL_ENV.items() if k != "DBUS_SESSION_BUS_ADDRESS"}
    rc, out, err = 1, "", ""
    needs_relogin = False
    for attempt in range(2):
        rc, out, err = _run([str(LOCAL_BIN / "agy"), "usage"], timeout=18.0, env=env)
        combined_low = f"{out}\n{err}".lower()
        if rc == 0 and out.strip():
            break
        if any(k in combined_low for k in ("please sign in", "not signed in", "unauthenticated", "invalid_grant", "unauthorized")):
            needs_relogin = True
            break
        if attempt == 0:
            time.sleep(0.5)

    items = []
    if rc == 0 and out:
        for line in out.splitlines():
            line_s = line.strip()
            if not line_s:
                continue
            parts = [c.strip() for c in (line.split("\t") if "\t" in line else re.split(r"\s{2,}", line_s)) if c.strip()]
            if len(parts) < 3:
                continue
            grp_raw, win_raw, pct_raw = parts[0], parts[1], parts[2]
            reset_raw = parts[3] if len(parts) >= 4 else ""
            m_pct = re.search(r"(\d+)", pct_raw)
            if not m_pct:
                continue
            pct = max(0, min(100, int(m_pct.group(1))))
            grp = "Gemini" if "gemini" in grp_raw.lower() else ("Claude & GPT" if "claude" in grp_raw.lower() else grp_raw)
            win = "5-Jam" if "five hour" in win_raw.lower() else ("Mingguan" if "weekly" in win_raw.lower() else win_raw)
            reset_at = None if (not reset_raw or reset_raw.startswith("1970-01-01") or reset_raw == "-") else reset_raw
            items.append({"group": grp, "window": win, "remaining_pct": pct, "reset_at": reset_at})

    with _AGY_USAGE_LOCK:
        if rc == 0 and items:
            data = {
                "fetched_at": _now(),
                "ok": True,
                "stale": False,
                "needs_relogin": False,
                "items": items,
                "error": None,
            }
            _AGY_USAGE_LAST_GOOD[norm_email] = dict(data)
            cache_ttl = 60.0
        elif needs_relogin:
            _AGY_USAGE_LAST_GOOD.pop(norm_email, None)
            data = {
                "fetched_at": _now(),
                "ok": False,
                "stale": False,
                "needs_relogin": True,
                "items": [],
                "error": "Sesi AGY ini memakai token format lama / belum aktif di agy terbaru — klik Login Akun Baru untuk relogin 1x.",
            }
            cache_ttl = 10.0
        else:
            last_good = _AGY_USAGE_LAST_GOOD.get(norm_email)
            err_clean = _sanitize_log((err or out or "gagal membaca agy usage").splitlines()[0])[:120]
            if last_good and last_good.get("items"):
                data = {
                    **last_good,
                    "stale": True,
                    "error": f"Refresh sementara gagal ({err_clean}) — menampilkan data terakhir",
                }
                cache_ttl = 15.0
            else:
                data = {
                    "fetched_at": _now(),
                    "ok": False,
                    "stale": False,
                    "needs_relogin": False,
                    "items": [],
                    "error": err_clean,
                }
                cache_ttl = 10.0
        _AGY_USAGE_CACHE["ts"] = time.time()
        _AGY_USAGE_CACHE["email"] = norm_email
        _AGY_USAGE_CACHE["ttl"] = cache_ttl
        _AGY_USAGE_CACHE["data"] = dict(data)
    return data



# --- AGY Auto-Switch Watcher (Proactive <=5% when idle + Reactive 429 + Auto-Resume) ---

AGY_AUTOSWITCH_PATH = BASE_DIR / "agy-autoswitch.json"
AGY_LOG_DIR = HOME / ".gemini" / "antigravity-cli" / "log"
PASEO_AGENTS_DIR = HOME / ".paseo" / "agents"
_AGY_AS_LOCK = threading.Lock()
_AGY_SWITCH_LOCK = threading.Lock()
_AGY_AS_START_TS = time.time()


def _default_agy_as_state() -> dict[str, Any]:
    return {
        "enabled": True,
        "threshold_pct": 5,
        "auto_resume": True,
        "check_interval_sec": 120,
        "cooldowns": {},
        "handled_events": [],
        "history": [],
        "last_check_at": None,
        "last_status": "Menunggu siklus pengecekan pertama...",
    }


def _load_agy_as_state() -> dict[str, Any]:
    base = _default_agy_as_state()
    if AGY_AUTOSWITCH_PATH.is_file():
        try:
            raw = json.loads(AGY_AUTOSWITCH_PATH.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                base.update(raw)
        except Exception:
            pass
    if not isinstance(base.get("cooldowns"), dict):
        base["cooldowns"] = {}
    if not isinstance(base.get("handled_events"), list):
        base["handled_events"] = []
    if not isinstance(base.get("history"), list):
        base["history"] = []
    return base


def _save_agy_as_state(st: dict[str, Any]) -> None:
    BASE_DIR.mkdir(parents=True, exist_ok=True)
    st["handled_events"] = list(st.get("handled_events") or [])[-120:]
    st["history"] = list(st.get("history") or [])[-20:]
    tmp = AGY_AUTOSWITCH_PATH.with_name(".agy-autoswitch.json.tmp")
    tmp.write_text(json.dumps(st, indent=2), encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, AGY_AUTOSWITCH_PATH)


def _parse_iso_ts(val: str | None) -> float:
    if not val:
        return 0.0
    try:
        return datetime.fromisoformat(val.replace("Z", "+00:00")).timestamp()
    except Exception:
        return 0.0


def _parse_reset_duration_sec(text: str) -> int | None:
    m = re.search(r"Resets in\s+(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?", text, re.I)
    if not m or not any(m.groups()):
        return None
    d = int(m.group(1) or 0)
    h = int(m.group(2) or 0)
    mi = int(m.group(3) or 0)
    s = int(m.group(4) or 0)
    total = d * 86400 + h * 3600 + mi * 60 + s
    return total if total > 0 else None


def _prune_expired_cooldowns(st: dict[str, Any]) -> None:
    now_ts = time.time()
    cds = st.get("cooldowns") or {}
    expired = [k for k, v in cds.items() if _parse_iso_ts((v or {}).get("until")) <= now_ts]
    for k in expired:
        cds.pop(k, None)


def _get_agy_as_public() -> dict[str, Any]:
    with _AGY_AS_LOCK:
        st = _load_agy_as_state()
        _prune_expired_cooldowns(st)
        return {
            "enabled": bool(st.get("enabled", True)),
            "threshold_pct": int(st.get("threshold_pct", 5)),
            "auto_resume": bool(st.get("auto_resume", True)),
            "check_interval_sec": int(st.get("check_interval_sec", 120)),
            "cooldowns": dict(st.get("cooldowns") or {}),
            "history": list(st.get("history") or [])[-8:],
            "last_check_at": st.get("last_check_at"),
            "last_status": st.get("last_status") or "",
        }


def _update_agy_as_config(data: dict[str, Any]) -> dict[str, Any]:
    with _AGY_AS_LOCK:
        st = _load_agy_as_state()
        was_enabled = bool(st.get("enabled", True))
        if "enabled" in data:
            st["enabled"] = bool(data["enabled"])
        if "threshold_pct" in data:
            tp = int(data["threshold_pct"])
            if tp not in {0, 5, 10}:
                raise ValueError("Ambang batas harus 0, 5, atau 10")
            st["threshold_pct"] = tp
        if "auto_resume" in data:
            st["auto_resume"] = bool(data["auto_resume"])
        if not was_enabled and st["enabled"]:
            # Advance baseline so old 429 logs don't trigger immediately on re-enable
            globals()["_AGY_AS_START_TS"] = time.time()
            st["last_status"] = "Auto-Switch diaktifkan — memantau kuota & error 429."
        elif not st["enabled"]:
            st["last_status"] = "Auto-Switch dinonaktifkan."
        _save_agy_as_state(st)
    return _get_agy_as_public()


def _clear_agy_as_cooldowns() -> dict[str, Any]:
    with _AGY_AS_LOCK:
        st = _load_agy_as_state()
        st["cooldowns"] = {}
        st["last_status"] = "Semua cooldown profil AGY direset."
        _save_agy_as_state(st)
    return _get_agy_as_public()


def _agy_active_email_and_unified() -> tuple[str | None, bool]:
    tok = AUTH_TOOLS["agy"]["active_file"]
    if not tok.is_file():
        return None, False
    try:
        d = json.loads(tok.read_text(encoding="utf-8"))
        if isinstance(d, dict) and d.get("token"):
            em = str(d.get("id_token_email") or "").strip().lower() or None
            return em, bool(d.get("unified"))
    except Exception:
        pass
    return None, False


def _agy_min_gemini_quota(usage: dict[str, Any] | None) -> tuple[int | None, str | None]:
    if not usage or not usage.get("ok"):
        return None, None
    gem_items = [it for it in (usage.get("items") or []) if str(it.get("group") or "").lower().startswith("gemini")]
    if not gem_items:
        return None, None
    worst = min(gem_items, key=lambda x: int(x.get("remaining_pct", 100)))
    return int(worst.get("remaining_pct", 100)), worst.get("reset_at")


def _paseo_list_agents() -> list[dict[str, Any]]:
    rc, out, _ = _run([str(LOCAL_BIN / "paseo"), "--host", "127.0.0.1:6767", "ls", "--json"], timeout=8.0)
    if rc != 0 or not out:
        return []
    try:
        d = json.loads(out)
        return d if isinstance(d, list) else (d.get("agents") or [])
    except Exception:
        return []


def _any_agy_agent_running() -> bool:
    for a in _paseo_list_agents():
        prov = str(a.get("provider") or "").lower()
        status = str(a.get("status") or "").lower()
        if prov.startswith("antigravity") and status == "running":
            return True
    return False


def _find_paseo_agent_for_agy_session(agy_session_id: str | None) -> str | None:
    if not agy_session_id or not PASEO_AGENTS_DIR.is_dir():
        return None
    for fp in PASEO_AGENTS_DIR.rglob("*.json"):
        try:
            txt = fp.read_text(encoding="utf-8", errors="ignore")
            if agy_session_id in txt:
                return fp.stem
        except Exception:
            continue
    return None


def _auto_resume_paseo_agent(agent_id: str) -> tuple[bool, str]:
    agents = _paseo_list_agents()
    target = next((a for a in agents if a.get("id") == agent_id), None)
    if not target:
        return False, "agent tidak ditemukan di daftar aktif"
    if target.get("archivedAt"):
        return False, "agent sudah diarsipkan"
    if str(target.get("status") or "").lower() == "running":
        return False, "agent sudah berjalan"
    rc, out, err = _run(
        [str(LOCAL_BIN / "paseo"), "--host", "127.0.0.1:6767", "send", agent_id, "--no-wait", "--behavior", "queue", "lanjutkan"],
        timeout=12.0,
    )
    if rc == 0:
        return True, f"auto-lanjutkan terkirim ke {agent_id[:7]}"
    return False, f"gagal kirim lanjutkan ({_sanitize_log(err or out)[:80]})"


def _perform_agy_auto_switch(
    trigger: str,
    failed_email: str | None = None,
    reset_until: str | None = None,
    failed_agy_session_id: str | None = None,
    force_rotate: bool = False,
) -> dict[str, Any]:
    with _AGY_SWITCH_LOCK:
        # Never interfere while user has an interactive login modal open
        with _AUTH_LOCK:
            if _AUTH_SESS and _AUTH_SESS.get("running"):
                return {"switched": False, "message": "Ditunda karena sesi login interaktif sedang aktif"}

        cur_email, cur_unified = _agy_active_email_and_unified()
        with _AGY_AS_LOCK:
            st = _load_agy_as_state()
            _prune_expired_cooldowns(st)
            threshold = int(st.get("threshold_pct", 5))
            want_resume = bool(st.get("auto_resume", True))
            if failed_email:
                norm_fail = failed_email.strip().lower()
                until_iso = reset_until or (datetime.now(timezone.utc) + timedelta(minutes=30)).isoformat().replace("+00:00", "Z")
                st["cooldowns"][norm_fail] = {
                    "until": until_iso,
                    "reason": trigger,
                    "updated_at": _now(),
                }
                _save_agy_as_state(st)

        # If a stale acp worker for an OLD account hit 429 while active account on disk is already different & healthy:
        if trigger == "429" and failed_email and cur_email and failed_email.strip().lower() != cur_email and cur_unified:
            cur_usage = _get_agy_usage(cur_email, force=True)
            cur_min, _ = _agy_min_gemini_quota(cur_usage)
            if cur_min is not None and cur_min > threshold:
                _refresh_paseo_after_auth("agy")
                resumed_id = None
                resume_note = ""
                if want_resume and failed_agy_session_id:
                    aid = _find_paseo_agent_for_agy_session(failed_agy_session_id)
                    if aid:
                        ok_r, r_msg = _auto_resume_paseo_agent(aid)
                        if ok_r:
                            resumed_id = aid[:7]
                        resume_note = f" · {r_msg}"
                msg = f"Recycle agy acp (akun aktif sudah {cur_email}, sisa {cur_min}%){resume_note}"
                with _AGY_AS_LOCK:
                    st = _load_agy_as_state()
                    st["last_check_at"] = _now()
                    st["last_status"] = msg
                    st["history"].append({
                        "at": _now(),
                        "trigger": trigger,
                        "from_email": failed_email,
                        "to_email": cur_email,
                        "to_profile": cur_email.split("@")[0],
                        "remaining_pct": cur_min,
                        "resumed_agent": resumed_id,
                        "detail": msg,
                    })
                    _save_agy_as_state(st)
                return {"switched": True, "to_email": cur_email, "message": msg}

        # Build candidate list: unified saved profiles, excluding current (unless force_rotate=False and current invalid) and cooled-down ones
        profiles = _list_saved_profiles("agy", cur_email)
        with _AGY_AS_LOCK:
            st = _load_agy_as_state()
            _prune_expired_cooldowns(st)
            cds = dict(st.get("cooldowns") or {})

        candidates = []
        for pr in profiles:
            em = (pr.get("email") or "").strip().lower()
            if not em or pr.get("legacy"):
                continue
            if em == (cur_email or ""):
                continue
            if em in cds:
                continue
            lg = _AGY_USAGE_LAST_GOOD.get(em)
            lg_min, _ = _agy_min_gemini_quota(lg)
            score = lg_min if lg_min is not None else 50
            candidates.append((score, pr.get("updated_at") or "", pr, em))

        candidates.sort(key=lambda x: (-x[0], x[1]))

        if not candidates:
            # Find soonest cooldown reset
            soonest = None
            for em, cd in cds.items():
                u = cd.get("until")
                if u and (soonest is None or _parse_iso_ts(u) < _parse_iso_ts(soonest)):
                    soonest = u
            msg = "Semua akun AGY unified sedang cooldown/habis kuota" + (f" (reset terdekat: {soonest})" if soonest else "")
            with _AGY_AS_LOCK:
                st = _load_agy_as_state()
                st["last_check_at"] = _now()
                st["last_status"] = msg
                _save_agy_as_state(st)
            return {"switched": False, "message": msg}

        tried_exhausted: list[str] = []
        for _, _, pr, cand_email in candidates:
            try:
                _switch_profile("agy", pr["name"])
            except Exception:
                continue
            cand_usage = _get_agy_usage(cand_email, force=True)
            cand_min, cand_reset = _agy_min_gemini_quota(cand_usage)
            min_ok = 0 if force_rotate else threshold
            if cand_usage and cand_usage.get("ok") and cand_min is not None and cand_min > min_ok:
                resumed_id = None
                resume_note = ""
                if trigger == "429" and want_resume and failed_agy_session_id:
                    time.sleep(1.0)
                    aid = _find_paseo_agent_for_agy_session(failed_agy_session_id)
                    if aid:
                        ok_r, r_msg = _auto_resume_paseo_agent(aid)
                        if ok_r:
                            resumed_id = aid[:7]
                        resume_note = f" · {r_msg}"
                msg = f"Berpindah {(cur_email or '—').split('@')[0]} → {pr['name']} (sisa Gemini {cand_min}%){resume_note}"
                with _AGY_AS_LOCK:
                    st = _load_agy_as_state()
                    st["cooldowns"].pop(cand_email, None)
                    st["last_check_at"] = _now()
                    st["last_status"] = msg
                    st["history"].append({
                        "at": _now(),
                        "trigger": trigger,
                        "from_email": cur_email or failed_email,
                        "to_email": cand_email,
                        "to_profile": pr["name"],
                        "remaining_pct": cand_min,
                        "resumed_agent": resumed_id,
                        "detail": msg,
                    })
                    _save_agy_as_state(st)
                return {"switched": True, "to_profile": pr["name"], "to_email": cand_email, "remaining_pct": cand_min, "resumed_agent": resumed_id, "message": msg}
            else:
                # Candidate is also exhausted or needs relogin — record cooldown and try next
                tried_exhausted.append(pr["name"])
                until_iso = cand_reset or (datetime.now(timezone.utc) + timedelta(minutes=30)).isoformat().replace("+00:00", "Z")
                with _AGY_AS_LOCK:
                    st = _load_agy_as_state()
                    st["cooldowns"][cand_email] = {
                        "until": until_iso,
                        "reason": "exhausted_on_probe" if not (cand_usage and cand_usage.get("needs_relogin")) else "needs_relogin",
                        "updated_at": _now(),
                    }
                    _save_agy_as_state(st)

        msg = f"Tidak ada kandidat AGY dengan kuota cukup (diperiksa: {', '.join(tried_exhausted)})"
        with _AGY_AS_LOCK:
            st = _load_agy_as_state()
            st["last_check_at"] = _now()
            st["last_status"] = msg
            _save_agy_as_state(st)
        return {"switched": False, "message": msg}


def _scan_acp_logs_for_429() -> dict[str, Any] | None:
    if not AGY_LOG_DIR.is_dir():
        return None
    cutoff = max(_AGY_AS_START_TS - 10.0, time.time() - 600.0)
    with _AGY_AS_LOCK:
        handled = set(_load_agy_as_state().get("handled_events") or [])
    recent_logs = sorted(
        (lp for lp in AGY_LOG_DIR.glob("acp-server-*.log") if lp.stat().st_mtime >= cutoff),
        key=lambda x: x.stat().st_mtime,
        reverse=True,
    )[:8]
    for lp in recent_logs:
        try:
            txt = lp.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        if "Individual quota reached" not in txt and "RESOURCE_EXHAUSTED" not in txt:
            continue
        lines = txt.splitlines()
        hit_line = None
        hit_idx = -1
        for idx in range(len(lines) - 1, -1, -1):
            ln = lines[idx]
            if "Individual quota reached" in ln or ("RESOURCE_EXHAUSTED" in ln and "429" in ln):
                hit_line = ln
                hit_idx = idx
                break
        if not hit_line:
            continue
        # Parse glog timestamp E1213 08:06:12.472520 -> key per second so duplicate errorreport lines collapse
        tm = re.match(r"^[IWEF](\d{4}\s+\d{2}:\d{2}:\d{2})", hit_line)
        ts_tok = tm.group(1) if tm else str(hit_idx)
        # Check approximate recency using file mtime (already filtered >= cutoff)
        ev_key = f"{lp.name}:{ts_tok}"
        if ev_key in handled:
            continue
        # Ensure this 429 occurred AFTER watcher start watermark
        if tm:
            try:
                now_utc = datetime.now(timezone.utc)
                ev_dt = datetime.strptime(f"{now_utc.year}{tm.group(1)}", "%Y%m%d %H:%M:%S").replace(tzinfo=timezone.utc)
                if ev_dt.timestamp() < (_AGY_AS_START_TS - 5.0):
                    with _AGY_AS_LOCK:
                        st = _load_agy_as_state()
                        if ev_key not in st["handled_events"]:
                            st["handled_events"].append(ev_key)
                            _save_agy_as_state(st)
                    continue
            except Exception:
                pass

        auth_email = None
        agy_sess = None
        for ln in lines:
            if not auth_email:
                ma = re.search(r"authenticated successfully as\s+([^\s,]+@[^\s,]+)", ln)
                if ma:
                    auth_email = ma.group(1).strip().lower()
            if not agy_sess:
                ms = re.search(r"(?:Loading/Resuming session:|Starting conversation update stream for)\s+([0-9a-f-]{36})", ln)
                if ms:
                    agy_sess = ms.group(1)
            if auth_email and agy_sess:
                break

        dur_sec = _parse_reset_duration_sec(hit_line)
        reset_until = (
            (datetime.now(timezone.utc) + timedelta(seconds=dur_sec)).isoformat().replace("+00:00", "Z")
            if dur_sec
            else None
        )
        return {
            "event_key": ev_key,
            "email": auth_email,
            "agy_session_id": agy_sess,
            "reset_until": reset_until,
        }
    return None


def _agy_autoswitch_loop() -> None:
    last_proactive = 0.0
    time.sleep(5.0)
    while True:
        try:
            with _AGY_AS_LOCK:
                st = _load_agy_as_state()
                enabled = bool(st.get("enabled", True))
                threshold = int(st.get("threshold_pct", 5))
                interval = max(45, int(st.get("check_interval_sec", 120)))

            if enabled:
                # 1. Reactive 429 check every 8s
                ev = _scan_acp_logs_for_429()
                if ev:
                    with _AGY_AS_LOCK:
                        st2 = _load_agy_as_state()
                        if ev["event_key"] not in st2["handled_events"]:
                            st2["handled_events"].append(ev["event_key"])
                            _save_agy_as_state(st2)
                    _perform_agy_auto_switch(
                        trigger="429",
                        failed_email=ev.get("email"),
                        reset_until=ev.get("reset_until"),
                        failed_agy_session_id=ev.get("agy_session_id"),
                    )

                # 2. Proactive quota check every ~120s when threshold > 0
                now_m = time.monotonic()
                if threshold > 0 and (now_m - last_proactive) >= interval:
                    last_proactive = now_m
                    cur_email, cur_unified = _agy_active_email_and_unified()
                    if cur_email and cur_unified:
                        usage = _get_agy_usage(cur_email, force=False)
                        min_pct, min_reset = _agy_min_gemini_quota(usage)
                        if min_pct is not None and min_pct <= threshold:
                            if _any_agy_agent_running():
                                with _AGY_AS_LOCK:
                                    st3 = _load_agy_as_state()
                                    st3["last_check_at"] = _now()
                                    st3["last_status"] = f"Kuota {cur_email.split('@')[0]} tinggal {min_pct}% — menunggu agent AGY selesai turn sebelum auto-switch."
                                    _save_agy_as_state(st3)
                            else:
                                _perform_agy_auto_switch(
                                    trigger="proactive",
                                    failed_email=cur_email,
                                    reset_until=min_reset,
                                )
                        elif min_pct is not None:
                            with _AGY_AS_LOCK:
                                st3 = _load_agy_as_state()
                                st3["last_check_at"] = _now()
                                st3["last_status"] = f"Aktif memantau {cur_email.split('@')[0]} (sisa Gemini {min_pct}% > ambang {threshold}%)."
                                _save_agy_as_state(st3)
        except Exception:
            pass
        time.sleep(8.0)

def _list_saved_profiles(tool: str, active_email: str | None = None) -> list[dict[str, Any]]:
    pdir = AUTH_TOOLS[tool]["profiles_dir"]
    if not pdir.is_dir():
        return []
    norm_active = (active_email or "").strip().lower()
    out = []
    for p in sorted(pdir.glob("*.json")):
        if p.name.endswith(".meta.json"):
            continue
        try:
            st = p.stat()
        except FileNotFoundError:
            continue
        email = ""
        is_legacy = False
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(d, dict):
                email = str(d.get("id_token_email") or d.get("email") or "")
                if tool == "agy" and not d.get("unified"):
                    is_legacy = True
        except FileNotFoundError:
            continue
        except Exception:
            pass
        out.append({
            "name": p.stem,
            "updated_at": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat().replace("+00:00", "Z"),
            "email": email[:80],
            "legacy": is_legacy,
            "is_active": bool(norm_active and email.strip().lower() == norm_active),
        })
    return out


_GH_SSH_CACHE: dict[str, Any] = {"ts": 0.0, "ok": False, "detail": ""}
_GH_SSH_LOCK = threading.Lock()
GH_PUB_KEY_PATH = HOME / ".ssh" / "id_ed25519.pub"


def _invalidate_gh_cache() -> None:
    with _GH_SSH_LOCK:
        _GH_SSH_CACHE["ts"] = 0.0


def _check_github_ssh(force: bool = False) -> tuple[bool, str]:
    with _GH_SSH_LOCK:
        if not force and (time.time() - _GH_SSH_CACHE["ts"]) < 60.0:
            return bool(_GH_SSH_CACHE["ok"]), str(_GH_SSH_CACHE["detail"])
    _, out, err = _run(
        ["/usr/bin/ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-T", "git@github.com"],
        timeout=8.0,
    )
    combined = (out + "\n" + err).strip()
    ok = "successfully authenticated" in combined.lower()
    detail = combined.splitlines()[0][:120] if combined else ("OK" if ok else "Belum terverifikasi")
    with _GH_SSH_LOCK:
        _GH_SSH_CACHE["ts"] = time.time()
        _GH_SSH_CACHE["ok"] = ok
        _GH_SSH_CACHE["detail"] = detail
    return ok, detail


def _get_github_status(force: bool = False) -> dict[str, Any]:
    gh_bin = shutil.which("gh") or "/usr/bin/gh"
    installed = Path(gh_bin).exists()
    logged_in = False
    username = None
    scopes = None
    if installed:
        rc, out, err = _run([gh_bin, "auth", "status", "-h", "github.com"], timeout=6.0)
        combined = out + "\n" + err
        if rc == 0:
            logged_in = True
            m_user = re.search(r"account\s+([A-Za-z0-9-]+)", combined)
            if m_user:
                username = m_user.group(1)
            m_sc = re.search(r"Token scopes:\s*(.+)", combined)
            if m_sc:
                scopes = m_sc.group(1).strip().strip("'")

    pub_exists = GH_PUB_KEY_PATH.is_file()
    pub_text = GH_PUB_KEY_PATH.read_text(encoding="utf-8").strip() if pub_exists else ""
    fp = None
    if pub_exists:
        rc_fp, out_fp, _ = _run(["/usr/bin/ssh-keygen", "-lf", str(GH_PUB_KEY_PATH)], timeout=4.0)
        if rc_fp == 0 and out_fp:
            parts = out_fp.split()
            fp = parts[1] if len(parts) >= 2 else out_fp[:60]

    _, git_name, _ = _run(["/usr/bin/git", "config", "--global", "user.name"], timeout=4.0)
    _, git_email, _ = _run(["/usr/bin/git", "config", "--global", "user.email"], timeout=4.0)
    ssh_ok, ssh_detail = _check_github_ssh(force=force) if pub_exists else (False, "SSH key belum ada")

    return {
        "installed": installed,
        "logged_in": logged_in,
        "username": username,
        "scopes": scopes,
        "ssh_key_exists": pub_exists,
        "ssh_key_fingerprint": fp,
        "ssh_key_pub": pub_text,
        "ssh_verified": ssh_ok,
        "ssh_detail": ssh_detail,
        "git_user_name": git_name or None,
        "git_user_email": git_email or None,
    }


def _sync_github_ssh_key() -> tuple[bool, str]:
    gh_bin = shutil.which("gh") or "/usr/bin/gh"
    if not GH_PUB_KEY_PATH.is_file():
        raise FileNotFoundError("Public key /home/paseo/.ssh/id_ed25519.pub tidak ditemukan")
    rc_add, out_add, err_add = _run(
        [gh_bin, "ssh-key", "add", str(GH_PUB_KEY_PATH), "--title", "paseo-oci"],
        timeout=15.0,
    )
    add_msg = (out_add or err_add or "").strip()
    already = "already in use" in add_msg.lower() or "already exists" in add_msg.lower()
    _run([gh_bin, "config", "set", "git_protocol", "ssh", "-h", "github.com"], timeout=6.0)
    _run([gh_bin, "auth", "setup-git"], timeout=6.0)
    _invalidate_gh_cache()
    ssh_ok, ssh_detail = _check_github_ssh(force=True)
    if ssh_ok:
        return True, f"SSH key paseo-oci aktif ({ssh_detail})"
    if rc_add != 0 and not already:
        return False, f"Gagal daftar SSH key: {_sanitize_log(add_msg)[:160]}"
    return False, f"SSH key terdaftar namun verifikasi belum lulus: {ssh_detail}"


_AWS_CACHE: dict[str, Any] = {"ts": 0.0, "data": None}
_AWS_LOCK = threading.Lock()


def _invalidate_aws_cache() -> None:
    with _AWS_LOCK:
        _AWS_CACHE["ts"] = 0.0
        _AWS_CACHE["data"] = None


def _aws_default_region() -> str:
    aws_bin = shutil.which("aws") or "/usr/local/bin/aws"
    if Path(aws_bin).exists():
        rc, out, _ = _run([aws_bin, "configure", "get", "region", "--profile", "default"], timeout=4.0)
        if rc == 0 and out.strip():
            return out.strip()
    return "us-east-1"


def _aws_has_session_hint() -> bool:
    aws_dir = HOME / ".aws"
    login_cache = aws_dir / "login" / "cache"
    if login_cache.is_dir() and any(login_cache.iterdir()):
        return True
    if (aws_dir / "credentials").is_file():
        return True
    cfg = aws_dir / "config"
    if cfg.is_file():
        try:
            txt = cfg.read_text(encoding="utf-8", errors="ignore")
            if "login_session" in txt or "sso_" in txt:
                return True
        except Exception:
            pass
    return False


def _get_aws_status(force: bool = False) -> dict[str, Any]:
    with _AWS_LOCK:
        if not force and _AWS_CACHE["data"] is not None and (time.time() - _AWS_CACHE["ts"]) < 30.0:
            return dict(_AWS_CACHE["data"])

    aws_bin = shutil.which("aws") or "/usr/local/bin/aws"
    installed = Path(aws_bin).exists()
    ver = None
    if installed:
        rc_v, out_v, _ = _run([aws_bin, "--version"], timeout=4.0)
        if rc_v == 0 and out_v:
            ver = out_v.split()[0].replace("aws-cli/", "")

    region = _aws_default_region() if installed else "us-east-1"
    iam_env_file = os.environ.get("AWS_IAM_CREDENTIALS_FILE")
    iam_creds_available = (Path(iam_env_file) if iam_env_file else (HOME / ".aws-credentials")).is_file()
    logged_in = False
    arn = None
    account = None
    is_root = False
    err_msg = None

    if installed and (force or _aws_has_session_hint()):
        env = {k: v for k, v in TOOL_ENV.items() if not k.startswith("AWS_")}
        rc, out, err = _run([aws_bin, "sts", "get-caller-identity", "--profile", "default", "--output", "json"], timeout=7.0, env=env)
        if rc == 0 and out:
            try:
                ident = json.loads(out)
                arn = str(ident.get("Arn") or "") or None
                account = str(ident.get("Account") or "") or None
                logged_in = bool(arn)
                is_root = bool(arn and arn.endswith(":root"))
            except Exception:
                err_msg = "Gagal parse sts get-caller-identity"
        else:
            raw_err = (err or out or "").strip()
            low_err = raw_err.lower()
            if "nocredentials" in low_err or "unable to locate credentials" in low_err or "could not be found" in low_err:
                err_msg = None
            elif "expired" in low_err or "tokenrefreshrequired" in low_err or "re-authenticate" in low_err or "session has expired" in low_err:
                err_msg = "Sesi AWS kadaluarsa — klik Login AWS (--remote)"
            else:
                first_line = raw_err.splitlines()[0] if raw_err else "Sesi tidak aktif"
                err_msg = _sanitize_log(first_line)[:120]

    data = {
        "installed": installed,
        "version": ver,
        "logged_in": logged_in,
        "arn": arn,
        "account": account,
        "is_root": is_root,
        "region": region,
        "iam_credentials_available": iam_creds_available,
        "error": err_msg,
    }
    with _AWS_LOCK:
        _AWS_CACHE["ts"] = time.time()
        _AWS_CACHE["data"] = dict(data)
    return data


_KIRO_CACHE: dict[str, Any] = {"ts": 0.0, "data": None}
_KIRO_LOCK = threading.Lock()
_KIRO_USAGE_CACHE: dict[str, Any] = {"ts": 0.0, "email": None, "data": None}
_KIRO_USAGE_LOCK = threading.Lock()
KIRO_DB_PATH = HOME / ".local" / "share" / "kiro-cli" / "data.sqlite3"


def _invalidate_kiro_cache() -> None:
    with _KIRO_LOCK:
        _KIRO_CACHE["ts"] = 0.0
        _KIRO_CACHE["data"] = None


def _invalidate_kiro_usage() -> None:
    with _KIRO_USAGE_LOCK:
        _KIRO_USAGE_CACHE["ts"] = 0.0
        _KIRO_USAGE_CACHE["email"] = None
        _KIRO_USAGE_CACHE["data"] = None


def _kiro_bin() -> str:
    cand = LOCAL_BIN / "kiro-cli"
    if cand.exists():
        return str(cand)
    return shutil.which("kiro-cli") or str(cand)


def _read_kiro_auth_kv() -> dict[str, str]:
    if not KIRO_DB_PATH.is_file():
        return {}
    conn = sqlite3.connect(f"file:{KIRO_DB_PATH}?mode=ro", uri=True, timeout=8)
    try:
        rows = conn.execute("SELECT key, value FROM auth_kv").fetchall()
        return {str(k): str(v) for k, v in rows}
    except Exception:
        return {}
    finally:
        conn.close()


def _write_kiro_auth_kv(kv: dict[str, str]) -> None:
    if not KIRO_DB_PATH.is_file():
        raise FileNotFoundError("Database kiro-cli (data.sqlite3) tidak ditemukan")
    conn = sqlite3.connect(str(KIRO_DB_PATH), timeout=10)
    try:
        with conn:
            conn.execute("DELETE FROM auth_kv")
            for k, v in kv.items():
                conn.execute("INSERT INTO auth_kv (key, value) VALUES (?, ?)", (str(k), str(v)))
    finally:
        conn.close()


def _extract_kiro_token_meta(kv: dict[str, str]) -> tuple[str | None, str | None, str]:
    access_token = None
    profile_arn = None
    region = "us-east-1"
    for k, v in kv.items():
        if "token" not in k.lower():
            continue
        try:
            obj = json.loads(v)
        except Exception:
            continue
        if isinstance(obj, dict) and obj.get("access_token"):
            access_token = str(obj["access_token"])
            if obj.get("profile_arn"):
                profile_arn = str(obj["profile_arn"])
            if obj.get("region"):
                region = str(obj["region"])
            break
    return access_token, profile_arn, region


def _kiro_whoami_raw() -> dict[str, Any]:
    kbin = _kiro_bin()
    if not Path(kbin).exists():
        return {"logged_in": False, "email": None, "provider": None, "region": "us-east-1", "error": None}
    rc, out, err = _run([kbin, "whoami", "--format", "json"], timeout=6.0)
    raw = (out or err or "").strip()
    low = raw.lower()
    parsed = None
    if raw.startswith("{"):
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = None
    if isinstance(parsed, dict) and "account" in parsed and not parsed.get("account"):
        return {"logged_in": False, "email": None, "provider": None, "region": "us-east-1", "error": None}
    if rc == 0 and raw and "not logged in" not in low:
        if isinstance(parsed, dict):
            acct = parsed.get("account") if isinstance(parsed.get("account"), dict) else parsed
            email = (
                acct.get("email")
                or acct.get("username")
                or acct.get("user")
                or acct.get("profile")
                or acct.get("profile_name")
                or acct.get("arn")
                or acct.get("account_id")
                or acct.get("startUrl")
                or acct.get("start_url")
            )
            prov = (
                acct.get("accountType")
                or acct.get("provider")
                or acct.get("auth_type")
                or acct.get("account_type")
                or acct.get("license")
                or parsed.get("accountType")
                or parsed.get("provider")
            )
            reg = acct.get("region") or parsed.get("region") or "us-east-1"
            return {
                "logged_in": True,
                "email": str(email) if email else "Sesi Kiro aktif",
                "provider": str(prov) if prov else None,
                "region": str(reg),
                "error": None,
            }
        return {"logged_in": True, "email": _sanitize_log(raw.splitlines()[0])[:100], "provider": None, "region": "us-east-1", "error": None}
    if "not logged in" in low or not raw:
        return {"logged_in": False, "email": None, "provider": None, "region": "us-east-1", "error": None}
    return {"logged_in": False, "email": None, "provider": None, "region": "us-east-1", "error": _sanitize_log(raw.splitlines()[0])[:120]}


def _auto_save_kiro_profile(*, new_login: bool = False) -> str | None:
    with _PROFILE_LOCKS["kiro"]:
        return _save_kiro_snapshot(new_login)


def _save_kiro_snapshot(new_login: bool) -> str | None:
    who = _kiro_whoami_raw()
    if not who.get("logged_in"):
        return None
    kv = _read_kiro_auth_kv()
    tok, _, _ = _extract_kiro_token_meta(kv)
    if not tok:
        return None
    email = str(who.get("email") or "").strip().lower()
    if not email:
        return None

    pdir = AUTH_TOOLS["kiro"]["profiles_dir"]
    pdir.mkdir(parents=True, exist_ok=True)
    os.chmod(pdir, 0o700)

    target_name = None
    for existing in sorted(pdir.glob("*.json")):
        if existing.name.endswith(".meta.json"):
            continue
        try:
            ed = json.loads(existing.read_text(encoding="utf-8"))
            if isinstance(ed, dict) and str(ed.get("email") or "").strip().lower() == email:
                target_name = existing.stem
                break
        except Exception:
            continue

    marker = _deleted_marker("kiro", email)
    if not target_name and not new_login and marker.exists():
        return None
    if not target_name:
        base = _profile_slug_from_email(email)
        target_name = base
        idx = 2
        while (pdir / f"{target_name}.json").exists():
            target_name = f"{base[:35]}-{idx}"
            idx += 1

    payload = {
        "email": who.get("email"),
        "provider": who.get("provider"),
        "region": who.get("region"),
        "saved_at": _now(),
        "auth_kv": kv,
    }
    dst = pdir / f"{target_name}.json"
    tmp = pdir / f".{target_name}.json.tmp"
    tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, dst)
    marker.unlink(missing_ok=True)
    return target_name


def _get_kiro_usage(active_email: str | None, force: bool = False) -> dict[str, Any] | None:
    if not active_email:
        return None
    with _KIRO_USAGE_LOCK:
        if (
            not force
            and _KIRO_USAGE_CACHE["data"] is not None
            and _KIRO_USAGE_CACHE["email"] == active_email
            and (time.time() - _KIRO_USAGE_CACHE["ts"]) < 60.0
        ):
            return dict(_KIRO_USAGE_CACHE["data"])

    kv = _read_kiro_auth_kv()
    access_token, profile_arn, region = _extract_kiro_token_meta(kv)
    if not access_token:
        return None

    region = region or "us-east-1"
    cw_host = f"https://codewhisperer.{region}.amazonaws.com"
    q_host = f"https://q.{region}.amazonaws.com"
    qs_base = {"isEmailRequired": "true", "origin": "AI_EDITOR", "resourceType": "AGENTIC_REQUEST"}
    if profile_arn:
        qs_base["profileArn"] = profile_arn
    qs_str = urlencode(qs_base)

    body_json = None
    last_err = None
    attempts = [
        urllib.request.Request(
            f"{cw_host}/getUsageLimits?{qs_str}",
            headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
            method="GET",
        ),
        urllib.request.Request(
            cw_host,
            data=json.dumps({k: v for k, v in (("origin", "AI_EDITOR"), ("resourceType", "AGENTIC_REQUEST"), ("profileArn", profile_arn)) if v}).encode("utf-8"),
            headers={
                "Authorization": f"Bearer {access_token}",
                "Content-Type": "application/x-amz-json-1.0",
                "x-amz-target": "AmazonCodeWhispererService.GetUsageLimits",
                "Accept": "application/json",
            },
            method="POST",
        ),
        urllib.request.Request(
            f"{q_host}/getUsageLimits?{qs_str}",
            headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
            method="GET",
        ),
    ]
    for req_obj in attempts:
        try:
            with urllib.request.urlopen(req_obj, timeout=8) as resp:
                if resp.status == 200:
                    body_json = json.loads(resp.read().decode("utf-8", errors="replace"))
                    break
        except Exception as exc:
            last_err = str(exc)[:100]

    def _epoch_to_iso(val: Any) -> str | None:
        if val is None:
            return None
        try:
            num = float(val)
            if num > 1e12:
                num /= 1000.0
            return datetime.fromtimestamp(num, timezone.utc).isoformat().replace("+00:00", "Z")
        except Exception:
            return str(val) if isinstance(val, str) and val.strip() else None

    items: list[dict[str, Any]] = []
    plan_title = "Kiro"
    if isinstance(body_json, dict):
        sub = body_json.get("subscriptionInfo") or {}
        if isinstance(sub, dict) and sub.get("subscriptionTitle"):
            plan_title = str(sub["subscriptionTitle"])
        global_reset = _epoch_to_iso(body_json.get("nextDateReset") or body_json.get("resetDate"))
        for br in (body_json.get("usageBreakdownList") or []):
            if not isinstance(br, dict):
                continue
            label = str(br.get("displayNamePlural") or br.get("displayName") or br.get("resourceType") or "Credits")
            used = float(br.get("currentUsageWithPrecision") if br.get("currentUsageWithPrecision") is not None else (br.get("currentUsage") or 0))
            limit = float(br.get("usageLimitWithPrecision") if br.get("usageLimitWithPrecision") is not None else (br.get("usageLimit") or 0))
            rem = max(0.0, limit - used)
            rem_pct = round((rem / limit) * 100.0, 1) if limit > 0 else 0.0
            reset_iso = _epoch_to_iso(br.get("nextDateReset")) or global_reset
            items.append({
                "label": label,
                "used": round(used, 2),
                "limit": round(limit, 2),
                "remaining": round(rem, 2),
                "remaining_pct": max(0.0, min(100.0, rem_pct)),
                "reset_at": reset_iso,
            })
            ft = br.get("freeTrialInfo")
            if isinstance(ft, dict) and (ft.get("usageLimitWithPrecision") or ft.get("usageLimit")):
                ft_used = float(ft.get("currentUsageWithPrecision") if ft.get("currentUsageWithPrecision") is not None else (ft.get("currentUsage") or 0))
                ft_limit = float(ft.get("usageLimitWithPrecision") if ft.get("usageLimitWithPrecision") is not None else (ft.get("usageLimit") or 0))
                ft_rem = max(0.0, ft_limit - ft_used)
                ft_pct = round((ft_rem / ft_limit) * 100.0, 1) if ft_limit > 0 else 0.0
                items.append({
                    "label": f"Free Trial {label}",
                    "used": round(ft_used, 2),
                    "limit": round(ft_limit, 2),
                    "remaining": round(ft_rem, 2),
                    "remaining_pct": max(0.0, min(100.0, ft_pct)),
                    "reset_at": _epoch_to_iso(ft.get("freeTrialExpiry")) or reset_iso,
                })

    data = {
        "fetched_at": _now(),
        "plan": plan_title,
        "items": items,
        "error": None if items else (last_err or "Kuota Kiro belum tersedia"),
    }
    with _KIRO_USAGE_LOCK:
        _KIRO_USAGE_CACHE["ts"] = time.time()
        _KIRO_USAGE_CACHE["email"] = active_email
        _KIRO_USAGE_CACHE["data"] = dict(data)
    return data


def _get_kiro_status(force: bool = False, include_usage: bool = True) -> dict[str, Any]:
    with _KIRO_LOCK:
        cached = dict(_KIRO_CACHE["data"] or {})
        fresh = time.time() - _KIRO_CACHE["ts"] < 30.0
    if not force and fresh and cached:
        cached["profiles"] = _list_saved_profiles("kiro", cached.get("identity"))
        cached["usage"] = _get_kiro_usage(cached["identity"]) if include_usage and cached["logged_in"] else cached.get("usage")
        return cached

    kbin = _kiro_bin()
    installed = Path(kbin).exists()
    ver = None
    if installed:
        rc_v, out_v, _ = _run([kbin, "--version"], timeout=4.0)
        if rc_v == 0 and out_v:
            parts = out_v.strip().split()
            ver = parts[-1] if parts else out_v.strip()

    who = _kiro_whoami_raw() if installed else {"logged_in": False, "email": None, "provider": None, "region": "us-east-1", "error": None}
    logged_in = bool(who.get("logged_in"))
    identity = who.get("email")
    usage = _get_kiro_usage(identity, force=force) if logged_in and include_usage else None
    if logged_in and not usage:
        with _KIRO_USAGE_LOCK:
            if _KIRO_USAGE_CACHE["email"] == identity:
                usage = dict(_KIRO_USAGE_CACHE["data"] or {}) or None
    data = {
        "installed": installed,
        "version": ver,
        "logged_in": logged_in,
        "identity": identity,
        "email": identity,
        "provider": who.get("provider"),
        "region": who.get("region"),
        "usage": usage,
        "profiles": _list_saved_profiles("kiro", identity),
        "error": who.get("error"),
    }
    with _KIRO_LOCK:
        _KIRO_CACHE["ts"] = time.time()
        _KIRO_CACHE["data"] = dict(data)
    return data

def _get_agy_status(include_usage: bool = True) -> dict[str, Any]:
    ag_tok = AUTH_TOOLS["agy"]["active_file"]
    ag_logged = False
    ag_email = None
    ag_method = None
    ag_unified = False
    if ag_tok.is_file():
        try:
            d = json.loads(ag_tok.read_text(encoding="utf-8"))
            ag_logged = bool(d.get("token"))
            ag_email = d.get("id_token_email")
            ag_method = d.get("auth_method")
            ag_unified = bool(d.get("unified"))
        except Exception:
            ag_logged = False
    ag_usage = None
    if ag_logged:
        with _AGY_USAGE_LOCK:
            if _AGY_USAGE_CACHE["email"] == str(ag_email or "").strip().lower():
                ag_usage = dict(_AGY_USAGE_CACHE["data"] or {}) or None
    ag_needs_relogin = bool(ag_logged and (not ag_unified or (ag_usage and ag_usage.get("needs_relogin"))))
    return {
        "logged_in": ag_logged,
        "unified": ag_unified,
        "needs_relogin": ag_needs_relogin,
        "email": ag_email,
        "auth_method": ag_method,
        "usage": ag_usage,
        "profiles": _list_saved_profiles("agy", ag_email),
        "autoswitch": _get_agy_as_public(),
    }


def _get_claude_status() -> dict[str, Any]:
    cl_info: dict[str, Any] = {
        "logged_in": False,
        "email": None,
        "auth_method": None,
        "profiles": _list_saved_profiles("claude"),
    }
    _, out, _ = _run([str(LOCAL_BIN / "claude"), "auth", "status"], timeout=8.0)
    if out:
        try:
            d = json.loads(out)
            cl_info["logged_in"] = bool(d.get("loggedIn"))
            cl_info["auth_method"] = d.get("authMethod")
            cl_info["email"] = d.get("email")
        except Exception:
            pass

    if cl_info["logged_in"]:
        with _CLAUDE_USAGE_LOCK:
            if _CLAUDE_USAGE_CACHE["email"] == str(cl_info.get("email") or "").strip().lower():
                cl_info["usage"] = dict(_CLAUDE_USAGE_CACHE["data"] or {}) or None
    return cl_info


def _get_claude_usage(email: str | None, force: bool = False) -> dict[str, Any] | None:
    if not email:
        return None
    norm_email = email.strip().lower()
    with _CLAUDE_USAGE_LOCK:
        if (
            not force
            and _CLAUDE_USAGE_CACHE["data"] is not None
            and _CLAUDE_USAGE_CACHE["email"] == norm_email
            and (time.time() - _CLAUDE_USAGE_CACHE["ts"]) < 60.0
        ):
            return dict(_CLAUDE_USAGE_CACHE["data"])

    env = dict(TOOL_ENV)
    env["HOME"] = str(HOME)
    cmd = [str(LOCAL_BIN / "paseo"), "--host", "127.0.0.1:6767", "usage", "ls", "--json"]
    if force:
        cmd.insert(-1, "--refresh")
    rc, out, err = _run(cmd, timeout=30.0, env=env)
    data: dict[str, Any] | None = None
    if rc == 0 and out:
        try:
            reports = json.loads(out)
            report = next((item for item in reports if item.get("sourceId") == "claude"), None)
            if report and isinstance(report.get("report"), dict):
                raw = report["report"]
                windows = []
                for item in raw.get("windows") or []:
                    windows.append({
                        "id": item.get("id"),
                        "label": item.get("label") or item.get("shortLabel") or "Usage",
                        "used_pct": float(item.get("usedPct", 0)),
                        "remaining_pct": float(item.get("remainingPct", 0)),
                        "reset_at": item.get("resetsAt"),
                    })
                data = {
                    "ok": raw.get("status") == "available",
                    "fetched_at": report.get("fetchedAt") or _now(),
                    "plan": raw.get("planLabel") or "Claude",
                    "items": windows,
                    "details": raw.get("details") or [],
                }
        except (ValueError, TypeError, StopIteration):
            data = None
    if data is None:
        data = {"ok": False, "fetched_at": _now(), "items": [], "error": _sanitize_log(err or out or "Usage Claude belum tersedia")[:160]}
    with _CLAUDE_USAGE_LOCK:
        _CLAUDE_USAGE_CACHE.update({"ts": time.time(), "email": norm_email, "data": dict(data)})
    return data


def _get_codex_status() -> dict[str, Any]:
    cx_file = AUTH_TOOLS["codex"]["active_file"]
    cx_info: dict[str, Any] = {
        "logged_in": False,
        "status_text": "unknown",
        "last_refresh": None,
        "auth_mode": None,
        "profiles": _list_saved_profiles("codex"),
    }
    _, cx_out, cx_err = _run([str(LOCAL_BIN / "codex"), "login", "status"], timeout=6.0)
    cx_info["status_text"] = (cx_out or cx_err or "unknown")[:120]
    if cx_file.is_file():
        try:
            d = json.loads(cx_file.read_text(encoding="utf-8"))
            cx_info["auth_mode"] = d.get("auth_mode")
            cx_info["last_refresh"] = d.get("last_refresh")
            cx_info["logged_in"] = bool(d.get("tokens") or d.get("OPENAI_API_KEY"))
        except Exception:
            pass

    return cx_info


def _get_auth_status() -> dict[str, Any]:
    # Compatibility for clients using the original full snapshot.
    readers = {"agy": lambda: _get_agy_status(include_usage=False), "claude": _get_claude_status, "codex": _get_codex_status,
               "kiro": lambda: _get_kiro_status(include_usage=False), "github": _get_github_status, "aws": _get_aws_status}
    with ThreadPoolExecutor(max_workers=len(readers)) as pool:
        jobs = {key: pool.submit(read) for key, read in readers.items()}
        return {key: job.result() for key, job in jobs.items()}


# --- 9Router Summary, Backups, Schedule, OAuth Callback ---

def _list_9router_backups() -> list[dict[str, Any]]:
    if not BACKUPS_DIR.is_dir():
        return []
    items = []
    for p in BACKUPS_DIR.iterdir():
        if not p.is_file() or not BACKUP_NAME_RE.match(p.name):
            continue
        st = p.stat()
        items.append({
            "name": p.name,
            "size_mb": round(st.st_size / (1024 * 1024), 2),
            "created_at": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat().replace("+00:00", "Z"),
            "_mtime": st.st_mtime,
        })
    items.sort(key=lambda x: x["_mtime"], reverse=True)
    return [{k: v for k, v in it.items() if k != "_mtime"} for it in items[:10]]


def _create_9router_backup(prefix: str = "manual") -> dict[str, Any]:
    if not DB_PATH.is_file():
        raise FileNotFoundError("Database 9Router tidak ditemukan")
    BACKUPS_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(BACKUPS_DIR, 0o700)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    dst = BACKUPS_DIR / f"data.sqlite.{prefix}-{ts}"
    tmp = BACKUPS_DIR / f".{dst.name}.tmp"
    src_conn = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True, timeout=15)
    dst_conn = sqlite3.connect(str(tmp), timeout=15)
    try:
        src_conn.backup(dst_conn)
        chk = dst_conn.execute("PRAGMA quick_check").fetchone()
        if not chk or chk[0] != "ok":
            raise RuntimeError(f"Backup quick_check gagal: {chk}")
    finally:
        dst_conn.close()
        src_conn.close()
    os.chmod(tmp, 0o600)
    os.replace(tmp, dst)
    st = dst.stat()
    return {
        "name": dst.name,
        "size_mb": round(st.st_size / (1024 * 1024), 2),
        "created_at": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat().replace("+00:00", "Z"),
    }


def _job_restore_9router_backup(job_id: str, name: str) -> int:
    if not BACKUP_NAME_RE.match(name):
        _job_log(job_id, "Nama file backup tidak valid.")
        return 1
    src = (BACKUPS_DIR / name).resolve()
    if src.parent != BACKUPS_DIR.resolve() or not src.is_file():
        _job_log(job_id, f"File backup tidak ditemukan: {name}")
        return 1
    conn = sqlite3.connect(f"file:{src}?mode=ro", uri=True, timeout=10)
    try:
        chk = conn.execute("PRAGMA quick_check").fetchone()
    finally:
        conn.close()
    if not chk or chk[0] != "ok":
        _job_log(job_id, f"File backup rusak (quick_check={chk}). Restore dibatalkan.")
        return 1

    _job_log(job_id, "Membuat backup pengaman sebelum restore...")
    safety = _create_9router_backup(prefix="before-restore")
    _job_log(job_id, f"Backup pengaman tersimpan: {safety['name']} ({safety['size_mb']} MB)")

    _job_log(job_id, "Menghentikan sementara 9Router & Muse bridge...")
    _systemctl("stop", "paseo-9router.service")
    _systemctl("stop", "paseo-muse-meta.service")
    try:
        for suf in ("-wal", "-shm"):
            Path(str(DB_PATH) + suf).unlink(missing_ok=True)
        tmp = DB_PATH.with_name(".data.sqlite.restore.tmp")
        shutil.copy2(src, tmp)
        os.chmod(tmp, 0o600)
        os.replace(tmp, DB_PATH)
        _job_log(job_id, f"Database dipulihkan dari {name}.")
        return 0
    finally:
        _systemctl("start", "paseo-9router.service")
        _systemctl("start", "paseo-muse-meta.service")
        _job_log(job_id, "9Router & Muse bridge dijalankan ulang.")


def _get_meta_schedule() -> dict[str, Any]:
    rc_en, out_en, _ = _run(["sudo", "-n", "/usr/bin/systemctl", "is-enabled", META_TIMER_UNIT], timeout=6.0)
    rc_act, out_act, _ = _run(["sudo", "-n", "/usr/bin/systemctl", "is-active", META_TIMER_UNIT], timeout=6.0)
    rc_sh, out_sh, _ = _run(
        ["sudo", "-n", "/usr/bin/systemctl", "show", META_TIMER_UNIT, "-p", "NextElapseUSecRealtime", "-p", "LastTriggerUSec", "--value"],
        timeout=6.0,
    )
    lines = out_sh.splitlines() if rc_sh == 0 and out_sh else []
    next_run = lines[0].strip() if len(lines) > 0 and lines[0].strip() not in ("", "n/a") else None
    last_run = lines[1].strip() if len(lines) > 1 and lines[1].strip() not in ("", "n/a") else None
    return {
        "unit": META_TIMER_UNIT,
        "enabled": rc_en == 0 and out_en.strip() == "enabled",
        "active": rc_act == 0 and out_act.strip() == "active",
        "schedule_label": "Harian 03:00 WIB (+acak 0–15 mnt)",
        "next_run": next_run,
        "last_run": last_run,
    }


def _set_meta_schedule(enabled: bool) -> dict[str, Any]:
    action = "enable" if enabled else "disable"
    rc, out, err = _run(["sudo", "-n", "/usr/bin/systemctl", action, "--now", META_TIMER_UNIT], timeout=12.0)
    if rc != 0:
        raise RuntimeError(err or out or f"Gagal {action} {META_TIMER_UNIT}")
    return _get_meta_schedule()


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _forward_9router_oauth_callback(raw_url: str) -> dict[str, Any]:
    raw_url = raw_url.strip()
    parsed = urlparse(raw_url)
    if parsed.scheme != "http":
        raise ValueError("URL callback harus menggunakan skema http://localhost:20128/...")
    if parsed.hostname not in {"localhost", "127.0.0.1"}:
        raise ValueError("Host callback hanya diizinkan localhost atau 127.0.0.1")
    if parsed.port not in {20128, 20129, 1455, 56121}:
        raise ValueError("Port callback hanya diizinkan 20128, 20129, 1455 (Codex), atau 56121 (xAI)")
    path = parsed.path or "/"
    if not path.startswith("/") or ".." in path:
        raise ValueError("Path URL callback tidak valid")

    target_port = 20128 if parsed.port in {20128, 20129} else parsed.port
    target = f"http://127.0.0.1:{target_port}{path}"
    if parsed.query:
        target += f"?{parsed.query}"

    opener = build_opener(_NoRedirect)
    req = Request(target, headers={"User-Agent": "Paseo-Panel-Callback/1.0"})
    status = 0
    location = ""
    snippet = ""
    try:
        with opener.open(req, timeout=15) as resp:
            status = resp.status
            location = resp.headers.get("Location") or ""
            snippet = resp.read(512).decode("utf-8", "replace")
    except HTTPError as err:
        status = err.code
        location = err.headers.get("Location") or ""
        try:
            snippet = err.read(512).decode("utf-8", "replace")
        except Exception:
            snippet = str(err.reason)
    except URLError as err:
        raise RuntimeError(f"Gagal menghubungi 9Router OCI: {err.reason}") from err

    clean_snippet = _sanitize_log(re.sub(r"<[^>]+>", " ", snippet))
    clean_snippet = re.sub(r"\s+", " ", clean_snippet).strip()[:220]
    clean_loc = _sanitize_log(location)[:180]
    ok = 200 <= status < 400
    return {
        "ok": ok,
        "status": status,
        "redirect": clean_loc,
        "summary": clean_snippet or (f"Redirect -> {clean_loc}" if clean_loc else f"HTTP {status}"),
    }


def _get_9router_summary() -> dict[str, Any]:
    health_ok = False
    try:
        with urlopen("http://127.0.0.1:20128/api/health", timeout=2.5) as resp:
            health_ok = resp.status == 200
    except Exception:
        health_ok = False

    providers: list[dict[str, Any]] = []
    if DB_PATH.is_file():
        try:
            conn = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True, timeout=5)
            nodes = {}
            for nid, name, raw in conn.execute("SELECT id, name, data FROM providerNodes").fetchall():
                try:
                    nd = json.loads(raw) if raw else {}
                except Exception:
                    nd = {}
                nodes[nid] = {"name": name, "prefix": nd.get("prefix") or "", "baseUrl": nd.get("baseUrl") or ""}
            rows = conn.execute(
                """
                SELECT provider, authType,
                       SUM(CASE WHEN isActive=1 THEN 1 ELSE 0 END) AS active_cnt,
                       SUM(CASE WHEN isActive=0 THEN 1 ELSE 0 END) AS disabled_cnt
                FROM providerConnections
                GROUP BY provider, authType
                ORDER BY active_cnt DESC, provider ASC
                """
            ).fetchall()
            conn.close()
            for prov, atype, act, dis in rows:
                node = nodes.get(prov) or {}
                providers.append({
                    "id": prov,
                    "label": node.get("name") or prov,
                    "prefix": node.get("prefix") or "",
                    "auth_type": atype,
                    "active": int(act or 0),
                    "disabled": int(dis or 0),
                })
        except Exception as exc:
            providers = [{"id": "error", "label": str(exc)[:100], "prefix": "", "auth_type": "", "active": 0, "disabled": 0}]

    meta_audit = None
    if META_REPORT_PATH.is_file():
        try:
            mr = json.loads(META_REPORT_PATH.read_text(encoding="utf-8"))
            meta_audit = {
                "checked_at": mr.get("checked_at"),
                "applied_at": mr.get("applied_at"),
                "active_before": mr.get("active_before"),
                "active_after": mr.get("active_after"),
                "classifications": mr.get("classifications"),
                "disabled_applied": mr.get("disabled_applied"),
                "duration_seconds": mr.get("duration_seconds"),
            }
        except Exception:
            meta_audit = None

    return {
        "health": health_ok,
        "providers": providers,
        "meta_audit": meta_audit,
        "backups": _list_9router_backups(),
        "auto_audit": _get_meta_schedule(),
    }


def _get_paseo_providers() -> list[dict[str, str]]:
    rc, out, _ = _run([str(LOCAL_BIN / "paseo"), "--host", "127.0.0.1:6767", "provider", "ls"], timeout=8.0)
    if rc != 0 or not out:
        return []
    lines = out.splitlines()
    if len(lines) < 2:
        return []
    header = lines[0]
    cols = []
    for col in ("PROVIDER", "LABEL", "STATUS", "ENABLED", "DEFAULT MODE", "MODES"):
        idx = header.find(col)
        if idx != -1:
            cols.append((col, idx))
    cols.sort(key=lambda x: x[1])
    rows = []
    for ln in lines[1:]:
        if not ln.strip():
            continue
        item = {}
        for i, (name, start) in enumerate(cols):
            end = cols[i + 1][1] if i + 1 < len(cols) else len(ln)
            item[name.lower().replace(" ", "_")] = ln[start:end].strip()
        rows.append(item)
    return rows


def _get_service_logs(unit: str) -> dict[str, Any]:
    if unit not in LOG_UNIT_SET:
        raise ValueError("Unit tidak diizinkan untuk dibaca log-nya")
    rc, out, err = _run(
        ["sudo", "-n", "/usr/bin/journalctl", "-u", unit, "-n", "100", "--no-pager", "--output=short-iso"],
        timeout=10.0,
    )
    if rc != 0 and not out:
        raise RuntimeError(err or f"journalctl gagal (rc={rc})")
    return {
        "unit": unit,
        "fetched_at": _now(),
        "logs": _sanitize_log(out or "(Belum ada entri log)"),
    }


# --- Smoke Test 1-Klik ---

def _load_local_9router_api_key() -> str:
    if not OPENCODE_CFG.is_file():
        return ""
    try:
        cfg = json.loads(OPENCODE_CFG.read_text(encoding="utf-8"))
        providers = cfg.get("provider") or {}
        for prov in providers.values():
            if not isinstance(prov, dict):
                continue
            opts = prov.get("options") or {}
            base = str(opts.get("baseURL") or "")
            key = str(opts.get("apiKey") or "")
            if key and ("127.0.0.1:20128" in base or "127.0.0.1:8084" in base):
                return key
    except Exception:
        pass
    return ""


def _extract_response_text(payload: dict[str, Any]) -> str:
    if isinstance(payload.get("output_text"), str) and payload["output_text"].strip():
        return payload["output_text"].strip()
    out_items = payload.get("output") or []
    parts = []
    for item in out_items:
        if not isinstance(item, dict):
            continue
        for c in item.get("content") or []:
            if isinstance(c, dict) and isinstance(c.get("text"), str):
                parts.append(c["text"])
    if parts:
        return " ".join(parts).strip()
    choices = payload.get("choices") or []
    if choices and isinstance(choices[0], dict):
        msg = choices[0].get("message") or {}
        if isinstance(msg.get("content"), str):
            return msg["content"].strip()
    return "OK"


def _probe_responses(probe_id: str, label: str, url: str, model: str, api_key: str) -> dict[str, Any]:
    t0 = time.monotonic()
    if url.endswith("/chat/completions"):
        payload_obj = {
            "model": model,
            "messages": [{"role": "user", "content": "Reply with only: OK"}],
            "max_tokens": 512,
            "reasoning_effort": "low",
        }
    else:
        payload_obj = {
            "model": model,
            "input": "Reply with only: OK",
            "max_output_tokens": 16,
        }
    body = json.dumps(payload_obj).encode("utf-8")
    headers = {"Content-Type": "application/json", "User-Agent": "Paseo-Panel-Smoke/1.0"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    req = Request(url, data=body, headers=headers, method="POST")
    try:
        with urlopen(req, timeout=25) as resp:
            raw = resp.read().decode("utf-8", "replace")
            ms = int((time.monotonic() - t0) * 1000)
            data = json.loads(raw)
            snippet = _sanitize_log(_extract_response_text(data))[:60]
            return {"id": probe_id, "label": label, "ok": True, "http_status": resp.status, "latency_ms": ms, "detail": snippet or "OK"}
    except HTTPError as err:
        ms = int((time.monotonic() - t0) * 1000)
        detail = ""
        try:
            detail = _sanitize_log(err.read(200).decode("utf-8", "replace")).replace("\n", " ")[:90]
        except Exception:
            detail = str(err.reason)
        return {"id": probe_id, "label": label, "ok": False, "http_status": err.code, "latency_ms": ms, "detail": detail or f"HTTP {err.code}"}
    except Exception as exc:
        ms = int((time.monotonic() - t0) * 1000)
        return {"id": probe_id, "label": label, "ok": False, "http_status": 0, "latency_ms": ms, "detail": _sanitize_log(str(exc))[:90]}


def _probe_local_gateways() -> dict[str, Any]:
    t0 = time.monotonic()
    checks = []
    ok = True
    for name, port in (("Paseo", 6767), ("9Router", 20128), ("MuseMeta", 8084), ("MuseOC", 8083), ("Privoxy", 40001)):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1.5):
                checks.append(f"{name}:OK")
        except OSError:
            checks.append(f"{name}:DOWN")
            ok = False
    _, warp_out, _ = _run(["warp-cli", "--accept-tos", "status"], timeout=4.0)
    warp_ok = "connected" in (warp_out or "").lower()
    checks.append("WARP:OK" if warp_ok else "WARP:ERR")
    if not warp_ok:
        ok = False
    ms = int((time.monotonic() - t0) * 1000)
    return {
        "id": "gateway",
        "label": "Gateway & WARP Lokal",
        "ok": ok,
        "http_status": 200 if ok else 503,
        "latency_ms": ms,
        "detail": " · ".join(checks),
    }


def _run_smoke_tests() -> dict[str, Any]:
    api_key = _load_local_9router_api_key()
    with ThreadPoolExecutor(max_workers=4) as pool:
        futs = [
            pool.submit(_probe_local_gateways),
            pool.submit(_probe_responses, "muse_spark", "Muse Spark 1.3", "http://127.0.0.1:8084/v1/chat/completions", "ma/muse-spark-1.3", api_key),
            pool.submit(_probe_responses, "muse_wonder", "Muse Wonder 1.0", "http://127.0.0.1:8084/v1/chat/completions", "ma/muse-wonder-1.0", api_key),
            pool.submit(_probe_responses, "codex_9r", "Codex 9Router (Sol)", "http://127.0.0.1:20128/v1/responses", "cx/gpt-6.2-sol", api_key),
        ]
        results = [f.result() for f in futs]
    return {
        "ran_at": _now(),
        "all_ok": all(r["ok"] for r in results),
        "results": results,
    }


def _get_system_status() -> dict[str, Any]:
    services = {}
    for unit in ALLOWED_UNITS:
        rc, out = _systemctl("is-active", unit)
        services[unit] = out if out else ("active" if rc == 0 else "inactive")

    _, warp_out, _ = _run(["warp-cli", "--accept-tos", "status"], timeout=5.0)
    du = shutil.disk_usage("/")
    mem_total_kb = 0
    mem_avail_kb = 0
    for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
        if line.startswith("MemTotal:"):
            mem_total_kb = int(line.split()[1])
        elif line.startswith("MemAvailable:"):
            mem_avail_kb = int(line.split()[1])

    return {
        "hostname": os.uname().nodename,
        "services": services,
        "warp": warp_out.splitlines()[0] if warp_out else "unknown",
        "tailscale": _get_tailscale_status(),
        "cf_access": _cf_access_public_info(),
        "disk": {
            "total_gb": round(du.total / (1024**3), 1),
            "used_gb": round(du.used / (1024**3), 1),
            "free_gb": round(du.free / (1024**3), 1),
            "used_pct": round((du.used / du.total) * 100, 1),
        },
        "ram": {
            "total_gb": round(mem_total_kb / (1024**2), 1),
            "avail_gb": round(mem_avail_kb / (1024**2), 1),
        },
    }


# --- Async Jobs ---

_JOBS: dict[str, dict[str, Any]] = {}
_JOBS_LOCK = threading.Lock()


def _job_log(job_id: str, line: str) -> None:
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
        if not job:
            return
        job["logs"].append(_sanitize_log(line).rstrip("\n"))
        if len(job["logs"]) > 400:
            job["logs"] = job["logs"][-400:]


def _start_job(title: str, fn) -> str:
    job_id = secrets.token_hex(6)
    with _JOBS_LOCK:
        if len(_JOBS) > 20:
            oldest = sorted(_JOBS.items(), key=lambda kv: kv[1]["created_at"])[: len(_JOBS) - 20]
            for k, _ in oldest:
                _JOBS.pop(k, None)
        _JOBS[job_id] = {
            "id": job_id,
            "title": title,
            "status": "running",
            "created_at": _now(),
            "finished_at": None,
            "exit_code": None,
            "logs": [f"[{_now()}] Started: {title}"],
        }

    def runner() -> None:
        code = 0
        try:
            code = int(fn(job_id) or 0)
        except Exception as exc:
            _job_log(job_id, f"[ERROR] {exc}")
            code = 1
        with _JOBS_LOCK:
            job = _JOBS[job_id]
            job["status"] = "done" if code == 0 else "failed"
            job["exit_code"] = code
            job["finished_at"] = _now()
            job["logs"].append(f"[{job['finished_at']}] Finished with exit_code={code}")

    threading.Thread(target=runner, daemon=True).start()
    return job_id


def _run_stream(job_id: str, cmd: list[str], env: dict[str, str] | None = None, cwd: str | None = None) -> int:
    joined = " ".join(cmd)
    _job_log(job_id, f"$ {joined}")
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        env=env or TOOL_ENV,
        cwd=cwd or str(HOME),
    )
    assert proc.stdout is not None
    for line in proc.stdout:
        _job_log(job_id, _sanitize_log(line))
    return proc.wait()


def _job_meta_audit(job_id: str, apply: bool) -> int:
    env = {**TOOL_ENV, "HTTPS_PROXY": "http://127.0.0.1:40001", "HTTP_PROXY": "http://127.0.0.1:40001"}
    rc = _run_stream(job_id, ["python3", str(BASE_DIR / "prune_meta_keys.py")], env=env)
    if rc != 0:
        return rc
    if not apply:
        return 0
    rep = json.loads(META_REPORT_PATH.read_text(encoding="utf-8"))
    if rep.get("dead_count", 0) == 0:
        _job_log(job_id, "Tidak ada key mati baru yang perlu dinonaktifkan.")
        return 0
    if rep.get("anomaly_ratio", 1.0) > 0.30:
        _job_log(job_id, f"Dibatalkan: anomaly_ratio={rep.get('anomaly_ratio')} > 0.30")
        return 2
    _job_log(job_id, "Menghentikan sementara 9Router & Muse bridge (1-2 detik) untuk update DB aman...")
    _systemctl("stop", "paseo-9router.service")
    _systemctl("stop", "paseo-muse-meta.service")
    try:
        rc = _run_stream(job_id, ["python3", str(BASE_DIR / "prune_meta_keys.py"), "--apply-from-report"], env=env)
    finally:
        _systemctl("start", "paseo-9router.service")
        _systemctl("start", "paseo-muse-meta.service")
        _job_log(job_id, "9Router & Muse bridge sudah dijalankan ulang.")
    return rc


def _flip_symlink(target: Path, link_path: Path) -> None:
    tmp = str(link_path) + ".tmp"
    Path(tmp).unlink(missing_ok=True)
    os.symlink(str(target), tmp)
    os.replace(tmp, str(link_path))


def _post_tool_action(job_id: str, post: str) -> int:
    if post == "restart_9router":
        rc, out = _systemctl("restart", "paseo-9router.service")
        _job_log(job_id, f"restart paseo-9router.service rc={rc} {out}")
        return rc
    if post == "restart_paseo":
        rc, out = _systemctl("restart", "paseo-oci.service")
        _job_log(job_id, f"restart paseo-oci.service rc={rc} {out}")
        return rc
    return _run_stream(job_id, [str(LOCAL_BIN / "paseo"), "--host", "127.0.0.1:6767", "reload"])


def _invalidate_version_caches() -> None:
    with _VER_LOCK:
        _VER_CACHE["ts"] = 0.0
    with _UPDATE_LOCK:
        _UPDATE_CACHE["ts"] = 0.0


def _job_update_tool(job_id: str, tool: str) -> int:
    _invalidate_version_caches()
    if tool in NPM_TOOLS:
        spec = NPM_TOOLS[tool]
        pkg = spec["pkg"]
        _job_log(job_id, f"Checking latest version of {pkg}...")
        meta = _fetch_json(f"https://registry.npmjs.org/{pkg.replace('/', '%2f')}/latest")
        ver = str(meta.get("version") or "")
        if not SEMVER_RE.match(ver):
            _job_log(job_id, f"Invalid version returned: {ver!r}")
            return 1
        target_dir = TOOLING_DIR / f"{spec['prefix']}-{ver}"
        bin_path = target_dir / "bin" / spec["bin"]
        if not bin_path.exists():
            target_dir.mkdir(parents=True, exist_ok=True)
            rc = _run_stream(
                job_id,
                [str(LOCAL_BIN / "npm"), "install", "-g", "--prefix", str(target_dir), "--no-audit", "--no-fund", f"{pkg}@{ver}"],
            )
            if rc != 0:
                return rc
        rc = _run_stream(job_id, [str(bin_path), "--version"])
        if rc != 0:
            return rc
        _flip_symlink(target_dir, TOOLING_DIR / f"{spec['prefix']}-current")
        _job_log(job_id, f"Switched {spec['prefix']}-current -> {target_dir.name}")
        _invalidate_version_caches()
        return _post_tool_action(job_id, spec["post"])

    if tool == "agy":
        env = {k: v for k, v in TOOL_ENV.items() if k != "DBUS_SESSION_BUS_ADDRESS"}
        rc = _run_stream(job_id, [str(LOCAL_BIN / "agy"), "update"], env=env)
        _invalidate_version_caches()
        if rc == 0:
            _run_stream(job_id, [str(LOCAL_BIN / "paseo"), "--host", "127.0.0.1:6767", "reload"])
        return rc

    if tool == "opencode":
        _job_log(job_id, "Checking latest @opencode/cli-linux-arm64...")
        meta = _fetch_json("https://registry.npmjs.org/@opencode%2fcli-linux-arm64/latest")
        ver = str(meta.get("version") or "")
        if not SEMVER_RE.match(ver):
            _job_log(job_id, f"Invalid OpenCode version: {ver!r}")
            return 1
        target_bin = TOOLING_DIR / f"opencode-{ver}"
        if not target_bin.exists():
            stage = TOOLING_DIR / f".stage-opencode-{ver}"
            shutil.rmtree(stage, ignore_errors=True)
            stage.mkdir(parents=True, exist_ok=True)
            rc = _run_stream(
                job_id,
                [str(LOCAL_BIN / "npm"), "install", "--prefix", str(stage), "--no-audit", "--no-fund", f"@opencode/cli-linux-arm64@{ver}"],
            )
            if rc != 0:
                return rc
            cand = stage / "node_modules" / "@opencode" / "cli-linux-arm64" / "bin" / "opencode"
            if not cand.is_file():
                _job_log(job_id, f"Binary not found at {cand}")
                return 1
            tmp_bin = str(target_bin) + ".tmp"
            shutil.copy2(cand, tmp_bin)
            os.chmod(tmp_bin, 0o700)
            os.replace(tmp_bin, target_bin)
            shutil.rmtree(stage, ignore_errors=True)
        rc = _run_stream(job_id, [str(target_bin), "--version"])
        if rc != 0:
            return rc
        _flip_symlink(target_bin, TOOLING_DIR / "opencode-current")
        _job_log(job_id, f"Switched opencode-current -> {target_bin.name}")
        _invalidate_version_caches()
        return _post_tool_action(job_id, "restart_paseo")

    _job_log(job_id, f"Unknown tool: {tool}")
    return 1


def _job_update_all(job_id: str) -> int:
    _job_log(job_id, "Mengecek versi terbaru seluruh tool...")
    info = _check_latest_versions(force=True)
    tools = info.get("tools") or {}
    to_update = [k for k, v in tools.items() if v.get("update_available")]
    unknown = [k for k, v in tools.items() if not all(SEMVER_RE.fullmatch(v[field]) for field in ("installed", "latest"))]
    if unknown:
        _job_log(job_id, "Versi belum terverifikasi: " + ", ".join(unknown))
    if not to_update:
        if unknown:
            return 1
        _job_log(job_id, "Semua CLI tool sudah berada pada versi terbaru.")
        return 0
    _job_log(job_id, f"Tool yang akan diperbarui: {', '.join(to_update)}")
    failed = []
    for t in to_update:
        _job_log(job_id, f"=== Updating {t} ===")
        rc = _job_update_tool(job_id, t)
        if rc != 0:
            failed.append(t)
            _job_log(job_id, f"[WARN] Update {t} gagal dengan rc={rc}")
    _invalidate_version_caches()
    if failed:
        _job_log(job_id, f"Selesai dengan kegagalan pada: {', '.join(failed)}")
        return 1
    if unknown:
        return 1
    _job_log(job_id, "Seluruh update berhasil diterapkan.")
    return 0


def _job_rollback_tool(job_id: str, tool: str, version: str) -> int:
    if not SEMVER_RE.match(version):
        _job_log(job_id, f"Versi tidak valid: {version!r}")
        return 1
    if tool in NPM_TOOLS:
        spec = NPM_TOOLS[tool]
        target = (TOOLING_DIR / f"{spec['prefix']}-{version}").resolve()
        if target.parent != TOOLING_DIR.resolve() or not (target / "bin" / spec["bin"]).exists():
            _job_log(job_id, f"Versi {version} untuk {tool} tidak ditemukan di OCI.")
            return 1
        rc = _run_stream(job_id, [str(target / "bin" / spec["bin"]), "--version"])
        if rc != 0:
            return rc
        _flip_symlink(target, TOOLING_DIR / f"{spec['prefix']}-current")
        _job_log(job_id, f"Rollback {spec['prefix']}-current -> {target.name}")
        _invalidate_version_caches()
        return _post_tool_action(job_id, spec["post"])

    if tool == "opencode":
        target = (TOOLING_DIR / f"opencode-{version}").resolve()
        if target.parent != TOOLING_DIR.resolve() or not target.is_file():
            _job_log(job_id, f"Binary opencode-{version} tidak ditemukan di OCI.")
            return 1
        rc = _run_stream(job_id, [str(target), "--version"])
        if rc != 0:
            return rc
        _flip_symlink(target, TOOLING_DIR / "opencode-current")
        _job_log(job_id, f"Rollback opencode-current -> {target.name}")
        _invalidate_version_caches()
        return _post_tool_action(job_id, "restart_paseo")

    _job_log(job_id, f"Rollback tidak didukung untuk tool: {tool}")
    return 1


# --- Interactive PTY Auth Sessions (agy, claude, codex, tailscale) ---

_AUTH_LOCK = threading.Lock()
_AUTH_CONTROL_LOCK = threading.Lock()
_AUTH_SESS: dict[str, Any] | None = None


def _agy_token_state() -> tuple[float, bool]:
    tok_file = AUTH_TOOLS["agy"]["active_file"]
    if not tok_file.is_file():
        return (0.0, False)
    try:
        mtime = tok_file.stat().st_mtime
        d = json.loads(tok_file.read_text(encoding="utf-8"))
        return (mtime, bool(d.get("token")))
    except Exception:
        return (0.0, False)


def _collapse_cr(text: str) -> str:
    out_lines = []
    for raw_line in text.split("\n"):
        if "\r" in raw_line:
            parts = [p for p in raw_line.split("\r") if p]
            out_lines.append(parts[-1] if parts else "")
        else:
            out_lines.append(raw_line)
    return "\n".join(out_lines)


def _auth_session_snapshot() -> dict[str, Any]:
    with _AUTH_LOCK:
        if not _AUTH_SESS:
            return {"active": False}
        text = _collapse_cr(_AUTH_SESS["text"])
        urls = list(dict.fromkeys([*(_AUTH_SESS.get("urls") or []), *URL_RE.findall(text)]))
        if _AUTH_SESS["tool"] in {"codex", "github", "kiro"}:
            codes = list(dict.fromkeys([*(_AUTH_SESS.get("codes") or []), *DEVICE_CODE_RE.findall(text)]))
        else:
            codes = []
        return {
            "active": True,
            "tool": _AUTH_SESS["tool"],
            "method": _AUTH_SESS.get("method") or "",
            "running": _AUTH_SESS["running"],
            "exit_code": _AUTH_SESS["exit_code"],
            "urls": urls,
            "device_codes": codes,
            "output": text[-3500:],
        }


def _restore_agy_stash_if_needed(sess: dict[str, Any]) -> None:
    with _AUTH_LOCK:
        stash = sess.get("stash_file")
        legacy_stash = sess.get("legacy_stash_file")
        if not stash and not legacy_stash:
            return
        sess["stash_file"] = None
        sess["legacy_stash_file"] = None
    _, valid_now = _agy_token_state()
    if stash:
        stash_p = Path(stash)
        active_p = AUTH_TOOLS["agy"]["active_file"]
        try:
            if stash_p.is_file():
                if not valid_now:
                    os.chmod(stash_p, 0o600)
                    os.replace(stash_p, active_p)
                else:
                    stash_p.unlink(missing_ok=True)
        except FileNotFoundError:
            pass
    if legacy_stash:
        lstash_p = Path(legacy_stash)
        legacy_p = AUTH_TOOLS["agy"]["legacy_file"]
        try:
            if lstash_p.is_file():
                if not valid_now:
                    os.chmod(lstash_p, 0o600)
                    os.replace(lstash_p, legacy_p)
                else:
                    lstash_p.unlink(missing_ok=True)
        except FileNotFoundError:
            pass


def _recycle_agy_acp() -> int:
    rc, out, _ = _run(["/usr/bin/pgrep", "-f", "/home/paseo/.local/bin/agy acp"], timeout=4.0)
    pids = [x.strip() for x in (out or "").splitlines() if x.strip().isdigit()]
    if not pids:
        return 0
    _run(["/usr/bin/pkill", "-TERM", "-f", "/home/paseo/.local/bin/agy acp"], timeout=4.0)
    time.sleep(0.8)
    _run(["/usr/bin/pkill", "-KILL", "-f", "/home/paseo/.local/bin/agy acp"], timeout=4.0)
    return len(pids)


def _refresh_paseo_after_auth(tool: str) -> int:
    if tool == "agy":
        _recycle_agy_acp()
    rc, _, _ = _run([str(LOCAL_BIN / "paseo"), "--host", "127.0.0.1:6767", "reload"], timeout=10.0)
    if tool == "agy":
        _run([str(LOCAL_BIN / "paseo"), "--host", "127.0.0.1:6767", "provider", "diagnostic", "antigravity"], timeout=20.0)
    elif tool == "kiro":
        _run([str(LOCAL_BIN / "paseo"), "--host", "127.0.0.1:6767", "provider", "diagnostic", "kiro"], timeout=25.0)
    return rc


def _stop_auth_session() -> None:
    global _AUTH_SESS
    with _AUTH_LOCK:
        sess = _AUTH_SESS
        _AUTH_SESS = None
    if not sess:
        return
    proc = sess["proc"]
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2)
    if sess.get("tool") == "agy":
        _restore_agy_stash_if_needed(sess)
        mtime_now, valid_now = _agy_token_state()
        if valid_now and mtime_now > float(sess.get("before_mtime") or 0.0):
            _refresh_paseo_after_auth("agy")


def _start_auth_session(tool: str, method: str = "") -> dict[str, Any]:
    if tool not in (*AUTH_TOOLS.keys(), "tailscale", "github", "aws", "kiro"):
        raise ValueError("Unsupported auth tool")
    _stop_auth_session()

    env = dict(TOOL_ENV)
    env["TERM"] = "xterm-256color"
    env["COLUMNS"] = "2000"
    before_mtime = 0.0
    stash_file: str | None = None
    legacy_stash_file: str | None = None
    if tool == "agy":
        env.pop("DBUS_SESSION_BUS_ADDRESS", None)
        _auto_save_agy_profile()
        _invalidate_agy_usage()
        active_tok = AUTH_TOOLS["agy"]["active_file"]
        legacy_tok = AUTH_TOOLS["agy"]["legacy_file"]
        stash_p = active_tok.with_name(".antigravity-oauth-token-unified.stash")
        lstash_p = legacy_tok.with_name(".antigravity-oauth-token.stash")
        if active_tok.is_file():
            shutil.copy2(active_tok, stash_p)
            os.chmod(stash_p, 0o600)
            active_tok.unlink(missing_ok=True)
            stash_file = str(stash_p)
        if legacy_tok.is_file():
            shutil.copy2(legacy_tok, lstash_p)
            os.chmod(lstash_p, 0o600)
            legacy_tok.unlink(missing_ok=True)
            legacy_stash_file = str(lstash_p)
        before_mtime = 0.0
        cmd = [str(LOCAL_BIN / "agy"), "login", "--no-browser"]
    elif tool == "claude":
        cmd = [str(LOCAL_BIN / "claude"), "auth", "login"]
    elif tool == "codex":
        cmd = [str(LOCAL_BIN / "codex"), "login", "--device-auth"]
    elif tool == "aws":
        env.pop("DBUS_SESSION_BUS_ADDRESS", None)
        for k in list(env.keys()):
            if k.startswith("AWS_"):
                env.pop(k, None)
        (HOME / ".aws").mkdir(parents=True, exist_ok=True)
        os.chmod(HOME / ".aws", 0o700)
        aws_bin = shutil.which("aws") or "/usr/local/bin/aws"
        region = _aws_default_region()
        cmd = [aws_bin, "login", "--remote", "--profile", "default", "--region", region]
    elif tool == "kiro":
        env.pop("DBUS_SESSION_BUS_ADDRESS", None)
        env["BROWSER"] = "/bin/true"
        _auto_save_kiro_profile()
        _invalidate_kiro_cache()
        _invalidate_kiro_usage()
        kbin = _kiro_bin()
        method = method if method in {"builder", "google", "github"} else "builder"
        if method == "builder":
            cmd = [kbin, "login", "--license", "free", "--use-device-flow"]
        else:
            cmd = [kbin, "login", "--use-device-flow"]
    elif tool == "github":
        env.pop("DBUS_SESSION_BUS_ADDRESS", None)
        env["GH_BROWSER"] = "/bin/true"
        env["BROWSER"] = "/bin/true"
        env["GH_PROMPT_DISABLED"] = "1"
        gh_bin = shutil.which("gh") or "/usr/bin/gh"
        cmd = [gh_bin, "auth", "login", "-h", "github.com", "-p", "https", "-w", "--insecure-storage", "-s", "admin:public_key,workflow"]
    else:
        ts_bin = shutil.which("tailscale") or "/usr/bin/tailscale"
        cmd = [ts_bin, "up", "--hostname=paseo-oci", "--accept-routes=false", "--accept-dns=false"]

    master, slave = pty.openpty()
    try:
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 2000, 0, 0))
    except Exception:
        pass

    proc = subprocess.Popen(
        cmd,
        stdin=slave,
        stdout=slave,
        stderr=slave,
        env=env,
        cwd=os.environ.get("PASEO_PANEL_WORKDIR") or str(HOME),
        close_fds=True,
    )
    os.close(slave)

    sess: dict[str, Any] = {
        "tool": tool,
        "method": method if tool == "kiro" else "",
        "proc": proc,
        "master": master,
        "running": True,
        "exit_code": None,
        "text": "",
        "urls": [],
        "codes": [],
        "sent_enter": False,
        "before_mtime": before_mtime,
        "stash_file": stash_file,
        "legacy_stash_file": legacy_stash_file,
        "auto_completed": False,
    }
    with _AUTH_LOCK:
        globals()["_AUTH_SESS"] = sess

    def reader() -> None:
        buf = bytearray()
        last_tok_check = 0.0
        try:
            while True:
                r, _, _ = select.select([master], [], [], 0.25)
                if r:
                    try:
                        chunk = os.read(master, 4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    buf.extend(chunk)
                    clean = _strip_ansi(buf.decode("utf-8", "replace"))
                    with _AUTH_LOCK:
                        sess["text"] = clean
                        for u in URL_RE.findall(clean):
                            if u not in sess["urls"]:
                                sess["urls"].append(u)
                        if tool in {"codex", "github", "kiro"}:
                            for c in DEVICE_CODE_RE.findall(clean):
                                if c not in sess["codes"]:
                                    sess["codes"].append(c)
                        if tool == "agy" and not sess["sent_enter"] and ("Google OAuth" in clean or "Select login method" in clean):
                            try:
                                os.write(master, b"\r")
                                sess["sent_enter"] = True
                            except OSError:
                                pass
                        elif tool == "kiro" and method in {"google", "github"} and not sess["sent_enter"] and "Select login method" in clean and "Use with GitHub" in clean:
                            try:
                                seq = b"\x1b[B\r" if method == "google" else b"\x1b[B\x1b[B\r"
                                os.write(master, seq)
                                sess["sent_enter"] = True
                            except OSError:
                                pass

                # Auto-detect AGY OAuth token write (agy stays in REPL after login!)
                if tool == "agy" and (time.monotonic() - last_tok_check) >= 0.8:
                    last_tok_check = time.monotonic()
                    mtime_now, valid_now = _agy_token_state()
                    if valid_now and mtime_now > before_mtime:
                        buf.extend(b"\n[Panel] Login Antigravity CLI terdeteksi! Menyegarkan Paseo daemon...\n")
                        sess["auto_completed"] = True
                        if proc.poll() is None:
                            proc.terminate()
                            try:
                                proc.wait(timeout=2)
                            except subprocess.TimeoutExpired:
                                proc.kill()
                        break

                if proc.poll() is not None:
                    for _ in range(5):
                        r2, _, _ = select.select([master], [], [], 0.05)
                        if not r2:
                            break
                        try:
                            c2 = os.read(master, 4096)
                            if not c2:
                                break
                            buf.extend(c2)
                        except OSError:
                            break
                    break
        finally:
            rc = 0 if sess.get("auto_completed") else proc.poll()
            post_note = ""
            if tool == "agy":
                _restore_agy_stash_if_needed(sess)
            if rc == 0:
                if tool == "tailscale":
                    _invalidate_ts_cache()
                    ok_srv, srv_logs = _configure_tailscale_serve()
                    ts_now = _get_tailscale_status(force=True)
                    ip_txt = ts_now.get("ip") or "Tailnet"
                    post_note = (
                        f"\n[Panel] Tailscale terhubung ({ip_txt}) & Serve (:6780, :20129, :6767) "
                        + ("aktif!\n" if ok_srv else f"parsial:\n" + "\n".join(srv_logs) + "\n")
                    )
                elif tool == "github":
                    ok_ssh, ssh_msg = _sync_github_ssh_key()
                    post_note = f"\n[Panel] {ssh_msg}\n"
                elif tool == "aws":
                    _invalidate_aws_cache()
                    st_aws = _get_aws_status(force=True)
                    arn_txt = st_aws.get("arn") or "profile default"
                    post_note = f"\n[Panel] AWS CLI login aktif ({arn_txt}).\n"
                elif tool == "kiro":
                    _invalidate_kiro_cache()
                    _invalidate_kiro_usage()
                    saved_as = _auto_save_kiro_profile(new_login=True)
                    st_k = _get_kiro_status(force=True)
                    r_rc = _refresh_paseo_after_auth("kiro")
                    who = st_k.get("identity") or "sesi aktif"
                    save_note = f' (tersimpan ke profil "{saved_as}")' if saved_as else ""
                    post_note = f"\n[Panel] Kiro CLI login aktif ({who}){save_note}" + (" & provider kiro di Paseo disegarkan.\n" if r_rc == 0 else ".\n")
                else:
                    saved_as = _auto_save_agy_profile(new_login=True) if tool == "agy" else None
                    if tool == "agy":
                        _invalidate_agy_usage()
                    r_rc = _refresh_paseo_after_auth(tool)
                    save_note = f"\n[Panel] Akun otomatis disimpan ke profil \"{saved_as}\"." if saved_as else ""
                    post_note = save_note + ("\n[Panel] Paseo daemon otomatis di-reload & provider disegarkan.\n" if r_rc == 0 else "")

            final_text = _strip_ansi(buf.decode("utf-8", "replace")) + post_note
            with _AUTH_LOCK:
                sess["text"] = final_text
                sess["running"] = False
                sess["exit_code"] = rc
            try:
                os.close(master)
            except OSError:
                pass

    threading.Thread(target=reader, daemon=True).start()
    time.sleep(0.5)
    return _auth_session_snapshot()


def _send_auth_input(text: str) -> None:
    with _AUTH_LOCK:
        sess = _AUTH_SESS
        if not sess or not sess.get("running"):
            raise RuntimeError("No active login session")
        master = sess["master"]
    payload = text.rstrip("\r\n") + "\r"
    os.write(master, payload.encode("utf-8"))


@_profile_operation
def _save_profile(tool: str, name: str) -> None:
    if not PROFILE_NAME_RE.fullmatch(name) or name.endswith(".meta"):
        raise ValueError("Invalid tool or profile name (use letters, digits, ., _, -)")
    spec = AUTH_TOOLS[tool]
    if tool == "kiro":
        who = _kiro_whoami_raw()
        kv = _read_kiro_auth_kv()
        tok, _, _ = _extract_kiro_token_meta(kv)
        if not who.get("logged_in") or not tok:
            raise RuntimeError("Belum ada sesi login aktif untuk kiro")
        spec["profiles_dir"].mkdir(parents=True, exist_ok=True)
        os.chmod(spec["profiles_dir"], 0o700)
        payload = {
            "email": who.get("email"),
            "provider": who.get("provider"),
            "region": who.get("region"),
            "saved_at": _now(),
            "auth_kv": kv,
        }
        dst = spec["profiles_dir"] / f"{name}.json"
        tmp = spec["profiles_dir"] / f".{name}.json.tmp"
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, dst)
        _invalidate_kiro_cache()
        return
    active = spec["active_file"]
    if not active.is_file():
        raise RuntimeError(f"Belum ada sesi login aktif untuk {tool}")
    spec["profiles_dir"].mkdir(parents=True, exist_ok=True)
    os.chmod(spec["profiles_dir"], 0o700)
    dst = spec["profiles_dir"] / f"{name}.json"
    tmp = dst.with_name(f".{name}.json.tmp")
    shutil.copy2(active, tmp)
    os.chmod(tmp, 0o600)
    os.replace(tmp, dst)
    if tool == "claude" and spec["meta_file"].is_file():
        try:
            meta = json.loads(spec["meta_file"].read_text(encoding="utf-8"))
            if isinstance(meta, dict) and "oauthAccount" in meta:
                mp = spec["profiles_dir"] / f"{name}.meta.json"
                mp.write_text(json.dumps({"oauthAccount": meta["oauthAccount"]}), encoding="utf-8")
                os.chmod(mp, 0o600)
        except Exception:
            pass


@_profile_operation
def _switch_profile(tool: str, name: str) -> None:
    if not PROFILE_NAME_RE.fullmatch(name) or name.endswith(".meta"):
        raise ValueError("Invalid tool or profile name")
    spec = AUTH_TOOLS[tool]
    src = spec["profiles_dir"] / f"{name}.json"
    if not src.is_file():
        raise FileNotFoundError(f"Profile {name} not found")
    if tool == "kiro":
        _auto_save_kiro_profile()
        saved = json.loads(src.read_text(encoding="utf-8"))
        kv = saved.get("auth_kv")
        if not isinstance(kv, dict) or not kv:
            raise RuntimeError(f"Profil Kiro {name} tidak valid")
        _write_kiro_auth_kv(kv)
        _invalidate_kiro_cache()
        _invalidate_kiro_usage()
        _refresh_paseo_after_auth("kiro")
        return
    if tool == "agy":
        _auto_save_agy_profile()
        _recycle_agy_acp()
        _invalidate_agy_usage()
        AUTH_TOOLS["agy"]["legacy_file"].unlink(missing_ok=True)
    active = spec["active_file"]
    active.parent.mkdir(parents=True, exist_ok=True)
    tmp = active.with_name(f".{active.name}.tmp")
    shutil.copy2(src, tmp)
    os.chmod(tmp, 0o600)
    os.replace(tmp, active)
    if tool == "claude":
        mp = spec["profiles_dir"] / f"{name}.meta.json"
        if mp.is_file() and spec["meta_file"].is_file():
            try:
                cur = json.loads(spec["meta_file"].read_text(encoding="utf-8"))
                saved_meta = json.loads(mp.read_text(encoding="utf-8"))
                if isinstance(cur, dict) and "oauthAccount" in saved_meta:
                    cur["oauthAccount"] = saved_meta["oauthAccount"]
                    spec["meta_file"].write_text(json.dumps(cur, indent=2), encoding="utf-8")
                    os.chmod(spec["meta_file"], 0o600)
            except Exception:
                pass
    _refresh_paseo_after_auth(tool)


@_profile_operation
def _delete_profile(tool: str, name: str) -> None:
    if not PROFILE_NAME_RE.fullmatch(name) or name.endswith(".meta"):
        raise ValueError("Invalid tool or profile name")
    spec = AUTH_TOOLS[tool]
    path = spec["profiles_dir"] / f"{name}.json"
    if tool in {"agy", "kiro"} and path.is_file():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (ValueError, FileNotFoundError):
            data = {}
        if isinstance(data, dict):
            email = data.get("id_token_email") or data.get("email")
            if email:
                _deleted_marker(tool, str(email)).touch(mode=0o600)
    if tool == "claude":
        (spec["profiles_dir"] / f"{name}.meta.json").unlink(missing_ok=True)
    path.unlink(missing_ok=True)


def _logout_tool(tool: str) -> None:
    if tool == "kiro":
        kbin = _kiro_bin()
        if Path(kbin).exists():
            _run([kbin, "logout"], timeout=10.0)
        _invalidate_kiro_cache()
        _invalidate_kiro_usage()
        _refresh_paseo_after_auth("kiro")
        return
    if tool == "aws":
        aws_bin = shutil.which("aws") or "/usr/local/bin/aws"
        env = {k: v for k, v in TOOL_ENV.items() if not k.startswith("AWS_")}
        _run([aws_bin, "logout", "--profile", "default"], timeout=10.0, env=env)
        login_cache = HOME / ".aws" / "login" / "cache"
        if login_cache.is_dir():
            for fp in login_cache.iterdir():
                if fp.is_file():
                    fp.unlink(missing_ok=True)
        _invalidate_aws_cache()
        return
    if tool == "github":
        gh_bin = shutil.which("gh") or "/usr/bin/gh"
        env = {**TOOL_ENV, "GH_PROMPT_DISABLED": "1"}
        _run([gh_bin, "auth", "logout", "-h", "github.com"], timeout=8.0, env=env)
        (HOME / ".config" / "gh" / "hosts.yml").unlink(missing_ok=True)
        _invalidate_gh_cache()
        return
    if tool not in AUTH_TOOLS:
        raise ValueError("Invalid tool")
    if tool == "agy":
        _recycle_agy_acp()
        _invalidate_agy_usage()
        env = {k: v for k, v in TOOL_ENV.items() if k != "DBUS_SESSION_BUS_ADDRESS"}
        _run([str(LOCAL_BIN / "agy"), "logout"], timeout=8.0, env=env)
        AUTH_TOOLS["agy"]["active_file"].unlink(missing_ok=True)
        AUTH_TOOLS["agy"]["legacy_file"].unlink(missing_ok=True)
    elif tool == "claude":
        _run([str(LOCAL_BIN / "claude"), "auth", "logout"], timeout=8.0)
        AUTH_TOOLS["claude"]["active_file"].unlink(missing_ok=True)
    elif tool == "codex":
        _run([str(LOCAL_BIN / "codex"), "logout"], timeout=8.0)
        AUTH_TOOLS["codex"]["active_file"].unlink(missing_ok=True)
    _refresh_paseo_after_auth(tool)


# Each panel section can finish independently of slow network or CLI probes.
_STATUS_READERS = {
    "agy": lambda: _get_agy_status(include_usage=False),
    "claude": _get_claude_status,
    "codex": _get_codex_status,
    "kiro": lambda: _get_kiro_status(include_usage=False),
    "github": _get_github_status,
    "aws": _get_aws_status,
    "system": _get_system_status,
    "router9": _get_9router_summary,
    "providers": _get_paseo_providers,
    "updates": lambda: {"versions": _get_versions(), "installed_versions": _list_installed_versions()},
}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: object) -> None:
        return

    def _check_host(self) -> bool:
        host = (self.headers.get("Host") or "").strip().lower()
        hosts, _ = _allowed_hosts_and_origins()
        if host not in {h.lower() for h in hosts}:
            self._send_json(403, {"error": "forbidden_host"})
            return False
        cf_cfg = _load_cf_access_cfg()
        if cf_cfg and host == str(cf_cfg.get("panel_host") or "").strip().lower():
            jwt_tok = (self.headers.get("Cf-Access-Jwt-Assertion") or "").strip()
            if not jwt_tok:
                raw_cookie = self.headers.get("Cookie") or ""
                for part in raw_cookie.split(";"):
                    k, sep, v = part.strip().partition("=")
                    if sep and k == "CF_Authorization" and v:
                        jwt_tok = v.strip()
                        break
            ok_jwt, reason = _verify_cf_access_jwt(jwt_tok, cf_cfg)
            if not ok_jwt:
                self._send_json(403, {"error": "cf_access_required", "detail": reason})
                return False
        return True

    def _check_csrf(self) -> bool:
        origin = (self.headers.get("Origin") or "").strip().lower()
        _, origins = _allowed_hosts_and_origins()
        if origin and origin not in {o.lower() for o in origins}:
            self._send_json(403, {"error": "forbidden_origin"})
            return False
        tok = (self.headers.get("X-Panel-Token") or "").strip()
        if not hmac.compare_digest(tok, CSRF_TOKEN):
            self._send_json(403, {"error": "invalid_csrf_token"})
            return False
        return True

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length") or "0")
        if length <= 0 or length > 65536:
            return {}
        raw = self.rfile.read(length)
        val = json.loads(raw.decode("utf-8"))
        return val if isinstance(val, dict) else {}

    def _send_json(self, code: int, payload: Any) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, body_str: str) -> None:
        body = body_str.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if not self._check_host():
            return
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/":
            raw = INDEX_PATH.read_text(encoding="utf-8")
            injected = raw.replace("__PANEL_TOKEN__", html.escape(CSRF_TOKEN, quote=True))
            self._send_html(injected)
            return

        if path == "/api/health":
            self._send_json(200, {"ok": True})
            return

        if path == "/favicon.ico":
            self.send_response(204)
            self.send_header("Cache-Control", "public, max-age=86400")
            self.end_headers()
            return

        if path.startswith("/api/status/"):
            reader = _STATUS_READERS.get(path.removeprefix("/api/status/"))
            if not reader:
                self._send_json(404, {"error": "unknown_section"})
                return
            try:
                result = reader()
            except Exception:
                self._send_json(503, {"error": "Pemeriksaan status gagal"})
                return
            self._send_json(200, {"timestamp": _now(), "data": result})
            return

        if path == "/api/status":
            with _JOBS_LOCK:
                jobs = [
                    {k: v for k, v in j.items() if k != "logs"}
                    for j in sorted(_JOBS.values(), key=lambda x: x["created_at"], reverse=True)[:10]
                ]
            with ThreadPoolExecutor(max_workers=6) as pool:
                f_sys = pool.submit(_get_system_status)
                f_ver = pool.submit(_get_versions)
                f_inst = pool.submit(_list_installed_versions)
                f_pp = pool.submit(_get_paseo_providers)
                f_r9 = pool.submit(_get_9router_summary)
                f_auth = pool.submit(_get_auth_status)
                payload = {
                    "timestamp": _now(),
                    "system": f_sys.result(),
                    "versions": f_ver.result(),
                    "installed_versions": f_inst.result(),
                    "paseo_providers": f_pp.result(),
                    "router9": f_r9.result(),
                    "auth": f_auth.result(),
                    "auth_session": _auth_session_snapshot(),
                    "cf_access": _cf_access_public_info(),
                    "jobs": jobs,
                }
            self._send_json(200, payload)
            return

        if path == "/api/service/logs":
            qs = parse_qs(parsed.query)
            unit = qs.get("unit", [""])[0]
            try:
                self._send_json(200, _get_service_logs(unit))
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
            except Exception as exc:
                self._send_json(500, {"error": str(exc)})
            return

        if path == "/api/updates/check":
            qs = parse_qs(parsed.query)
            force = qs.get("force", ["0"])[0] == "1"
            self._send_json(200, _check_latest_versions(force=force))
            return

        if path == "/api/auth/session":
            self._send_json(200, _auth_session_snapshot())
            return

        if path == "/api/auth/aws/status":
            qs = parse_qs(parsed.query)
            force = qs.get("force", ["0"])[0] == "1"
            self._send_json(200, _get_aws_status(force=force))
            return

        if path == "/api/auth/kiro/status":
            qs = parse_qs(parsed.query)
            force = qs.get("force", ["0"])[0] == "1"
            data_k = _get_kiro_status(force=force)
            if force:
                _refresh_paseo_after_auth("kiro")
            self._send_json(200, data_k)
            return

        if path == "/api/auth/kiro/usage":
            qs = parse_qs(parsed.query)
            force = qs.get("force", ["0"])[0] == "1"
            if force:
                _invalidate_kiro_cache()
            st_k = _get_kiro_status(force=force)
            self._send_json(200, {"email": st_k.get("identity"), "usage": st_k.get("usage")})
            return

        if path == "/api/auth/agy/usage":
            qs = parse_qs(parsed.query)
            force = qs.get("force", ["0"])[0] == "1"
            ag_tok = AUTH_TOOLS["agy"]["active_file"]
            email = None
            if ag_tok.is_file():
                try:
                    d = json.loads(ag_tok.read_text(encoding="utf-8"))
                    if d.get("token"):
                        email = d.get("id_token_email")
                except Exception:
                    email = None
            self._send_json(200, {"email": email, "usage": _get_agy_usage(email, force=force)})
            return

        if path == "/api/auth/claude/usage":
            qs = parse_qs(parsed.query)
            force = qs.get("force", ["0"])[0] == "1"
            cl = _get_claude_status()
            self._send_json(200, {"email": cl.get("email"), "usage": _get_claude_usage(cl.get("email"), force=force)})
            return

        if path.startswith("/api/jobs/"):
            jid = path.split("/", 3)[-1]
            with _JOBS_LOCK:
                job = _JOBS.get(jid)
                if not job:
                    self._send_json(404, {"error": "job_not_found"})
                    return
                self._send_json(200, dict(job))
            return

        if path == "/api/jobs":
            with _JOBS_LOCK:
                jobs = [dict(j) for j in sorted(_JOBS.values(), key=lambda x: x["created_at"], reverse=True)[:10]]
            self._send_json(200, {"jobs": jobs})
            return

        self._send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:
        if not self._check_host() or not self._check_csrf():
            return
        path = urlparse(self.path).path
        try:
            data = self._read_json()

            if path == "/api/service/restart":
                unit = str(data.get("unit") or "")
                if unit not in UNIT_SET:
                    self._send_json(400, {"error": "invalid_unit"})
                    return
                jid = _start_job(f"Restart {unit}", lambda _id: _systemctl("restart", unit)[0])
                self._send_json(200, {"job_id": jid})
                return

            if path == "/api/smoke/run":
                self._send_json(200, _run_smoke_tests())
                return

            if path == "/api/paseo/reload":
                rc, out, err = _run([str(LOCAL_BIN / "paseo"), "--host", "127.0.0.1:6767", "reload"], timeout=10.0)
                self._send_json(200 if rc == 0 else 500, {"ok": rc == 0, "output": out or err})
                return

            if path == "/api/meta/audit":
                apply = bool(data.get("apply", True))
                title = "Audit & Matikan Key Meta Mati" if apply else "Audit Key Meta (Dry Run)"
                jid = _start_job(title, lambda j: _job_meta_audit(j, apply))
                self._send_json(200, {"job_id": jid})
                return

            if path == "/api/meta/schedule":
                enabled = bool(data.get("enabled", True))
                self._send_json(200, _set_meta_schedule(enabled))
                return

            if path == "/api/router9/backup":
                bk = _create_9router_backup(prefix="manual")
                self._send_json(200, {"ok": True, "backup": bk, "backups": _list_9router_backups()})
                return

            if path == "/api/router9/restore":
                name = str(data.get("name") or "").strip()
                if not BACKUP_NAME_RE.match(name):
                    self._send_json(400, {"error": "invalid_backup_name"})
                    return
                jid = _start_job(f"Restore 9Router DB ({name})", lambda j: _job_restore_9router_backup(j, name))
                self._send_json(200, {"job_id": jid})
                return

            if path == "/api/router9/oauth-callback":
                raw_url = str(data.get("url") or "")
                res = _forward_9router_oauth_callback(raw_url)
                self._send_json(200, res)
                return

            if path == "/api/updates/run":
                tool = str(data.get("tool") or "")
                if tool not in (*NPM_TOOLS.keys(), "agy", "opencode"):
                    self._send_json(400, {"error": "invalid_tool"})
                    return
                jid = _start_job(f"Update {tool}", lambda j: _job_update_tool(j, tool))
                self._send_json(200, {"job_id": jid})
                return

            if path == "/api/updates/run-all":
                jid = _start_job("Update Semua CLI Tools", _job_update_all)
                self._send_json(200, {"job_id": jid})
                return

            if path == "/api/updates/rollback":
                tool = str(data.get("tool") or "")
                version = str(data.get("version") or "").strip()
                if tool not in (*NPM_TOOLS.keys(), "opencode") or not SEMVER_RE.match(version):
                    self._send_json(400, {"error": "invalid_rollback_target"})
                    return
                jid = _start_job(f"Rollback {tool} -> {version}", lambda j: _job_rollback_tool(j, tool, version))
                self._send_json(200, {"job_id": jid})
                return

            if path == "/api/tailscale/serve":
                ok, logs = _configure_tailscale_serve()
                self._send_json(200 if ok else 500, {"ok": ok, "logs": logs, "tailscale": _get_tailscale_status(force=True)})
                return

            if path == "/api/github/sync-ssh":
                ok, msg = _sync_github_ssh_key()
                self._send_json(200 if ok else 500, {"ok": ok, "message": msg, "github": _get_github_status(force=True)})
                return

            if path == "/api/tailscale/logout":
                ok, msg = _tailscale_logout()
                self._send_json(200 if ok else 500, {"ok": ok, "message": msg, "tailscale": _get_tailscale_status(force=True)})
                return

            if path == "/api/auth/start":
                tool = str(data.get("tool") or "")
                method = str(data.get("method") or "").strip().lower()
                with _AUTH_CONTROL_LOCK:
                    snap = _start_auth_session(tool, method=method)
                self._send_json(200, snap)
                return

            if path == "/api/auth/input":
                text = str(data.get("text") or "")
                if not text.strip():
                    self._send_json(400, {"error": "empty_input"})
                    return
                _send_auth_input(text)
                self._send_json(200, {"ok": True})
                return

            if path == "/api/auth/cancel":
                with _AUTH_CONTROL_LOCK:
                    _stop_auth_session()
                self._send_json(200, {"ok": True})
                return

            if path == "/api/auth/logout":
                tool = str(data.get("tool") or "")
                _logout_tool(tool)
                self._send_json(200, {"ok": True})
                return

            if path == "/api/auth/profile/save":
                _save_profile(str(data.get("tool") or ""), str(data.get("name") or "").strip())
                self._send_json(200, {"ok": True})
                return

            if path == "/api/auth/profile/switch":
                _switch_profile(str(data.get("tool") or ""), str(data.get("name") or "").strip())
                self._send_json(200, {"ok": True})
                return

            if path == "/api/auth/profile/delete":
                _delete_profile(str(data.get("tool") or ""), str(data.get("name") or "").strip())
                self._send_json(200, {"ok": True})
                return

            if path == "/api/auth/agy/autoswitch/config":
                self._send_json(200, {"ok": True, "autoswitch": _update_agy_as_config(data)})
                return

            if path == "/api/auth/agy/autoswitch/run":
                force_rot = bool(data.get("force_rotate", False))
                cur_em, _ = _agy_active_email_and_unified()
                res = _perform_agy_auto_switch(trigger="manual", failed_email=None, force_rotate=force_rot)
                self._send_json(200, {"ok": True, "result": res, "autoswitch": _get_agy_as_public()})
                return

            if path == "/api/auth/agy/autoswitch/clear-cooldown":
                self._send_json(200, {"ok": True, "autoswitch": _clear_agy_as_cooldowns()})
                return

            self._send_json(404, {"error": "not_found"})
        except ValueError as exc:
            self._send_json(400, {"error": str(exc)})
        except FileNotFoundError as exc:
            self._send_json(404, {"error": str(exc)})
        except Exception as exc:
            self._send_json(500, {"error": str(exc)})


def main() -> None:
    threading.Thread(target=_agy_autoswitch_loop, daemon=True, name="agy-autoswitch").start()
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    server.daemon_threads = True
    print(f"Paseo OCI Control Panel listening on http://{HOST}:{PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
