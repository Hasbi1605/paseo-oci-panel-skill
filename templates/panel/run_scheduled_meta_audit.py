#!/usr/bin/env python3
"""Scheduled daily Meta key audit & safe prune runner for systemd timer."""

import json
import os
from pathlib import Path
import subprocess
import sys

BASE = Path("/home/paseo/.local/share/paseo-panel")
REPORT = BASE / "last-meta-audit.json"
ENV = {
    **os.environ,
    "HOME": "/home/paseo",
    "HTTPS_PROXY": "http://127.0.0.1:40001",
    "HTTP_PROXY": "http://127.0.0.1:40001",
    "NO_PROXY": "127.0.0.1,localhost",
}


def systemctl(action: str, unit: str) -> int:
    res = subprocess.run(
        ["sudo", "-n", "/usr/bin/systemctl", action, unit],
        capture_output=True,
        text=True,
        timeout=25,
    )
    if res.returncode != 0:
        print(f"systemctl {action} {unit} failed: {res.stderr.strip()}", file=sys.stderr)
    return res.returncode


def main() -> int:
    r1 = subprocess.run(
        ["/usr/bin/python3", str(BASE / "prune_meta_keys.py")],
        env=ENV,
        timeout=300,
    )
    if r1.returncode != 0:
        return r1.returncode
    rep = json.loads(REPORT.read_text(encoding="utf-8"))
    dead = int(rep.get("dead_count") or 0)
    anomaly = float(rep.get("anomaly_ratio") or 0.0)
    print(f"Scheduled audit done: dead_count={dead}, anomaly_ratio={anomaly:.3f}")
    if dead == 0:
        print("No dead Meta keys to prune.")
        return 0
    if anomaly > 0.30:
        print(f"Aborted auto-prune: anomaly_ratio={anomaly:.3f} > 0.30", file=sys.stderr)
        return 2
    systemctl("stop", "paseo-9router.service")
    systemctl("stop", "paseo-muse-meta.service")
    try:
        r2 = subprocess.run(
            ["/usr/bin/python3", str(BASE / "prune_meta_keys.py"), "--apply-from-report"],
            env=ENV,
            timeout=120,
        )
        return r2.returncode
    finally:
        systemctl("start", "paseo-9router.service")
        systemctl("start", "paseo-muse-meta.service")


if __name__ == "__main__":
    sys.exit(main())
