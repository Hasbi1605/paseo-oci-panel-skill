#!/usr/bin/env python3
"""Audit Meta Model API keys in 9Router SQLite DB and safely disable dead keys."""

from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

DEFAULT_ENDPOINT = "https://api.meta.ai/v1/responses"
DEFAULT_MODEL = "muse-spark-1.3"
DEFAULT_PROVIDER_ID = "openai-compatible-responses-0a245b90-c630-4c0b-b6ee-32cd04041081"
DEFAULT_DB = Path("/home/paseo/.9router/db/data.sqlite")
DEFAULT_REPORT = Path("/home/paseo/.local/share/paseo-panel/last-meta-audit.json")
DEAD_CLASSES = {"dead_billing", "dead_auth"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def fingerprint(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()[:12]


def _response_has_output(payload: Any) -> tuple[bool, int]:
    if not isinstance(payload, dict):
        return False, 0
    out_text = str(payload.get("output_text") or "")
    chars = len(out_text.strip())
    if chars:
        return True, chars
    for item in payload.get("output") or []:
        if not isinstance(item, dict):
            continue
        if item.get("type") in {"function_call", "custom_tool_call"}:
            return True, 0
        if item.get("type") != "message":
            continue
        for part in item.get("content") or []:
            if isinstance(part, dict):
                val = part.get("text") or part.get("refusal")
                if isinstance(val, str) and val.strip():
                    chars += len(val.strip())
    return chars > 0, chars


def _classify_http(status: int) -> str:
    if status == 402:
        return "dead_billing"
    if status in {401, 403}:
        return "dead_auth"
    if status == 429:
        return "rate_limited"
    if status in {408, 409, 425} or 500 <= status <= 599:
        return "upstream_transient"
    if status in {400, 404, 405, 422}:
        return "request_invalid"
    return "http_error"


def _safe_error_fields(raw: bytes) -> dict[str, str]:
    try:
        payload = json.loads(raw)
    except (UnicodeDecodeError, ValueError):
        return {}
    err = payload.get("error") if isinstance(payload, dict) else None
    if not isinstance(err, dict):
        return {}
    out: dict[str, str] = {}
    for k in ("type", "code"):
        v = err.get(k)
        if isinstance(v, (str, int, float, bool)) and v not in ("", None):
            out[f"error_{k}"] = str(v)[:80]
    return out


def probe_key(row_id: str, name: str, secret: str, endpoint: str, model: str, timeout: float) -> dict[str, Any]:
    started = time.monotonic()
    final: dict[str, Any] = {"classification": "network_error"}
    for attempt in (1, 2):
        body = json.dumps({
            "model": model,
            "input": [{"role": "user", "content": "Reply OK."}],
            "reasoning": {"effort": "minimal"},
            "max_output_tokens": 256 if attempt == 1 else 1024,
            "store": False,
            "stream": False,
        }, separators=(",", ":")).encode("utf-8")
        req = Request(
            endpoint,
            data=body,
            method="POST",
            headers={
                "Authorization": f"Bearer {secret}",
                "Content-Type": "application/json",
                "User-Agent": "Paseo-Meta-Key-Audit/1.0",
            },
        )
        try:
            with urlopen(req, timeout=timeout) as resp:
                payload = json.loads(resp.read())
                status = int(getattr(resp, "status", 200) or 200)
            ok, chars = _response_has_output(payload)
            final = {
                "classification": "healthy" if ok else "invalid_response",
                "http_status": status,
                "output_chars": chars,
            }
        except HTTPError as exc:
            raw = exc.read()
            final = {
                "classification": _classify_http(exc.code),
                "http_status": int(exc.code),
                **_safe_error_fields(raw),
            }
        except (URLError, TimeoutError, OSError, ValueError) as exc:
            final = {"classification": "network_error", "error_type": type(exc).__name__}

        if final["classification"] not in {"rate_limited", "upstream_transient", "network_error", "invalid_response"}:
            break
        if attempt == 1:
            time.sleep(1.5)

    return {
        "row_id": row_id,
        "name": name[:64],
        "fingerprint": fingerprint(secret),
        **final,
        "latency_ms": round((time.monotonic() - started) * 1000),
    }


def _atomic_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, raw = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    tmp = Path(raw)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def run_probe(db_path: Path, provider_id: str, endpoint: str, model: str, timeout: float, workers: int) -> dict[str, Any]:
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10)
    rows = conn.execute(
        "SELECT id, COALESCE(name, \"\"), data FROM providerConnections WHERE provider = ? AND isActive = 1 ORDER BY priority ASC, rowid ASC",
        (provider_id,),
    ).fetchall()
    total_all = conn.execute("SELECT count(*) FROM providerConnections WHERE provider = ?", (provider_id,)).fetchone()[0]
    conn.close()

    targets: list[tuple[str, str, str]] = []
    missing = 0
    for row_id, name, raw in rows:
        try:
            d = json.loads(raw)
        except (TypeError, ValueError):
            d = {}
        key = d.get("apiKey") if isinstance(d, dict) else None
        if isinstance(key, str) and key.strip():
            targets.append((str(row_id), str(name), key.strip()))
        else:
            missing += 1

    started = time.monotonic()
    results: list[dict[str, Any]] = [None] * len(targets)  # type: ignore[list-item]
    with ThreadPoolExecutor(max_workers=max(1, min(workers, 24, len(targets) or 1))) as pool:
        futs = {
            pool.submit(probe_key, rid, name, key, endpoint, model, timeout): idx
            for idx, (rid, name, key) in enumerate(targets)
        }
        for fut in as_completed(futs):
            results[futs[fut]] = fut.result()

    counts = dict(sorted(Counter(r["classification"] for r in results).items()))
    dead_ids = [r["row_id"] for r in results if r["classification"] in DEAD_CLASSES]
    anomaly_count = sum(1 for r in results if r["classification"] in {"network_error", "request_invalid"} or r.get("http_status") == 404)
    return {
        "checked_at": _now(),
        "provider_id": provider_id,
        "model": model,
        "total_rows": total_all,
        "active_before": len(rows),
        "probed": len(targets),
        "missing_key_rows": missing,
        "duration_seconds": round(time.monotonic() - started, 2),
        "classifications": counts,
        "dead_ids": dead_ids,
        "dead_count": len(dead_ids),
        "anomaly_ratio": round(anomaly_count / max(1, len(targets)), 4),
        "applied": False,
        "disabled_applied": 0,
        "active_after": len(rows),
        "results": results,
    }


def apply_disable(db_path: Path, provider_id: str, dead_ids: list[str]) -> tuple[int, int]:
    backup_dir = db_path.parent.parent / "backups"
    backup_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    backup = backup_dir / f"data.sqlite.before-meta-prune-{ts}"
    src = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10)
    bconn = sqlite3.connect(str(backup))
    src.backup(bconn)
    bconn.close()
    src.close()
    os.chmod(backup, 0o600)

    conn = sqlite3.connect(str(db_path), timeout=15)
    now_iso = _now()
    changed = 0
    with conn:
        for i in range(0, len(dead_ids), 200):
            chunk = dead_ids[i:i+200]
            ph = ",".join("?" for _ in chunk)
            cur = conn.execute(
                f"UPDATE providerConnections SET isActive = 0, updatedAt = ? WHERE provider = ? AND isActive = 1 AND id IN ({ph})",
                [now_iso, provider_id, *chunk],
            )
            changed += cur.rowcount
    qc = conn.execute("PRAGMA quick_check").fetchone()[0]
    if qc != "ok":
        raise RuntimeError(f"SQLite quick_check failed: {qc}")
    active_after = conn.execute(
        "SELECT count(*) FROM providerConnections WHERE provider = ? AND isActive = 1",
        (provider_id,),
    ).fetchone()[0]
    conn.close()
    return changed, active_after


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", type=Path, default=DEFAULT_DB)
    ap.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    ap.add_argument("--provider-id", default=DEFAULT_PROVIDER_ID)
    ap.add_argument("--endpoint", default=DEFAULT_ENDPOINT)
    ap.add_argument("--model", default=DEFAULT_MODEL)
    ap.add_argument("--timeout", type=float, default=25.0)
    ap.add_argument("--workers", type=int, default=16)
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--apply-from-report", action="store_true")
    args = ap.parse_args()

    if args.apply_from_report:
        report = json.loads(args.report.read_text(encoding="utf-8"))
        if report.get("anomaly_ratio", 1.0) > 0.30:
            print(json.dumps({"error": "aborted_high_anomaly_ratio", "anomaly_ratio": report.get("anomaly_ratio")}))
            return 2
        dead_ids = report.get("dead_ids") or []
        changed, active_after = apply_disable(args.db, args.provider_id, dead_ids)
        report["applied"] = True
        report["disabled_applied"] = changed
        report["active_after"] = active_after
        report["applied_at"] = _now()
        _atomic_json(args.report, report)
        print(json.dumps({k: report[k] for k in ("checked_at", "applied_at", "active_before", "classifications", "dead_count", "disabled_applied", "active_after")}, sort_keys=True))
        return 0

    report = run_probe(args.db, args.provider_id, args.endpoint, args.model, args.timeout, args.workers)
    if args.apply:
        if report["anomaly_ratio"] > 0.30:
            _atomic_json(args.report, report)
            print(json.dumps({"error": "aborted_high_anomaly_ratio", "anomaly_ratio": report["anomaly_ratio"], "classifications": report["classifications"]}))
            return 2
        if report["dead_ids"]:
            changed, active_after = apply_disable(args.db, args.provider_id, report["dead_ids"])
            report["applied"] = True
            report["disabled_applied"] = changed
            report["active_after"] = active_after
            report["applied_at"] = _now()

    _atomic_json(args.report, report)
    print(json.dumps({k: report[k] for k in ("checked_at", "active_before", "probed", "duration_seconds", "classifications", "dead_count", "anomaly_ratio", "applied", "disabled_applied", "active_after")}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
