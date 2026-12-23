#!/usr/bin/env python3
"""Zero-dependency CLI to generate or edit images via 9Router Codex pool (/v1/images/generations)."""

import argparse
import base64
import json
import os
import platform
import sys
import urllib.error
import urllib.request
from pathlib import Path

DEFAULT_MODEL = "cx/gpt-image-2.6-sunburst"
ALLOWED_MIMES = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
}


def resolve_base_url(cli_base_url: str | None) -> str:
    if cli_base_url:
        base = cli_base_url.strip()
    elif os.environ.get("OPENAI_BASE_URL", "").strip():
        base = os.environ["OPENAI_BASE_URL"].strip()
    elif platform.system() == "Darwin":
        base = "http://127.0.0.1:20130/v1"
    else:
        base = "http://127.0.0.1:20128/v1"
    base = base.rstrip("/")
    if not base.endswith("/v1"):
        base += "/v1"
    return base


def resolve_api_key() -> str:
    for var in ("OPENAI_API_KEY", "CODEX_9ROUTER_API_KEY"):
        val = os.environ.get(var, "").strip()
        if val:
            return val
    for candidate in (
        Path.home() / ".codex" / "secrets" / "9router-api-key",
        Path.home() / ".codex-oci-router" / "secrets" / "9router-api-key",
    ):
        if candidate.is_file():
            val = candidate.read_text(encoding="utf-8").strip()
            if val:
                return val
    return ""


def normalize_model(model: str) -> str:
    m = (model or DEFAULT_MODEL).strip()
    if "/" not in m and m.startswith("gpt-image-"):
        if m == "gpt-image-2":
            return "cx/gpt-image-2.6-sunburst"
        return "cx/" + m
    return m


def encode_image_data_url(image_path: str) -> str:
    p = Path(image_path).expanduser().resolve()
    if not p.is_file():
        raise FileNotFoundError(f"Source image not found: {p}")
    mime = ALLOWED_MIMES.get(p.suffix.lower())
    if not mime:
        raise ValueError(f"Unsupported image extension '{p.suffix}' for {p} (use PNG, JPEG, or WebP)")
    b64 = base64.b64encode(p.read_bytes()).decode("ascii")
    return f"data:{mime};base64,{b64}"


def save_output_bytes(out_path: Path, raw: bytes, index: int, total: int) -> Path:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if total > 1:
        target = out_path.with_name(f"{out_path.stem}_{index + 1}{out_path.suffix}")
    else:
        target = out_path
    tmp = target.with_name(f".{target.name}.tmp.{os.getpid()}")
    tmp.write_bytes(raw)
    os.replace(tmp, target)
    return target


def download_bytes(url: str, timeout: int) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "router9-image/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def run_request(args: argparse.Namespace) -> int:
    base_url = resolve_base_url(args.base_url)
    api_key = resolve_api_key()
    if not api_key:
        print("Error: Missing 9Router API key (OPENAI_API_KEY / CODEX_9ROUTER_API_KEY).", file=sys.stderr)
        return 2

    model = normalize_model(args.model)
    payload: dict = {
        "model": model,
        "prompt": args.prompt,
        "n": args.n,
    }
    if args.size:
        payload["size"] = args.size
    if args.quality:
        payload["quality"] = args.quality
    if args.background:
        payload["background"] = args.background
    if args.output_format:
        payload["output_format"] = args.output_format

    if args.cmd == "edit":
        if not args.image:
            print("Error: 'edit' requires at least one --image path.", file=sys.stderr)
            return 2
        payload["images"] = [encode_image_data_url(p) for p in args.image]
    elif args.image:
        payload["images"] = [encode_image_data_url(p) for p in args.image]

    endpoint = f"{base_url}/images/generations"
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "router9-image/1.0",
    }
    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=args.timeout) as resp:
            raw_body = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        err_text = exc.read().decode("utf-8", errors="replace")
        err_text = err_text.replace(api_key, "[REDACTED]")
        print(f"HTTP {exc.code} from {endpoint} (model={model}): {err_text[:600]}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"Request error to {endpoint}: {exc}", file=sys.stderr)
        return 1

    try:
        data = json.loads(raw_body)
    except json.JSONDecodeError:
        print(f"Non-JSON response from {endpoint}: {raw_body[:300]}", file=sys.stderr)
        return 1

    items = data.get("data") or []
    if not items:
        print(f"No image data returned from {endpoint}: {raw_body[:400]}", file=sys.stderr)
        return 1

    out_path = Path(args.out).expanduser()
    saved = []
    for idx, item in enumerate(items):
        if item.get("b64_json"):
            img_bytes = base64.b64decode(item["b64_json"])
        elif item.get("url"):
            img_bytes = download_bytes(item["url"], timeout=args.timeout)
        else:
            print(f"Item {idx} has neither b64_json nor url", file=sys.stderr)
            return 1
        path_written = save_output_bytes(out_path, img_bytes, idx, len(items))
        saved.append({"path": str(path_written), "bytes": len(img_bytes)})

    print(json.dumps({
        "ok": True,
        "model": model,
        "endpoint": endpoint,
        "count": len(saved),
        "outputs": saved,
    }))
    return 0


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--prompt", required=True, help="Text prompt describing the image or edit")
    common.add_argument("--out", required=True, help="Output image file path (e.g. /tmp/out.png)")
    common.add_argument("--model", default=DEFAULT_MODEL, help=f"9Router model (default: {DEFAULT_MODEL})")
    common.add_argument("--size", default="1024x1024", help="Image size (e.g. 1024x1024, 1536x1024, 1024x1536)")
    common.add_argument("--quality", default=None, help="Quality (low, medium, high, auto)")
    common.add_argument("--background", default=None, help="Background (transparent, opaque, auto)")
    common.add_argument("--output-format", default=None, help="Output format (png, webp, jpeg)")
    common.add_argument("--n", type=int, default=1, help="Number of images to generate")
    common.add_argument("--base-url", default=None, help="Override 9Router base URL")
    common.add_argument("--timeout", type=int, default=300, help="HTTP timeout in seconds")

    parser = argparse.ArgumentParser(description="Generate or edit images via 9Router Codex pool")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_gen = sub.add_parser("generate", parents=[common], help="Generate a new image from a text prompt")
    p_gen.add_argument("--image", action="append", default=[], help="Optional reference image path (repeatable)")

    p_edit = sub.add_parser("edit", parents=[common], help="Edit or compose from 1-16 reference images")
    p_edit.add_argument("--image", action="append", required=True, help="Source image path (repeatable)")
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return run_request(args)


if __name__ == "__main__":
    raise SystemExit(main())
