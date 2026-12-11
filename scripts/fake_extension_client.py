"""Simulated browser-extension CLI client for testing the Milestone 7 local service."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Any

import httpx

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from descrypt.service.config import ServiceConfig


def _load_token(data_dir: Path | None) -> str:
    cfg = ServiceConfig(data_dir=data_dir) if data_dir else ServiceConfig()
    if not cfg.token_path.exists():
        raise FileNotFoundError(
            f"Bearer token not found at {cfg.token_path}. Start the service first."
        )
    return cfg.token_path.read_text(encoding="utf-8").strip()


def _print_verdict_card(data: dict[str, Any]) -> None:
    print("=" * 68)
    print(f"  DeScrypt Verdict Card | Item ID: {data['item_id']}")
    print("=" * 68)
    print(f"  Verdict     : {data['verdict']} (Risk {data['score']}/100)")
    print(f"  Headline    : {data['headline']}")
    print(f"  What to do  : {data['what_to_do']}")
    print(f"  Stop reason : {data['stop_reason']}")
    triage = data.get("triage", {})
    if triage.get("flags"):
        print(f"  Triage flags: {', '.join(triage['flags'])}")
    print("-" * 68)
    print("  Reasons:")
    for idx, r in enumerate(data.get("reasons", []), start=1):
        print(f"    {idx}. {r['text']}")
    if data.get("techniques"):
        tech_list = ", ".join(
            f"{t['technique_id']} ({t['name']})" for t in data["techniques"]
        )
        print(f"  ATT&CK      : {tech_list}")
    if data.get("indicators"):
        print("  Indicators (defanged):")
        for ind in data["indicators"][:8]:
            print(f"    - [{ind['type']}] {ind['defanged']} (layer {ind['source_layer']})")
    print("=" * 68)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Fake browser extension CLI client for DeScrypt local service."
    )
    parser.add_argument("--base-url", default="http://127.0.0.1:8765")
    parser.add_argument("--data-dir", type=Path, default=None)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan", help="Upload a file to /v1/scan")
    p_scan.add_argument("file", type=Path)
    p_scan.add_argument("--source-url", default="http://example.com/download")

    p_rel = sub.add_parser("release", help="Release an item from quarantine")
    p_rel.add_argument("item_id")
    p_rel.add_argument("--confirm", action="store_true")
    p_rel.add_argument("--confirm-phrase", default="")
    p_rel.add_argument("--out", type=Path, default=None)

    p_del = sub.add_parser("delete", help="Securely delete a quarantined item")
    p_del.add_argument("item_id")

    sub.add_parser("items", help="List quarantined items")
    sub.add_parser("audit", help="Show recent audit entries")

    args = parser.parse_args(argv)
    token = _load_token(args.data_dir)
    headers = {"Authorization": f"Bearer {token}"}

    with httpx.Client(base_url=args.base_url, timeout=30.0) as client:
        if args.cmd == "scan":
            raw = args.file.read_bytes()
            res = client.post(
                "/v1/scan",
                headers=headers,
                files={"file": (args.file.name, raw, "application/octet-stream")},
                data={
                    "original_filename": args.file.name,
                    "source_url": args.source_url,
                },
            )
            if res.status_code != 200:
                print(f"Scan failed ({res.status_code}): {res.text}")
                return 1
            _print_verdict_card(res.json())
            return 0

        if args.cmd == "release":
            res = client.post(
                f"/v1/items/{args.item_id}/release",
                headers=headers,
                json={"confirm": args.confirm, "confirm_phrase": args.confirm_phrase},
            )
            if res.status_code != 200:
                print(f"Release refused ({res.status_code}): {res.json().get('detail')}")
                return 1
            if args.out is not None:
                args.out.write_bytes(res.content)
                print(f"Released {len(res.content)} bytes to {args.out}")
            else:
                print(f"Released {len(res.content)} bytes (not written; pass --out to save).")
            return 0

        if args.cmd == "delete":
            res = client.delete(f"/v1/items/{args.item_id}", headers=headers)
            print(res.status_code, res.json())
            return 0 if res.status_code == 200 else 1

        if args.cmd == "items":
            res = client.get("/v1/items", headers=headers)
            print(res.status_code, res.json())
            return 0 if res.status_code == 200 else 1

        if args.cmd == "audit":
            res = client.get("/v1/audit", headers=headers)
            for row in res.json().get("entries", []):
                print(f"[{row['timestamp']}] {row['action']} {row.get('item_id') or '-'} | {row['detail']}")
            return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
