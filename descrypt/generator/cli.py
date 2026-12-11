"""Command-line entry point for the DeScrypt Milestone 2 dataset generator."""

from __future__ import annotations

import argparse
from pathlib import Path

from descrypt.generator.builder import build_dataset


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m descrypt.generator.cli",
        description="Generate a deterministic, harmless obfuscated script dataset for DeScrypt.",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Deterministic random seed (default: 42).",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("dataset"),
        help="Target directory for generated scripts and ground_truth.json (default: dataset).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    manifest = build_dataset(seed=args.seed, output_dir=args.output_dir)
    counts = manifest["meta"]["counts"]
    print(
        f"Generated {counts['total']} samples in '{args.output_dir}' "
        f"(seed={args.seed}, malicious_like={counts['by_label'].get('malicious_like', 0)}, "
        f"benign={counts['by_label'].get('benign', 0)}, "
        f"benign_decoy={counts['by_label'].get('benign_decoy', 0)}, "
        f"cross_language={counts['cross_language']})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
