"""CLI entry point for Milestone 6 evaluation harness."""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from descrypt.analysis import AnalysisConfig
from descrypt.evaluation.ablations import run_ablations
from descrypt.evaluation.baselines import run_baselines
from descrypt.evaluation.datasets import (
    compute_config_hash,
    ensure_test_dataset,
    load_dataset,
    load_external_folder,
)
from descrypt.evaluation.mutations import run_mutations
from descrypt.evaluation.report_md import generate_results_markdown
from descrypt.evaluation.runner import run_evaluation, run_external_evaluation
from descrypt.evaluation.sweep import sweep_thresholds_dev
from descrypt.evaluation.taxonomy import build_failure_taxonomy
from descrypt.orchestrator import OrchestratorConfig


def run_all_evaluations(
    dev_dir: Path | str = Path("dataset"),
    test_dir: Path | str = Path("eval/test_dataset"),
    eval_root: Path | str = Path("eval"),
    test_seed: int = 1337,
) -> dict[str, Any]:
    """Execute full DEV + TEST evaluation, baselines, ablations, mutations, sweep & report."""
    eval_path = Path(eval_root)
    orch_cfg = OrchestratorConfig()
    analysis_cfg = AnalysisConfig()

    dev_bundle = load_dataset(dev_dir, name="dev")
    test_bundle = ensure_test_dataset(seed=test_seed, output_dir=test_dir)

    dev_run = run_evaluation(
        dev_bundle, run_name="dev", eval_root=eval_path, orch_cfg=orch_cfg, analysis_cfg=analysis_cfg, ci_seed=42
    )
    test_run = run_evaluation(
        test_bundle, run_name="test", eval_root=eval_path, orch_cfg=orch_cfg, analysis_cfg=analysis_cfg, ci_seed=1337
    )

    baselines = run_baselines(
        test_bundle, full_metrics=test_run["summary"]["metrics"], seed=1337
    )
    ablations = run_ablations(
        dev_bundle, baseline_metrics=dev_run["summary"]["metrics"], seed=42
    )
    mutations = run_mutations(
        test_bundle, baseline_records=test_run["records"], seed=1337
    )
    sweep = sweep_thresholds_dev(
        dev_run["records"],
        output_path=eval_path / "proposed_thresholds.json",
        current_config=analysis_cfg,
    )
    taxonomy = build_failure_taxonomy(
        test_run["records"],
        output_path=eval_path / "failure_taxonomy.json",
    )

    combined = {
        "meta": {
            "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "config_hash": compute_config_hash(orch_cfg, analysis_cfg),
            "dev_seed": dev_bundle.seed,
            "test_seed": test_bundle.seed,
        },
        "dev": dev_run["summary"],
        "test": test_run["summary"],
        "baselines": baselines,
        "ablations": ablations,
        "mutations": mutations,
        "sweep": sweep,
        "taxonomy": taxonomy,
    }

    with (eval_path / "results.json").open("w", encoding="utf-8", newline="\n") as handle:
        json.dump(combined, handle, indent=2)
        handle.write("\n")

    generate_results_markdown(combined, output_path=eval_path / "RESULTS.md")
    return combined


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m descrypt.evaluation.cli",
        description="Run DeScrypt Milestone 6 evaluation suite.",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Run DEV + TEST evaluation, baselines, ablations, mutations, sweep, taxonomy, and report.",
    )
    parser.add_argument(
        "--external-dir",
        type=Path,
        default=None,
        help="Optional unlabeled folder of scripts to evaluate in external mode.",
    )
    parser.add_argument(
        "--test-seed",
        type=int,
        default=1337,
        help="Seed for unseen TEST dataset (default: 1337).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.external_dir is not None:
        ext_bundle = load_external_folder(args.external_dir)
        out = run_external_evaluation(ext_bundle, run_name="external")
        print(json.dumps(out["summary"], indent=2))
        return 0

    if args.all:
        combined = run_all_evaluations(test_seed=args.test_seed)
        t_head = combined["test"]["metrics"]["headline"]
        t_det = combined["test"]["metrics"]["detection_lenient"]
        print(
            f"Evaluation complete! TEST clean_payload={t_head['clean_terminal_payload_rate']['rate']*100:.1f}% "
            f"(n={t_head['clean_terminal_payload_rate']['n']}), "
            f"tool_invoked={t_head['tool_invoked_rate']['rate']*100:.1f}%, "
            f"benign_fpr={t_det['fpr_benign']['rate']*100:.1f}%, "
            f"decoy_fpr={t_det['fpr_benign_decoy']['rate']*100:.1f}%."
        )
        if combined["sweep"]["differs_from_defaults"]:
            print(
                "NOTE: Threshold sweep proposed new values in eval/proposed_thresholds.json "
                "(NOT applied automatically)."
            )
        return 0

    print("Specify --all or --external-dir <path>.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
