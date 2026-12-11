"""Evaluation runner invoking public unpack() and analyze() APIs defensively."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from descrypt.analysis import AnalysisConfig, analyze
from descrypt.decoders.base import bytes_to_text_safe
from descrypt.evaluation.datasets import DatasetBundle, compute_config_hash
from descrypt.evaluation.metrics import compute_all_metrics
from descrypt.orchestrator import OrchestratorConfig, StopReason, compare_chain, unpack


def _normalize_ws(text: str) -> str:
    return " ".join(text.strip().split())


def evaluate_sample(
    entry: dict[str, Any],
    bundle: DatasetBundle,
    orch_cfg: OrchestratorConfig,
    analysis_cfg: AnalysisConfig,
) -> dict[str, Any]:
    """Run unpack() and analyze() on a single sample safely, returning a JSON record."""
    sample_id = entry["sample_id"]
    file_path = bundle.root_dir / entry["file_path"]
    truth_layers = [l["name"] for l in entry.get("layer_chain", [])]
    planted = entry.get("planted_indicators", [])

    try:
        raw_bytes = file_path.read_bytes()
        unpack_res = unpack(raw_bytes, config=orch_cfg)
        report = analyze(raw_bytes, config=analysis_cfg)

        discovered_names = unpack_res.chain.chain_names()
        cmp = compare_chain(discovered_names, entry.get("layer_chain", []))

        final_text = bytes_to_text_safe(unpack_res.final_bytes)
        orig_id = entry.get("original_payload_id", "")
        orig_text = bundle.payload_texts.get(orig_id, "")
        clean_terminal = (
            unpack_res.stop_reason == StopReason.TERMINAL_PAYLOAD
            and bool(orig_text)
            and _normalize_ws(final_text) == _normalize_ws(orig_text)
        )
        partial_credit = cmp["category"] in {"exact", "equivalent"}

        extracted_lower = " ".join(ind.value.lower() for ind in report.indicators)
        final_lower = final_text.lower()
        found_cnt = 0
        for p_item in planted:
            p_low = p_item.lower()
            if p_low in extracted_lower or (
                ("." not in p_low and "/" not in p_low) and p_low in final_lower
            ):
                found_cnt += 1

        return {
            "sample_id": sample_id,
            "file_path": entry["file_path"],
            "label": entry.get("label", "unknown"),
            "language": entry.get("language", "unknown"),
            "difficulty": entry.get("difficulty", "none"),
            "cross_language": bool(entry.get("cross_language", False)),
            "truth_layer_types": truth_layers,
            "truth_chain_outer_to_inner": cmp["truth_normalized"],
            "discovered_chain": discovered_names,
            "chain_category": cmp["category"],
            "edit_distance": cmp["edit_distance"],
            "stop_reason": unpack_res.stop_reason.value,
            "success": bool(unpack_res.success),
            "tool_invoked": unpack_res.layers_peeled >= 1,
            "clean_terminal_payload": clean_terminal,
            "partial_credit_payload": partial_credit,
            "layers_peeled": unpack_res.layers_peeled,
            "verdict": report.verdict.value,
            "score": report.score,
            "final_readability": unpack_res.final_readability,
            "elapsed_ms": round(float(unpack_res.total_elapsed_ms), 3),
            "bytes_processed": int(unpack_res.bytes_processed),
            "indicators_found": [ind.defanged for ind in report.indicators],
            "planted_indicators": list(planted),
            "planted_found_count": found_cnt,
            "planted_total_count": len(planted),
            "error": None,
        }
    except Exception as exc:  # Defensive isolation: never abort run on a bad sample
        return {
            "sample_id": sample_id,
            "file_path": entry.get("file_path", ""),
            "label": entry.get("label", "unknown"),
            "language": entry.get("language", "unknown"),
            "difficulty": entry.get("difficulty", "none"),
            "cross_language": bool(entry.get("cross_language", False)),
            "truth_layer_types": truth_layers,
            "truth_chain_outer_to_inner": [],
            "discovered_chain": [],
            "chain_category": "wrong",
            "edit_distance": len(truth_layers),
            "stop_reason": "ERROR",
            "success": False,
            "tool_invoked": False,
            "clean_terminal_payload": False,
            "partial_credit_payload": False,
            "layers_peeled": 0,
            "verdict": "COULD_NOT_SCAN",
            "score": 0,
            "final_readability": 0.0,
            "elapsed_ms": 0.0,
            "bytes_processed": 0,
            "indicators_found": [],
            "planted_indicators": list(planted),
            "planted_found_count": 0,
            "planted_total_count": len(planted),
            "error": str(exc),
        }


def run_evaluation(
    bundle: DatasetBundle,
    run_name: str,
    eval_root: Path | str = Path("eval"),
    orch_cfg: OrchestratorConfig | None = None,
    analysis_cfg: AnalysisConfig | None = None,
    ci_seed: int = 42,
) -> dict[str, Any]:
    """Run evaluation over a labeled DatasetBundle and persist records.jsonl + results.json."""
    o_cfg = orch_cfg or OrchestratorConfig()
    a_cfg = analysis_cfg or AnalysisConfig()
    cfg_hash = compute_config_hash(o_cfg, a_cfg)

    records = [
        evaluate_sample(entry, bundle, o_cfg, a_cfg) for entry in bundle.samples
    ]
    metrics = compute_all_metrics(
        records, seed=ci_seed, suspicious_threshold=a_cfg.safe_max_score + 1
    )

    summary = {
        "run_name": run_name,
        "dataset_name": bundle.name,
        "dataset_seed": bundle.seed,
        "config_hash": cfg_hash,
        "labeled": True,
        "metrics": metrics,
    }

    run_dir = Path(eval_root) / run_name
    run_dir.mkdir(parents=True, exist_ok=True)
    records_path = run_dir / "records.jsonl"
    with records_path.open("w", encoding="utf-8", newline="\n") as handle:
        for rec in records:
            handle.write(json.dumps(rec) + "\n")

    results_path = run_dir / "results.json"
    with results_path.open("w", encoding="utf-8", newline="\n") as handle:
        json.dump(summary, handle, indent=2)
        handle.write("\n")

    return {"summary": summary, "records": records}


def run_external_evaluation(
    bundle: DatasetBundle,
    run_name: str = "external",
    eval_root: Path | str = Path("eval"),
    orch_cfg: OrchestratorConfig | None = None,
    analysis_cfg: AnalysisConfig | None = None,
) -> dict[str, Any]:
    """Evaluate an unlabeled external folder reporting only unlabeled distributions."""
    o_cfg = orch_cfg or OrchestratorConfig()
    a_cfg = analysis_cfg or AnalysisConfig()
    records = [evaluate_sample(entry, bundle, o_cfg, a_cfg) for entry in bundle.samples]

    n = len(records)
    invoked = sum(1 for r in records if r["tool_invoked"])
    stop_dist: dict[str, int] = {}
    verdict_dist: dict[str, int] = {}
    for r in records:
        stop_dist[r["stop_reason"]] = stop_dist.get(r["stop_reason"], 0) + 1
        verdict_dist[r["verdict"]] = verdict_dist.get(r["verdict"], 0) + 1

    summary = {
        "run_name": run_name,
        "dataset_name": bundle.name,
        "dataset_seed": None,
        "config_hash": compute_config_hash(o_cfg, a_cfg),
        "labeled": False,
        "note": "Unlabeled external folder: accuracy/FPR cannot be computed without ground-truth labels.",
        "total_files": n,
        "tool_invoked_rate": round(invoked / n, 4) if n else 0.0,
        "stop_reason_distribution": stop_dist,
        "verdict_distribution": verdict_dist,
    }

    run_dir = Path(eval_root) / run_name
    run_dir.mkdir(parents=True, exist_ok=True)
    with (run_dir / "records.jsonl").open("w", encoding="utf-8", newline="\n") as handle:
        for rec in records:
            handle.write(json.dumps(rec) + "\n")
    with (run_dir / "results.json").open("w", encoding="utf-8", newline="\n") as handle:
        json.dump(summary, handle, indent=2)
        handle.write("\n")

    return {"summary": summary, "records": records}
