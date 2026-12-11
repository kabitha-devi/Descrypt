"""Config-only ablation study over Milestone 4/5 settings."""

from __future__ import annotations

from typing import Any

from descrypt.analysis import AnalysisConfig
from descrypt.evaluation.datasets import DatasetBundle
from descrypt.evaluation.runner import evaluate_sample
from descrypt.evaluation.metrics import compute_all_metrics
from descrypt.orchestrator import OrchestratorConfig


def _run_variant(
    bundle: DatasetBundle,
    orch_cfg: OrchestratorConfig,
    analysis_cfg: AnalysisConfig,
    seed: int = 42,
) -> dict[str, Any]:
    records = [
        evaluate_sample(entry, bundle, orch_cfg, analysis_cfg)
        for entry in bundle.samples
    ]
    return compute_all_metrics(
        records, seed=seed, suspicious_threshold=analysis_cfg.safe_max_score + 1
    )


def run_ablations(
    bundle: DatasetBundle,
    baseline_metrics: dict[str, Any] | None = None,
    seed: int = 42,
) -> list[dict[str, Any]]:
    """Evaluate config-only ablations and report non-config items as needs engine hook."""
    full_m = baseline_metrics or _run_variant(
        bundle, OrchestratorConfig(), AnalysisConfig(), seed=seed
    )

    base_clean = full_m["headline"]["clean_terminal_payload_rate"]["rate"]
    base_invoked = full_m["headline"]["tool_invoked_rate"]["rate"]
    base_tpr = full_m["detection_lenient"]["tpr_recall"]["rate"]
    base_decoy_fpr = full_m["detection_lenient"]["fpr_benign_decoy"]["rate"]

    variants: list[tuple[str, OrchestratorConfig, AnalysisConfig]] = [
        (
            "no_beam_search (beam_width=1)",
            OrchestratorConfig(beam_width=1),
            AnalysisConfig(),
        ),
        (
            "shallow_depth_limit (max_depth=3)",
            OrchestratorConfig(max_depth=3),
            AnalysisConfig(),
        ),
        (
            "tiny_time_budget (max_time_sec=0.02)",
            OrchestratorConfig(max_time_sec=0.02),
            AnalysisConfig(),
        ),
        (
            "decoy_mitigation_off (decoy_max_score=100)",
            OrchestratorConfig(),
            AnalysisConfig(decoy_max_score=100),
        ),
        (
            "lab_mode_off (reserved indicators=0 pts)",
            OrchestratorConfig(),
            AnalysisConfig(lab_mode=False),
        ),
    ]

    results: list[dict[str, Any]] = [
        {
            "ablation": "full_config (baseline)",
            "status": "measured",
            "clean_terminal_payload_rate": base_clean,
            "delta_clean_payload": 0.0,
            "tool_invoked_rate": base_invoked,
            "delta_tool_invoked": 0.0,
            "detection_tpr": base_tpr,
            "delta_tpr": 0.0,
            "fpr_benign_decoy": base_decoy_fpr,
            "delta_fpr_decoy": 0.0,
        }
    ]

    for name, o_cfg, a_cfg in variants:
        m = _run_variant(bundle, o_cfg, a_cfg, seed=seed)
        c_rate = m["headline"]["clean_terminal_payload_rate"]["rate"]
        i_rate = m["headline"]["tool_invoked_rate"]["rate"]
        tpr = m["detection_lenient"]["tpr_recall"]["rate"]
        dec_fpr = m["detection_lenient"]["fpr_benign_decoy"]["rate"]
        results.append(
            {
                "ablation": name,
                "status": "measured",
                "clean_terminal_payload_rate": c_rate,
                "delta_clean_payload": round(c_rate - base_clean, 4),
                "tool_invoked_rate": i_rate,
                "delta_tool_invoked": round(i_rate - base_invoked, 4),
                "detection_tpr": tpr,
                "delta_tpr": round(tpr - base_tpr, 4),
                "fpr_benign_decoy": dec_fpr,
                "delta_fpr_decoy": round(dec_fpr - base_decoy_fpr, 4),
            }
        )

    # Non-config-only ablations documented honestly without modifying engine code
    for hook_name in (
        "no_loop_protection",
        "readability_gain_penalty_off",
        "no_re_detection_per_layer",
    ):
        results.append(
            {
                "ablation": hook_name,
                "status": "needs engine hook",
                "clean_terminal_payload_rate": None,
                "delta_clean_payload": None,
                "tool_invoked_rate": None,
                "delta_tool_invoked": None,
                "detection_tpr": None,
                "delta_tpr": None,
                "fpr_benign_decoy": None,
                "delta_fpr_decoy": None,
            }
        )

    return results
