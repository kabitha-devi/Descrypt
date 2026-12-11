"""Unit tests for Milestone 6 bootstrap CIs and evaluation metrics."""

from __future__ import annotations

from descrypt.evaluation.metrics import bootstrap_ci, compute_all_metrics


def test_bootstrap_ci_brackets_point_estimate_and_flags_small_samples() -> None:
    empty = bootstrap_ci([])
    assert empty["rate"] == 0.0
    assert empty["n"] == 0
    assert empty["low_sample_size"] is True

    small = bootstrap_ci([1, 1, 0, 1, 0], seed=42)
    assert small["rate"] == 0.6
    assert small["n"] == 5
    assert small["low_sample_size"] is True
    assert small["ci_low"] <= small["rate"] <= small["ci_high"]

    large = bootstrap_ci([1] * 24 + [0] * 6, seed=42)
    assert large["rate"] == 0.8
    assert large["n"] == 30
    assert large["low_sample_size"] is False
    assert large["ci_low"] <= large["rate"] <= large["ci_high"]


def test_compute_all_metrics_hand_computed_and_zero_division_safe() -> None:
    records = [
        {
            "sample_id": "m1",
            "label": "malicious_like",
            "language": "javascript",
            "difficulty": "easy",
            "cross_language": False,
            "truth_layer_types": ["base64"],
            "chain_category": "exact",
            "stop_reason": "TERMINAL_PAYLOAD",
            "tool_invoked": True,
            "clean_terminal_payload": True,
            "partial_credit_payload": True,
            "layers_peeled": 1,
            "verdict": "FLAGGED",
            "score": 60,
            "elapsed_ms": 10.0,
            "bytes_processed": 100,
            "planted_found_count": 2,
            "planted_total_count": 2,
        },
        {
            "sample_id": "m2",
            "label": "malicious_like",
            "language": "powershell",
            "difficulty": "medium",
            "cross_language": True,
            "truth_layer_types": ["hex", "base64"],
            "chain_category": "wrong",
            "stop_reason": "NO_APPLICABLE_DECODER",
            "tool_invoked": True,
            "clean_terminal_payload": False,
            "partial_credit_payload": False,
            "layers_peeled": 1,
            "verdict": "SAFE",
            "score": 14,
            "elapsed_ms": 20.0,
            "bytes_processed": 200,
            "planted_found_count": 1,
            "planted_total_count": 2,
        },
        {
            "sample_id": "b1",
            "label": "benign",
            "language": "javascript",
            "difficulty": "none",
            "cross_language": False,
            "truth_layer_types": [],
            "chain_category": "exact",
            "stop_reason": "NO_APPLICABLE_DECODER",
            "tool_invoked": False,
            "clean_terminal_payload": False,
            "partial_credit_payload": False,
            "layers_peeled": 0,
            "verdict": "SAFE",
            "score": 0,
            "elapsed_ms": 5.0,
            "bytes_processed": 0,
            "planted_found_count": 0,
            "planted_total_count": 0,
        },
    ]

    m = compute_all_metrics(records, seed=42)
    assert m["headline"]["tool_invoked_rate"]["rate"] == 1.0
    assert m["headline"]["clean_terminal_payload_rate"]["rate"] == 0.5
    assert m["detection_lenient"]["tpr_recall"]["rate"] == 0.5
    assert m["detection_lenient"]["fpr_benign"]["rate"] == 0.0
    assert m["detection_lenient"]["fpr_benign_decoy"]["n"] == 0
    assert m["indicator_recall"]["found"] == 3
    assert m["indicator_recall"]["total"] == 4
    assert m["decoupling"]["low_score_count"] == 1
    assert m["decoupling"]["unpacked_despite_low_score"]["rate"] == 1.0
