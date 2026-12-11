"""Bootstrap confidence intervals and Milestone 6 evaluation metrics."""

from __future__ import annotations

import math
import random
from collections import Counter, defaultdict
from typing import Any


def bootstrap_ci(
    values: list[int | float],
    n_resamples: int = 1000,
    seed: int = 42,
) -> dict[str, Any]:
    """Compute point rate/mean and 95% bootstrap confidence interval."""
    n = len(values)
    if n == 0:
        return {
            "rate": 0.0,
            "ci_low": 0.0,
            "ci_high": 0.0,
            "n": 0,
            "low_sample_size": True,
        }

    point = sum(values) / n
    if n == 1:
        return {
            "rate": round(point, 4),
            "ci_low": round(point, 4),
            "ci_high": round(point, 4),
            "n": 1,
            "low_sample_size": True,
        }

    rng = random.Random(seed)
    means: list[float] = []
    for _ in range(n_resamples):
        sample_sum = sum(values[rng.randrange(n)] for _ in range(n))
        means.append(sample_sum / n)
    means.sort()
    low_idx = max(0, int(0.025 * n_resamples))
    high_idx = min(n_resamples - 1, int(0.975 * n_resamples))

    return {
        "rate": round(point, 4),
        "ci_low": round(means[low_idx], 4),
        "ci_high": round(means[high_idx], 4),
        "n": n,
        "low_sample_size": n < 20,
    }


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 2)
    pos = (len(sorted_vals) - 1) * pct
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return round(sorted_vals[lo], 2)
    frac = pos - lo
    return round(sorted_vals[lo] * (1 - frac) + sorted_vals[hi] * frac, 2)


def _compute_detection_stats(
    records: list[dict[str, Any]],
    positive_verdicts: set[str],
    seed: int,
) -> dict[str, Any]:
    mal = [r for r in records if r["label"] == "malicious_like"]
    ben = [r for r in records if r["label"] == "benign"]
    dec = [r for r in records if r["label"] == "benign_decoy"]

    tp_vals = [1 if r["verdict"] in positive_verdicts else 0 for r in mal]
    fp_ben_vals = [1 if r["verdict"] in positive_verdicts else 0 for r in ben]
    fp_dec_vals = [1 if r["verdict"] in positive_verdicts else 0 for r in dec]

    tp = sum(tp_vals)
    fp = sum(fp_ben_vals) + sum(fp_dec_vals)
    fn = len(mal) - tp

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

    return {
        "tpr_recall": bootstrap_ci(tp_vals, seed=seed),
        "fpr_benign": bootstrap_ci(fp_ben_vals, seed=seed),
        "fpr_benign_decoy": bootstrap_ci(fp_dec_vals, seed=seed),
        "precision": round(precision, 4),
        "f1": round(f1, 4),
        "counts": {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "tn": (len(ben) + len(dec)) - fp,
        },
    }


def _group_unpack_rates(
    mal_records: list[dict[str, Any]],
    seed: int,
) -> dict[str, Any]:
    return {
        "tool_invoked_rate": bootstrap_ci(
            [1 if r["tool_invoked"] else 0 for r in mal_records], seed=seed
        ),
        "clean_terminal_payload_rate": bootstrap_ci(
            [1 if r["clean_terminal_payload"] else 0 for r in mal_records], seed=seed
        ),
        "partial_credit_rate": bootstrap_ci(
            [1 if r["partial_credit_payload"] else 0 for r in mal_records], seed=seed
        ),
        "exact_chain_match_rate": bootstrap_ci(
            [1 if r["chain_category"] == "exact" else 0 for r in mal_records], seed=seed
        ),
        "exact_or_equiv_chain_rate": bootstrap_ci(
            [1 if r["chain_category"] in {"exact", "equivalent"} else 0 for r in mal_records],
            seed=seed,
        ),
    }


def compute_all_metrics(
    records: list[dict[str, Any]],
    seed: int = 42,
    suspicious_threshold: int = 25,
) -> dict[str, Any]:
    """Compute headline metrics, CIs, breakdowns, indicator recall, efficiency, and decoupling."""
    mal = [r for r in records if r["label"] == "malicious_like"]
    n_mal = len(mal)

    chain_cats = Counter(r["chain_category"] for r in mal)
    stop_reasons = Counter(r["stop_reason"] for r in records)
    verdicts_by_label: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for r in records:
        verdicts_by_label[r["label"]][r["verdict"]] += 1

    # Breakdowns
    by_language = {
        lang: _group_unpack_rates([r for r in mal if r["language"] == lang], seed=seed)
        for lang in ("javascript", "powershell")
    }
    by_difficulty = {
        tier: _group_unpack_rates([r for r in mal if r["difficulty"] == tier], seed=seed)
        for tier in ("easy", "medium", "hard")
    }
    by_cross_language = {
        "cross_language": _group_unpack_rates([r for r in mal if r["cross_language"]], seed=seed),
        "single_language": _group_unpack_rates([r for r in mal if not r["cross_language"]], seed=seed),
    }

    layer_groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in mal:
        for ltype in set(r["truth_layer_types"]):
            if ltype != "junk_code":
                layer_groups[ltype].append(r)
    by_layer_type = {
        ltype: _group_unpack_rates(group, seed=seed)
        for ltype, group in sorted(layer_groups.items())
    }

    # Indicator recall (overall and per tier)
    total_found = sum(r["planted_found_count"] for r in mal)
    total_planted = sum(r["planted_total_count"] for r in mal)
    ind_flags_all: list[int] = []
    ind_recall_by_tier: dict[str, Any] = {}
    for tier in ("easy", "medium", "hard"):
        tier_rows = [r for r in mal if r["difficulty"] == tier]
        tier_flags: list[int] = []
        for r in tier_rows:
            f_cnt = r["planted_found_count"]
            t_cnt = r["planted_total_count"]
            tier_flags.extend([1] * f_cnt + [0] * max(0, t_cnt - f_cnt))
        ind_flags_all.extend(tier_flags)
        ind_recall_by_tier[tier] = bootstrap_ci(tier_flags, seed=seed)

    # Efficiency
    times = sorted(float(r["elapsed_ms"]) for r in records)
    avg_layers = (
        round(sum(r["layers_peeled"] for r in records) / len(records), 3)
        if records
        else 0.0
    )
    total_bytes = sum(int(r.get("bytes_processed", 0)) for r in records)

    # Decoupling metric: low risk score (< suspicious_threshold) yet >= 1 layer unpacked
    low_score_mal = [r for r in mal if r["score"] < suspicious_threshold]
    decoupled_flags = [1 if r["layers_peeled"] >= 1 else 0 for r in low_score_mal]

    return {
        "sample_counts": {
            "total": len(records),
            "malicious_like": n_mal,
            "benign": sum(1 for r in records if r["label"] == "benign"),
            "benign_decoy": sum(1 for r in records if r["label"] == "benign_decoy"),
        },
        "headline": _group_unpack_rates(mal, seed=seed),
        "chain_category_breakdown": {
            cat: chain_cats.get(cat, 0)
            for cat in ("exact", "equivalent", "partial", "wrong")
        },
        "detection_lenient": _compute_detection_stats(
            records, {"FLAGGED", "SUSPICIOUS"}, seed=seed
        ),
        "detection_strict_flagged": _compute_detection_stats(
            records, {"FLAGGED"}, seed=seed
        ),
        "verdicts_by_label": {k: dict(v) for k, v in verdicts_by_label.items()},
        "stop_reasons": dict(stop_reasons),
        "by_language": by_language,
        "by_difficulty": by_difficulty,
        "by_cross_language": by_cross_language,
        "by_layer_type": by_layer_type,
        "indicator_recall": {
            "overall": bootstrap_ci(ind_flags_all, seed=seed),
            "found": total_found,
            "total": total_planted,
            "by_difficulty": ind_recall_by_tier,
        },
        "efficiency": {
            "median_ms": _percentile(times, 0.50),
            "p95_ms": _percentile(times, 0.95),
            "avg_layers_peeled": avg_layers,
            "total_bytes_processed": total_bytes,
        },
        "decoupling": {
            "low_score_count": len(low_score_mal),
            "unpacked_despite_low_score": bootstrap_ci(decoupled_flags, seed=seed),
            "explanation": (
                "Fraction of malicious_like samples that scored below the SUSPICIOUS threshold "
                "(<25, e.g., harmless single-layer demos) yet still had at least 1 encoding layer peeled."
            ),
        },
    }
