"""Threshold sweep on DEV set only (proposes thresholds without modifying engine)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from descrypt.analysis import AnalysisConfig


def sweep_thresholds_dev(
    dev_records: list[dict[str, Any]],
    output_path: Path | str = Path("eval/proposed_thresholds.json"),
    current_config: AnalysisConfig | None = None,
) -> dict[str, Any]:
    """Sweep FLAGGED and SUSPICIOUS thresholds on DEV scores and write proposal JSON."""
    cfg = current_config or AnalysisConfig()
    mal = [r for r in dev_records if r["label"] == "malicious_like"]
    ben = [r for r in dev_records if r["label"] == "benign"]
    dec = [r for r in dev_records if r["label"] == "benign_decoy"]
    neg = ben + dec

    # 1. Precision-recall curve sweeping single cutoff from 5..95
    pr_curve: list[dict[str, Any]] = []
    for cutoff in range(5, 100, 5):
        tp = sum(1 for r in mal if r["score"] >= cutoff)
        fp = sum(1 for r in neg if r["score"] >= cutoff)
        fp_ben = sum(1 for r in ben if r["score"] >= cutoff)
        fp_dec = sum(1 for r in dec if r["score"] >= cutoff)
        prec = tp / (tp + fp) if (tp + fp) > 0 else 1.0
        rec = tp / len(mal) if mal else 0.0
        fpr = fp / len(neg) if neg else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
        pr_curve.append(
            {
                "threshold": cutoff,
                "precision": round(prec, 4),
                "recall": round(rec, 4),
                "fpr": round(fpr, 4),
                "fpr_benign": round(fp_ben / max(len(ben), 1), 4),
                "fpr_decoy": round(fp_dec / max(len(dec), 1), 4),
                "f1": round(f1, 4),
            }
        )

    # 2. Recommend suspicious threshold (safe_max_score + 1) & flagged threshold
    # Pick lowest cutoff with 0% benign/decoy false positives for SUSPICIOUS,
    # and highest F1 among zero-FPR-benign candidates for FLAGGED.
    zero_fp_points = [pt for pt in pr_curve if pt["fpr"] == 0.0]
    best_susp_point = (
        max(zero_fp_points, key=lambda pt: (pt["recall"], -pt["threshold"]))
        if zero_fp_points
        else max(pr_curve, key=lambda pt: pt["f1"])
    )
    proposed_safe_max = max(0, best_susp_point["threshold"] - 1)
    # Keep FLAGGED stricter (or equal if high-recall zero-FPR)
    proposed_suspicious_max = max(proposed_safe_max + 20, cfg.suspicious_max_score)

    differs = (
        proposed_safe_max != cfg.safe_max_score
        or proposed_suspicious_max != cfg.suspicious_max_score
    )

    proposal = {
        "evaluated_on": "dev (seed=42)",
        "current_defaults": {
            "safe_max_score": cfg.safe_max_score,
            "suspicious_max_score": cfg.suspicious_max_score,
        },
        "proposed": {
            "safe_max_score": proposed_safe_max,
            "suspicious_max_score": proposed_suspicious_max,
        },
        "differs_from_defaults": differs,
        "applied": False,
        "justification": (
            f"Threshold >= {best_susp_point['threshold']} achieves "
            f"{best_susp_point['recall']*100:.1f}% DEV recall with 0.0% benign & decoy FPR "
            f"(precision {best_susp_point['precision']*100:.1f}%). "
            "Not auto-applied; awaiting user approval."
        ),
        "pr_curve": pr_curve,
    }

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(proposal, indent=2) + "\n", encoding="utf-8")
    return proposal
