"""Markdown results report generator (eval/RESULTS.md) for Milestone 6."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _fmt_ci(ci: dict[str, Any]) -> str:
    rate = ci["rate"] * 100.0
    lo = ci["ci_low"] * 100.0
    hi = ci["ci_high"] * 100.0
    n = ci["n"]
    flag = " *(low sample size)*" if ci.get("low_sample_size") else ""
    return f"{rate:.1f}% (95% CI {lo:.1f}–{hi:.1f}%, n={n}){flag}"


def generate_results_markdown(
    full_results: dict[str, Any],
    output_path: Path | str = Path("eval/RESULTS.md"),
) -> str:
    """Render eval/RESULTS.md from the combined evaluation results dictionary."""
    dev = full_results["dev"]["metrics"]
    test = full_results["test"]["metrics"]
    baselines = full_results["baselines"]["comparison_table"]
    ablations = full_results["ablations"]
    mutations = full_results["mutations"]
    sweep = full_results["sweep"]
    taxonomy = full_results["taxonomy"]
    meta = full_results["meta"]

    lines: list[str] = [
        "# DeScrypt — Milestone 6 Evaluation Results",
        "",
        f"- **Generated:** {meta['generated_at']}",
        f"- **Config Hash:** `{meta['config_hash']}`",
        f"- **DEV Seed:** `{meta['dev_seed']}` ({dev['sample_counts']['total']} samples — used for threshold sweep & ablations)",
        f"- **TEST Seed:** `{meta['test_seed']}` ({test['sample_counts']['total']} samples — unseen holdout evaluated once)",
        "",
        "> **Hard Rule:** Thresholds and weights are tuned on **DEV** only. **TEST** is an unseen dataset generated with a distinct seed (`1337`).",
        "",
        "## 1. Headline Metrics (Unseen TEST Set vs DEV Set)",
        "",
        "| Metric | TEST (Unseen, Seed 1337) | DEV (Seed 42) |",
        "| :--- | :--- | :--- |",
        f"| Tool-invoked rate | {_fmt_ci(test['headline']['tool_invoked_rate'])} | {_fmt_ci(dev['headline']['tool_invoked_rate'])} |",
        f"| Clean terminal payload rate | {_fmt_ci(test['headline']['clean_terminal_payload_rate'])} | {_fmt_ci(dev['headline']['clean_terminal_payload_rate'])} |",
        f"| Partial credit (exact/equiv chain) | {_fmt_ci(test['headline']['partial_credit_rate'])} | {_fmt_ci(dev['headline']['partial_credit_rate'])} |",
        f"| Exact chain match rate | {_fmt_ci(test['headline']['exact_chain_match_rate'])} | {_fmt_ci(dev['headline']['exact_chain_match_rate'])} |",
        f"| Detection TPR (FLAGGED/SUSPICIOUS) | {_fmt_ci(test['detection_lenient']['tpr_recall'])} | {_fmt_ci(dev['detection_lenient']['tpr_recall'])} |",
        f"| Benign FPR (FLAGGED/SUSPICIOUS) | {_fmt_ci(test['detection_lenient']['fpr_benign'])} | {_fmt_ci(dev['detection_lenient']['fpr_benign'])} |",
        f"| Benign Decoy FPR (FLAGGED/SUSPICIOUS) | {_fmt_ci(test['detection_lenient']['fpr_benign_decoy'])} | {_fmt_ci(dev['detection_lenient']['fpr_benign_decoy'])} |",
        f"| Strict FLAGGED-only TPR | {_fmt_ci(test['detection_strict_flagged']['tpr_recall'])} | {_fmt_ci(dev['detection_strict_flagged']['tpr_recall'])} |",
        f"| Strict FLAGGED-only Benign FPR | {_fmt_ci(test['detection_strict_flagged']['fpr_benign'])} | {_fmt_ci(dev['detection_strict_flagged']['fpr_benign'])} |",
        f"| Indicator recall (planted found/total) | {_fmt_ci(test['indicator_recall']['overall'])} | {_fmt_ci(dev['indicator_recall']['overall'])} |",
        f"| Median / p95 scan time | {test['efficiency']['median_ms']:.1f} ms / {test['efficiency']['p95_ms']:.1f} ms | {dev['efficiency']['median_ms']:.1f} ms / {dev['efficiency']['p95_ms']:.1f} ms |",
        "",
        f"- **Decoupling Metric (TEST):** {_fmt_ci(test['decoupling']['unpacked_despite_low_score'])} — {test['decoupling']['explanation']}",
        "",
        "## 2. Breakdowns (TEST Set)",
        "",
        "### By Language & Cross-Language",
        "",
        "| Slice | Tool-Invoked | Clean Terminal Payload | Exact/Equiv Chain |",
        "| :--- | :--- | :--- | :--- |",
        f"| JavaScript | {_fmt_ci(test['by_language']['javascript']['tool_invoked_rate'])} | {_fmt_ci(test['by_language']['javascript']['clean_terminal_payload_rate'])} | {_fmt_ci(test['by_language']['javascript']['exact_or_equiv_chain_rate'])} |",
        f"| PowerShell | {_fmt_ci(test['by_language']['powershell']['tool_invoked_rate'])} | {_fmt_ci(test['by_language']['powershell']['clean_terminal_payload_rate'])} | {_fmt_ci(test['by_language']['powershell']['exact_or_equiv_chain_rate'])} |",
        f"| Cross-language | {_fmt_ci(test['by_cross_language']['cross_language']['tool_invoked_rate'])} | {_fmt_ci(test['by_cross_language']['cross_language']['clean_terminal_payload_rate'])} | {_fmt_ci(test['by_cross_language']['cross_language']['exact_or_equiv_chain_rate'])} |",
        f"| Single-language | {_fmt_ci(test['by_cross_language']['single_language']['tool_invoked_rate'])} | {_fmt_ci(test['by_cross_language']['single_language']['clean_terminal_payload_rate'])} | {_fmt_ci(test['by_cross_language']['single_language']['exact_or_equiv_chain_rate'])} |",
        "",
        "### By Difficulty Tier",
        "",
        "| Tier | Clean Terminal Payload | Indicator Recall |",
        "| :--- | :--- | :--- |",
    ]
    for tier in ("easy", "medium", "hard"):
        lines.append(
            f"| `{tier}` | {_fmt_ci(test['by_difficulty'][tier]['clean_terminal_payload_rate'])} | {_fmt_ci(test['indicator_recall']['by_difficulty'][tier])} |"
        )

    lines.extend(
        [
            "",
            "### By Layer Type",
            "",
            "| Layer Type | Tool-Invoked | Clean Terminal Payload |",
            "| :--- | :--- | :--- |",
        ]
    )
    for ltype, stats in test["by_layer_type"].items():
        lines.append(
            f"| `{ltype}` | {_fmt_ci(stats['tool_invoked_rate'])} | {_fmt_ci(stats['clean_terminal_payload_rate'])} |"
        )

    lines.extend(
        [
            "",
            "## 3. Baseline Comparison (TEST Set)",
            "",
            "| System | Tool-Invoked Rate | Clean Terminal Payload Rate | Exact/Equiv Chain Rate |",
            "| :--- | :--- | :--- | :--- |",
        ]
    )
    for row in baselines:
        lbl = row.get("label", row["name"])
        lines.append(
            f"| {lbl} | {_fmt_ci(row['tool_invoked_rate'])} | {_fmt_ci(row['clean_terminal_payload_rate'])} | {_fmt_ci(row['exact_or_equiv_chain_rate'])} |"
        )

    lines.extend(
        [
            "",
            "## 4. Ablation Study (DEV Set)",
            "",
            "| Variant | Status | Clean Payload (Delta) | Tool-Invoked (Delta) | Decoy FPR (Delta) |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for row in ablations:
        if row["status"] != "measured":
            lines.append(f"| `{row['ablation']}` | `{row['status']}` | — | — | — |")
        else:
            lines.append(
                f"| `{row['ablation']}` | measured | "
                f"{row['clean_terminal_payload_rate']*100:.1f}% ({row['delta_clean_payload']*100:+.1f}%) | "
                f"{row['tool_invoked_rate']*100:.1f}% ({row['delta_tool_invoked']*100:+.1f}%) | "
                f"{row['fpr_benign_decoy']*100:.1f}% ({row['delta_fpr_decoy']*100:+.1f}%) |"
            )

    lines.extend(
        [
            "",
            "## 5. Robustness Under Semantics-Preserving Mutations (TEST Set)",
            "",
            "| Mutation | Retention Rate (95% CI) | Retained / Tested |",
            "| :--- | :--- | :--- |",
        ]
    )
    for row in mutations:
        ci_dict = {
            "rate": row["retention_rate"],
            "ci_low": row["ci_low"],
            "ci_high": row["ci_high"],
            "n": row["tested_n"],
            "low_sample_size": row["low_sample_size"],
        }
        lines.append(
            f"| `{row['mutation']}` | {_fmt_ci(ci_dict)} | {row['retained_count']} / {row['tested_n']} |"
        )

    lines.extend(
        [
            "",
            "## 6. Threshold Sweep Proposal (DEV Set Only)",
            "",
            f"- **Current defaults:** `safe_max_score={sweep['current_defaults']['safe_max_score']}`, `suspicious_max_score={sweep['current_defaults']['suspicious_max_score']}`",
            f"- **Proposed (not applied):** `safe_max_score={sweep['proposed']['safe_max_score']}`, `suspicious_max_score={sweep['proposed']['suspicious_max_score']}`",
            f"- **Justification:** {sweep['justification']}",
            "",
            "## 7. Failure Taxonomy (TEST Set)",
            "",
            f"Total non-exact/failed `malicious_like` issues: **{taxonomy['total_issues']} / {taxonomy['total_malicious_like']}**",
            "",
            "| Cause | Count | Top Sample IDs |",
            "| :--- | ---: | :--- |",
        ]
    )
    for row in taxonomy["table"]:
        ids = ", ".join(row["top_sample_ids"][:10]) if row["top_sample_ids"] else "—"
        lines.append(f"| `{row['cause']}` | {row['count']} | {ids} |")

    lines.extend(
        [
            "",
            "## 8. Comparison with Published Work (Context Only)",
            "",
            "For broad context only, published multi-layer dynamic/static deobfuscation benchmarks on real-world malicious scripts (e.g., PowerDrive / PSDecode-style evaluations) report figures around **75.9%** tool-invoked rate, **33.9%** clean terminal payload recovery, and **~1%** benign false-positive rate. Those numbers were measured on different real-world malware corpora and are **not directly comparable** to DeScrypt's synthetic benchmarks.",
            "",
            "## 9. Limitations and Honest Caveats",
            "",
            "1. **Synthetic dataset bias:** All DEV and TEST scripts were created by our own Milestone 2 generator using reversible text stubs; therefore, these results are **not comparable** to published results on real in-the-wild malware.",
            "2. **Real malware detection will be lower:** Real-world attackers use custom VM packers, multi-key encryption, and anti-analysis tricks not represented here.",
            "3. **Static-only boundaries:** DeScrypt never executes scripts, so custom ciphers, runtime network keys, and environment-keyed payloads cannot be unpacked statically.",
            "4. **SAFE is not a guarantee:** A `SAFE` verdict strictly means *no known malicious patterns were found* statically.",
            "",
        ]
    )

    content = "\n".join(lines)
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(content, encoding="utf-8", newline="\n")
    return content
