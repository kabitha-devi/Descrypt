"""Streamlit Evaluation Dashboard page for DeScrypt Milestone 6."""

from __future__ import annotations

import html
import json
import sys
from pathlib import Path
from typing import Any

import streamlit as st

_ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(_ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(_ROOT_DIR))

_EVAL_DIR = _ROOT_DIR / "eval"


def _inject_eval_css() -> None:
    st.markdown(
        """
        <style>
        .stApp { background-color: #F0F9FF; color: #0C4A6E; }
        .block-container { max-width: 1160px; padding-top: 2rem; padding-bottom: 3rem; }
        .ev-header {
            display: flex; align-items: center; justify-content: space-between;
            flex-wrap: wrap; gap: 0.75rem; margin-bottom: 0.9rem;
        }
        .ev-title { font-size: 2.05rem; font-weight: 800; color: #0C4A6E; margin: 0; }
        .ev-subtitle { color: #0369A1; font-size: 0.98rem; margin: 0.2rem 0 0 0; }
        .safety-pill {
            display: inline-flex; align-items: center; gap: 0.45rem;
            background-color: #E0F2FE; color: #0369A1; border: 1px solid #7DD3FC;
            border-radius: 999px; padding: 0.4rem 0.95rem; font-size: 0.88rem; font-weight: 600;
        }
        .caveat-banner {
            background-color: #FEF3C7; color: #92400E; border: 1.5px solid #F59E0B;
            border-radius: 14px; padding: 0.75rem 1rem; font-weight: 700; margin-bottom: 1rem;
        }
        .kpi-card {
            background-color: #FFFFFF; border: 1px solid #BAE6FD; border-radius: 16px;
            padding: 1rem 1.1rem; box-shadow: 0 3px 12px rgba(14, 116, 144, 0.06);
        }
        .kpi-title { font-size: 0.76rem; font-weight: 700; color: #0284C7; text-transform: uppercase; }
        .kpi-val { font-size: 1.6rem; font-weight: 800; color: #0C4A6E; margin: 0.2rem 0; }
        .kpi-ci { font-size: 0.8rem; color: #0369A1; }
        </style>
        """,
        unsafe_allow_html=True,
    )


def _render_kpi_card(title: str, ci: dict[str, Any]) -> None:
    rate = ci["rate"] * 100.0
    lo = ci["ci_low"] * 100.0
    hi = ci["ci_high"] * 100.0
    n = ci["n"]
    st.markdown(
        f"""
        <div class="kpi-card">
            <div class="kpi-title">{html.escape(title)}</div>
            <div class="kpi-val">{rate:.1f}%</div>
            <div class="kpi-ci">95% CI {lo:.1f}%–{hi:.1f}% &bull; n={n}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def _load_records(run_dir: Path) -> list[dict[str, Any]]:
    rec_path = run_dir / "records.jsonl"
    if not rec_path.exists():
        return []
    return [
        json.loads(line)
        for line in rec_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def main() -> None:
    st.set_page_config(page_title="DeScrypt — Evaluation Dashboard", page_icon="📈", layout="wide")
    _inject_eval_css()

    st.markdown(
        """
        <div class="ev-header">
            <div>
                <h1 class="ev-title">Evaluation Dashboard</h1>
                <p class="ev-subtitle">
                    Benchmark metrics, bootstrap confidence intervals, baselines, ablations, and failure taxonomy
                </p>
            </div>
            <div class="safety-pill">&#128737;&#65039; Static analysis only. Scripts are never executed.</div>
        </div>
        <div class="caveat-banner">
            Synthetic dataset. Results are not comparable to real-world malware performance.
        </div>
        """,
        unsafe_allow_html=True,
    )

    combined_path = _EVAL_DIR / "results.json"
    if not combined_path.exists():
        st.warning(
            "No evaluation results found yet. Run `python -m descrypt.evaluation.cli --all` first."
        )
        return

    combined = json.loads(combined_path.read_text(encoding="utf-8"))
    split = st.radio("Dataset split", ["test", "dev"], horizontal=True)
    run_summary = combined[split]
    metrics = run_summary["metrics"]

    st.caption(
        f"Dataset: **{run_summary['dataset_name']}** (seed={run_summary['dataset_seed']}) "
        f"| Config hash: `{run_summary['config_hash']}` "
        f"| Median scan: `{metrics['efficiency']['median_ms']:.1f} ms` "
        f"(p95 `{metrics['efficiency']['p95_ms']:.1f} ms`)"
    )

    # Top row KPI cards
    head = metrics["headline"]
    det = metrics["detection_lenient"]
    k1, k2, k3, k4 = st.columns(4, gap="medium")
    with k1:
        _render_kpi_card("Clean Terminal Payload", head["clean_terminal_payload_rate"])
    with k2:
        _render_kpi_card("Tool-Invoked Rate", head["tool_invoked_rate"])
    with k3:
        _render_kpi_card("Detection Recall (TPR)", det["tpr_recall"])
    with k4:
        _render_kpi_card("Benign FPR", det["fpr_benign"])

    # Breakdown charts
    st.markdown("### Unpacking Breakdowns")
    c_diff, c_lang = st.columns(2, gap="medium")
    with c_diff:
        st.caption("Clean Terminal Payload Rate by Difficulty Tier (%)")
        st.bar_chart(
            {
                t.title(): round(metrics["by_difficulty"][t]["clean_terminal_payload_rate"]["rate"] * 100, 1)
                for t in ("easy", "medium", "hard")
            },
            color="#38BDF8",
        )
    with c_lang:
        st.caption("Clean Terminal Payload Rate: JS vs PowerShell (%)")
        st.bar_chart(
            {
                "JavaScript": round(metrics["by_language"]["javascript"]["clean_terminal_payload_rate"]["rate"] * 100, 1),
                "PowerShell": round(metrics["by_language"]["powershell"]["clean_terminal_payload_rate"]["rate"] * 100, 1),
            },
            color="#0284C7",
        )

    c_layer, c_base = st.columns(2, gap="medium")
    with c_layer:
        st.caption("Clean Terminal Payload Rate by Layer Type (%)")
        st.bar_chart(
            {
                ltype: round(stats["clean_terminal_payload_rate"]["rate"] * 100, 1)
                for ltype, stats in metrics["by_layer_type"].items()
            },
            color="#38BDF8",
        )
    with c_base:
        st.caption("Baseline Comparison (Clean Terminal Payload Rate %)")
        st.bar_chart(
            {
                row.get("label", row["name"]): round(row["clean_terminal_payload_rate"]["rate"] * 100, 1)
                for row in combined["baselines"]["comparison_table"]
            },
            color="#0EA5E9",
        )

    c_abl, c_tax = st.columns(2, gap="medium")
    with c_abl:
        st.caption("Ablation Clean Payload Deltas (DEV, percentage points)")
        abl_data = {
            row["ablation"]: round(row["delta_clean_payload"] * 100, 1)
            for row in combined["ablations"]
            if row["status"] == "measured" and row["delta_clean_payload"] is not None
        }
        st.bar_chart(abl_data, color="#38BDF8")
    with c_tax:
        st.caption("Failure Taxonomy Counts (TEST)")
        tax_data = {
            row["cause"]: row["count"]
            for row in combined["taxonomy"]["table"]
            if row["count"] > 0
        }
        if tax_data:
            st.bar_chart(tax_data, color="#0284C7")
        else:
            st.info("No failures recorded.")

    st.markdown("### DEV Threshold Sweep Curve")
    pr_rows = combined["sweep"]["pr_curve"]
    st.line_chart(
        {
            "Recall": [r["recall"] for r in pr_rows],
            "Precision": [r["precision"] for r in pr_rows],
            "FPR": [r["fpr"] for r in pr_rows],
        }
    )
    st.caption(combined["sweep"]["justification"])

    # Failure browser with chain inspector
    st.markdown("### Failure Explorer")
    records = _load_records(_EVAL_DIR / split)
    failures = [
        r
        for r in records
        if r["label"] == "malicious_like"
        and (not r["clean_terminal_payload"] or r["chain_category"] not in {"exact", "equivalent"})
    ]
    if not failures:
        st.success("No unpacking failures in this split.")
        return

    from descrypt.evaluation.taxonomy import classify_failure

    for rec in failures:
        rec["failure_cause"] = classify_failure(rec)

    causes = sorted({r["failure_cause"] for r in failures})
    chosen_cause = st.selectbox("Filter by failure cause", ["All"] + causes)
    shown = [r for r in failures if chosen_cause == "All" or r["failure_cause"] == chosen_cause]

    st.dataframe(
        [
            {
                "Sample": r["sample_id"],
                "Tier": r["difficulty"],
                "Language": r["language"],
                "Cause": r["failure_cause"],
                "Stop Reason": r["stop_reason"],
                "Expected": " -> ".join(r["truth_chain_outer_to_inner"]),
                "Discovered": " -> ".join(r["discovered_chain"]),
            }
            for r in shown
        ],
        use_container_width=True,
        hide_index=True,
    )

    inspect_id = st.selectbox("Inspect chain details for sample", [r["sample_id"] for r in shown])
    insp = next(r for r in shown if r["sample_id"] == inspect_id)
    st.info(
        f"**{insp['sample_id']}** ({insp['failure_cause']}): "
        f"Expected `{' -> '.join(insp['truth_chain_outer_to_inner'])}` vs "
        f"Discovered `{' -> '.join(insp['discovered_chain']) or '(none)'}` | "
        f"Stop reason: `{insp['stop_reason']}` | Verdict: `{insp['verdict']}` ({insp['score']}/100)"
    )


if __name__ == "__main__":
    main()
