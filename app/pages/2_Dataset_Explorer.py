"""Streamlit Dataset Explorer page for DeScrypt Milestone 2."""

from __future__ import annotations

import html
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import streamlit as st

_ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(_ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(_ROOT_DIR))

_DATASET_DIR = _ROOT_DIR / "dataset"
_MANIFEST_PATH = _DATASET_DIR / "ground_truth.json"

_LAYER_DISPLAY_NAMES: dict[str, str] = {
    "base64": "Base64",
    "ps_encoded_command": "PS -EncodedCommand",
    "gzip_base64": "gzip + Base64",
    "deflate_base64": "deflate + Base64",
    "hex": "Hex",
    "url": "URL (%XX)",
    "char_code": "Char Array",
    "string_split": "String Split",
    "string_reverse": "String Reverse",
    "xor_hex": "XOR + Hex",
    "junk_code": "Junk Code",
}


def _inject_explorer_css() -> None:
    """Apply consistent sky-blue light theme styling."""
    st.markdown(
        """
        <style>
        .stApp {
            background-color: #F0F9FF;
            color: #0C4A6E;
        }
        .block-container {
            max-width: 1120px;
            padding-top: 2rem;
            padding-bottom: 3rem;
        }
        .explorer-header {
            display: flex;
            align-items: center;
            justify-content: space-between;
            flex-wrap: wrap;
            gap: 0.75rem;
            margin-bottom: 1rem;
        }
        .explorer-title {
            font-size: 2.05rem;
            font-weight: 800;
            color: #0C4A6E;
            margin: 0;
        }
        .explorer-subtitle {
            color: #0369A1;
            font-size: 0.98rem;
            margin: 0.2rem 0 0 0;
        }
        .safety-pill {
            display: inline-flex;
            align-items: center;
            gap: 0.45rem;
            background-color: #E0F2FE;
            color: #0369A1;
            border: 1px solid #7DD3FC;
            border-radius: 999px;
            padding: 0.4rem 0.95rem;
            font-size: 0.88rem;
            font-weight: 600;
        }
        .summary-card {
            background-color: #FFFFFF;
            border: 1px solid #BAE6FD;
            border-radius: 16px;
            padding: 1rem 1.15rem;
            box-shadow: 0 3px 12px rgba(14, 116, 144, 0.06);
        }
        .summary-title {
            font-size: 0.78rem;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            color: #0284C7;
            margin-bottom: 0.3rem;
        }
        .summary-value {
            font-size: 1.65rem;
            font-weight: 800;
            color: #0C4A6E;
        }
        .summary-sub {
            font-size: 0.82rem;
            color: #0369A1;
            margin-top: 0.2rem;
        }
        .chain-flow {
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            gap: 0.5rem;
            padding: 0.9rem;
            background-color: #FFFFFF;
            border: 1px solid #BAE6FD;
            border-radius: 16px;
            box-shadow: 0 3px 12px rgba(14, 116, 144, 0.05);
        }
        .chain-node {
            background: linear-gradient(180deg, #E0F2FE 0%, #BAE6FD 100%);
            border: 1px solid #38BDF8;
            border-radius: 12px;
            padding: 0.55rem 0.85rem;
            color: #0C4A6E;
            min-width: 112px;
        }
        .chain-node-origin {
            background: #F0F9FF;
            border: 1px dashed #38BDF8;
            border-radius: 12px;
            padding: 0.55rem 0.85rem;
            color: #0369A1;
            font-weight: 700;
            font-size: 0.85rem;
        }
        .chain-step-title {
            font-size: 0.88rem;
            font-weight: 800;
            color: #0C4A6E;
        }
        .chain-step-meta {
            font-size: 0.75rem;
            color: #0369A1;
            margin-top: 0.15rem;
        }
        .chain-arrow {
            font-size: 1.15rem;
            font-weight: 800;
            color: #0284C7;
        }
        .meta-panel {
            background-color: #FFFFFF;
            border: 1px solid #BAE6FD;
            border-radius: 14px;
            padding: 0.95rem 1.1rem;
            margin-top: 0.75rem;
            font-size: 0.88rem;
            color: #0C4A6E;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def _render_summary_card(title: str, value: str, subtitle: str = "") -> None:
    sub_html = (
        f'<div class="summary-sub">{html.escape(subtitle)}</div>' if subtitle else ""
    )
    st.markdown(
        f"""
        <div class="summary-card">
            <div class="summary-title">{html.escape(title)}</div>
            <div class="summary-value">{html.escape(value)}</div>
            {sub_html}
        </div>
        """,
        unsafe_allow_html=True,
    )


def _format_layer_params(params: dict[str, Any]) -> str:
    """Summarize informative layer parameters concisely."""
    highlights: list[str] = []
    if "key" in params:
        highlights.append(f"key={params['key']}")
    if "chunk_size" in params:
        highlights.append(f"chunk={params['chunk_size']}")
    if "var_name" in params:
        highlights.append(f"var={params['var_name']}")
    return ", ".join(highlights)


def _render_chain_flow(sample: dict[str, Any]) -> None:
    """Render ground-truth layer chain as a horizontal sky-blue step flow."""
    chain: list[dict[str, Any]] = sample.get("layer_chain", [])
    if not chain:
        st.info("No obfuscation layers applied (clean benign or decoy sample).")
        return

    parts: list[str] = [
        f'<div class="chain-node-origin">Payload<br><span style="font-weight:500;">'
        f'{html.escape(sample["original_payload_id"])}</span></div>'
    ]
    for idx, layer in enumerate(chain, start=1):
        friendly = _LAYER_DISPLAY_NAMES.get(layer["name"], layer["name"])
        lang_tag = "JS" if layer["language"] == "javascript" else "PS"
        param_str = _format_layer_params(layer.get("params", {}))
        meta_text = f"Step {idx} • {lang_tag}"
        if param_str:
            meta_text += f" • {param_str}"
        parts.append('<span class="chain-arrow">&#8594;</span>')
        parts.append(
            f'<div class="chain-node">'
            f'<div class="chain-step-title">{html.escape(friendly)}</div>'
            f'<div class="chain-step-meta">{html.escape(meta_text)}</div>'
            f"</div>"
        )

    st.markdown(
        f'<div class="chain-flow">{"".join(parts)}</div>',
        unsafe_allow_html=True,
    )


def main() -> None:
    st.set_page_config(
        page_title="DeScrypt — Dataset Explorer",
        page_icon="📊",
        layout="wide",
    )
    _inject_explorer_css()

    st.markdown(
        """
        <div class="explorer-header">
            <div>
                <h1 class="explorer-title">Dataset Explorer</h1>
                <p class="explorer-subtitle">
                    Ground-truth sample mix, difficulty breakdown, and reversible layer chains
                </p>
            </div>
            <div class="safety-pill">
                &#128737;&#65039; Static analysis only. Scripts are never executed.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if not _MANIFEST_PATH.exists():
        st.warning(
            "No generated dataset found at `dataset/ground_truth.json`. "
            "Run `python -m descrypt.generator.cli --seed 42` first."
        )
        return

    manifest = json.loads(_MANIFEST_PATH.read_text(encoding="utf-8"))
    meta = manifest.get("meta", {})
    samples: list[dict[str, Any]] = manifest.get("samples", [])
    counts = meta.get("counts", {})
    by_label = counts.get("by_label", {})
    by_lang = counts.get("by_language", {})
    by_diff = counts.get("by_difficulty", {})

    total_samples = counts.get("total", len(samples))
    mal_count = by_label.get("malicious_like", 0)
    ben_total = by_label.get("benign", 0) + by_label.get("benign_decoy", 0)
    js_count = by_lang.get("javascript", 0)
    ps_count = by_lang.get("powershell", 0)
    cross_count = counts.get("cross_language", 0)

    c1, c2, c3, c4 = st.columns(4, gap="medium")
    with c1:
        _render_summary_card(
            "Total Samples",
            str(total_samples),
            f"Seed: {meta.get('seed', 'N/A')} • v{meta.get('generator_version', '1.0')}",
        )
    with c2:
        _render_summary_card(
            "Malicious-Like vs Benign",
            f"{mal_count} / {ben_total}",
            f"{by_label.get('benign', 0)} clean + {by_label.get('benign_decoy', 0)} decoys",
        )
    with c3:
        _render_summary_card(
            "JS vs PowerShell",
            f"{js_count} / {ps_count}",
            "Outer script language",
        )
    with c4:
        _render_summary_card(
            "Cross-Language Chains",
            str(cross_count),
            "JS ↔ PowerShell wrappers",
        )

    st.markdown("### Dataset Distribution")
    chart_left, chart_right = st.columns(2, gap="medium")

    with chart_left:
        st.caption("Difficulty Distribution")
        diff_order = ["easy", "medium", "hard", "none"]
        diff_data = {
            tier.title(): by_diff.get(tier, 0)
            for tier in diff_order
            if by_diff.get(tier, 0) > 0
        }
        st.bar_chart(diff_data, color="#38BDF8")

    with chart_right:
        st.caption("Layer-Type Frequency")
        layer_counter: Counter[str] = Counter()
        for sample in samples:
            for layer in sample.get("layer_chain", []):
                friendly = _LAYER_DISPLAY_NAMES.get(layer["name"], layer["name"])
                layer_counter[friendly] += 1
        layer_data = dict(layer_counter.most_common())
        if layer_data:
            st.bar_chart(layer_data, color="#0284C7")
        else:
            st.info("No layers present in dataset.")

    st.divider()
    st.markdown("### Sample Browser & Layer-Chain Viewer")

    f1, f2, f3 = st.columns(3, gap="medium")
    with f1:
        label_filter = st.selectbox(
            "Filter by label",
            ["All", "malicious_like", "benign", "benign_decoy"],
        )
    with f2:
        diff_filter = st.selectbox(
            "Filter by difficulty",
            ["All", "easy", "medium", "hard", "none"],
        )
    with f3:
        xlang_filter = st.selectbox(
            "Cross-language",
            ["All", "Cross-language only", "Single-language only"],
        )

    filtered = [
        s
        for s in samples
        if (label_filter == "All" or s["label"] == label_filter)
        and (diff_filter == "All" or s["difficulty"] == diff_filter)
        and (
            xlang_filter == "All"
            or (xlang_filter == "Cross-language only" and s["cross_language"])
            or (xlang_filter == "Single-language only" and not s["cross_language"])
        )
    ]

    if not filtered:
        st.info("No samples match the current filter selection.")
        return

    option_labels = {
        s["sample_id"]: (
            f"{s['sample_id']}  |  {s['label']}  |  {s['difficulty']}  |  "
            f"{s['language']}"
            + (" (cross-language)" if s["cross_language"] else "")
        )
        for s in filtered
    }
    selected_id = st.selectbox(
        "Select a sample",
        options=[s["sample_id"] for s in filtered],
        format_func=lambda sid: option_labels[sid],
    )
    selected = next(s for s in filtered if s["sample_id"] == selected_id)

    sample_file = _DATASET_DIR / selected["file_path"]
    raw_text = (
        sample_file.read_text(encoding="utf-8")
        if sample_file.exists()
        else "// File missing on disk."
    )

    left_col, right_col = st.columns([1.15, 1.0], gap="large")
    with left_col:
        st.markdown("**Raw Script Text (Static View Only)**")
        code_lang = "javascript" if selected["language"] == "javascript" else "powershell"
        st.code(raw_text, language=code_lang)

    with right_col:
        st.markdown("**Ground-Truth Layer Chain (Inner → Outer)**")
        _render_chain_flow(selected)

        indicators = selected.get("planted_indicators", [])
        indicators_text = ", ".join(indicators) if indicators else "None"
        st.markdown(
            f"""
            <div class="meta-panel">
                <div><strong>Sample ID:</strong> {html.escape(selected['sample_id'])}</div>
                <div><strong>File Path:</strong> <code>{html.escape(selected['file_path'])}</code></div>
                <div><strong>SHA-256:</strong> <code>{html.escape(selected['sha256'][:24])}...</code></div>
                <div><strong>Label / Difficulty:</strong> {html.escape(selected['label'])} / {html.escape(selected['difficulty'])}</div>
                <div><strong>Outer Language:</strong> {html.escape(selected['language'])} | <strong>Cross-Language:</strong> {selected['cross_language']}</div>
                <div><strong>Original Payload ID:</strong> <code>{html.escape(selected['original_payload_id'])}</code></div>
                <div><strong>Planted Indicators:</strong> {html.escape(indicators_text)}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )


if __name__ == "__main__":
    main()
