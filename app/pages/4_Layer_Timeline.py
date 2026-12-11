"""Streamlit Layer Timeline page for DeScrypt Milestone 4."""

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

from descrypt.decoders.base import bytes_to_text_safe
from descrypt.orchestrator import StopReason, compare_chain, unpack

_DATASET_DIR = _ROOT_DIR / "dataset"
_MANIFEST_PATH = _DATASET_DIR / "ground_truth.json"

_STOP_REASON_EXPLANATIONS: dict[StopReason, str] = {
    StopReason.TERMINAL_PAYLOAD: "Reached clean, readable terminal payload with no remaining encoding layers.",
    StopReason.NO_APPLICABLE_DECODER: "No registered decoder matched any plausible encoded layer in the current text.",
    StopReason.DEPTH_LIMIT: "Stopped because the maximum layer depth limit was reached.",
    StopReason.TIME_BUDGET: "Stopped because the total orchestrator time budget expired.",
    StopReason.BYTE_BUDGET: "Stopped because the total decoded byte budget was reached.",
    StopReason.NO_IMPROVEMENT: "Stopped because readability did not improve across consecutive layers.",
    StopReason.LOOP_DETECTED: "Stopped after detecting a duplicate/self-referential state.",
    StopReason.INPUT_REJECTED: "Input was empty or exceeded the maximum allowed size.",
}


def _inject_timeline_css() -> None:
    """Apply consistent sky-blue light theme styling."""
    st.markdown(
        """
        <style>
        .stApp {
            background-color: #F0F9FF;
            color: #0C4A6E;
        }
        .block-container {
            max-width: 1140px;
            padding-top: 2rem;
            padding-bottom: 3rem;
        }
        .tl-header {
            display: flex;
            align-items: center;
            justify-content: space-between;
            flex-wrap: wrap;
            gap: 0.75rem;
            margin-bottom: 0.9rem;
        }
        .tl-title {
            font-size: 2.05rem;
            font-weight: 800;
            color: #0C4A6E;
            margin: 0;
        }
        .tl-subtitle {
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
        .summary-banner {
            border-radius: 16px;
            padding: 1.05rem 1.25rem;
            margin-bottom: 1rem;
            border: 1.5px solid #38BDF8;
            background-color: #FFFFFF;
            box-shadow: 0 3px 12px rgba(14, 116, 144, 0.06);
        }
        .status-pill {
            display: inline-block;
            border-radius: 999px;
            padding: 0.25rem 0.8rem;
            font-size: 0.82rem;
            font-weight: 800;
            letter-spacing: 0.03em;
        }
        .layer-card {
            background: linear-gradient(180deg, #E0F2FE 0%, #FFFFFF 100%);
            border: 1.5px solid #38BDF8;
            border-radius: 14px;
            padding: 0.85rem 0.95rem;
            min-height: 150px;
            box-shadow: 0 2px 10px rgba(14, 116, 144, 0.05);
        }
        .layer-card-title {
            font-size: 0.98rem;
            font-weight: 800;
            color: #0C4A6E;
            margin-bottom: 0.25rem;
        }
        .layer-card-meta {
            font-size: 0.8rem;
            color: #0369A1;
            line-height: 1.45;
        }
        .xlang-tag {
            display: inline-block;
            margin-top: 0.4rem;
            background-color: #EDE9FE;
            color: #5B21B6;
            border: 1px solid #8B5CF6;
            border-radius: 999px;
            padding: 0.12rem 0.55rem;
            font-size: 0.72rem;
            font-weight: 700;
        }
        .gt-box {
            background-color: #FFFFFF;
            border: 1px solid #BAE6FD;
            border-radius: 14px;
            padding: 0.95rem 1.1rem;
        }
        .stTextArea textarea {
            background-color: #FFFFFF !important;
            color: #0C4A6E !important;
            border: 1.5px solid #7DD3FC !important;
            border-radius: 14px !important;
            font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace !important;
            font-size: 0.88rem !important;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def _load_dataset_samples() -> list[dict[str, Any]]:
    if not _MANIFEST_PATH.exists():
        return []
    manifest = json.loads(_MANIFEST_PATH.read_text(encoding="utf-8"))
    return manifest.get("samples", [])


def main() -> None:
    st.set_page_config(
        page_title="DeScrypt — Layer Timeline",
        page_icon="🧬",
        layout="wide",
    )
    _inject_timeline_css()

    st.markdown(
        """
        <div class="tl-header">
            <div>
                <h1 class="tl-title">Layer Timeline</h1>
                <p class="tl-subtitle">
                    Beam-search orchestrator unpacking layered obfuscation step by step
                </p>
            </div>
            <div class="safety-pill">
                &#128737;&#65039; Static analysis only. Scripts are never executed.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    samples = _load_dataset_samples()
    input_mode = st.radio(
        "Input source",
        ["Choose dataset sample", "Paste custom script"],
        horizontal=True,
    )

    selected_truth: dict[str, Any] | None = None
    hide_truth_before_run = False
    raw_text = ""

    if input_mode == "Choose dataset sample":
        if not samples:
            st.warning(
                "No dataset found at `dataset/ground_truth.json`. "
                "Run `python -m descrypt.generator.cli --seed 42` or switch to Paste mode."
            )
        else:
            hide_truth_before_run = st.checkbox(
                "Hide ground truth until after Unpack", value=True
            )
            labels = {
                s["sample_id"]: (
                    f"{s['sample_id']} | {s['label']} | {s['difficulty']} | {s['language']}"
                    + (" (cross-language)" if s["cross_language"] else "")
                )
                for s in samples
            }
            default_idx = next(
                (i for i, s in enumerate(samples) if s["difficulty"] == "hard"), 0
            )
            chosen_id = st.selectbox(
                "Select dataset sample",
                options=[s["sample_id"] for s in samples],
                index=default_idx,
                format_func=lambda sid: labels[sid],
            )
            selected_truth = next(s for s in samples if s["sample_id"] == chosen_id)
            sample_path = _DATASET_DIR / selected_truth["file_path"]
            raw_text = (
                sample_path.read_text(encoding="utf-8")
                if sample_path.exists()
                else ""
            )
            with st.expander("Preview selected raw input (static text)", expanded=False):
                st.code(raw_text, language=selected_truth["language"])
    else:
        raw_text = st.text_area(
            "Paste obfuscated JavaScript or PowerShell script",
            height=180,
            placeholder="Paste multi-layer obfuscated script text here...",
        )

    if st.button("Unpack", type="primary"):
        result = unpack(raw_text.encode("utf-8", errors="replace"))
        st.session_state["tl_result"] = result
        st.session_state["tl_truth"] = selected_truth
        st.session_state["tl_selected_layer"] = 1 if result.layers_peeled > 0 else 0

    if not hide_truth_before_run and selected_truth is not None:
        with st.expander("Ground Truth Preview (before running)", expanded=False):
            st.json(selected_truth["layer_chain"])

    result = st.session_state.get("tl_result")
    if result is None:
        return

    st.divider()
    truth_for_result = st.session_state.get("tl_truth")

    # Summary banner
    if result.success:
        pill_bg, pill_fg, pill_text = "#DCFCE7", "#166534", "UNPACKED (TERMINAL PAYLOAD)"
    elif result.layers_peeled > 0:
        pill_bg, pill_fg, pill_text = "#FEF3C7", "#92400E", "PARTIAL UNPACK"
    else:
        pill_bg, pill_fg, pill_text = "#E2E8F0", "#334155", "NO LAYERS PEELED"

    plain_reason = _STOP_REASON_EXPLANATIONS.get(
        result.stop_reason, result.stop_reason.value
    )
    xlang_badge = (
        '<span class="xlang-tag">CROSS-LANGUAGE CHAIN</span>'
        if result.cross_language
        else ""
    )
    st.markdown(
        f"""
        <div class="summary-banner">
            <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.5rem;">
                <div>
                    <span class="status-pill" style="background:{pill_bg}; color:{pill_fg};">
                        {pill_text}
                    </span>
                    {xlang_badge}
                </div>
                <div style="font-size:0.9rem; color:#0369A1;">
                    <strong>Layers peeled:</strong> {result.layers_peeled} &nbsp;|&nbsp;
                    <strong>Time:</strong> {result.total_elapsed_ms:.1f} ms &nbsp;|&nbsp;
                    <strong>Alternatives explored:</strong> {result.alternatives_explored}
                </div>
            </div>
            <div style="margin-top:0.6rem; font-size:0.94rem; color:#0C4A6E;">
                <strong>Stop reason ({html.escape(result.stop_reason.value)}):</strong>
                {html.escape(plain_reason)}
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if result.warnings:
        st.warning("Warnings: " + " | ".join(result.warnings))

    # Horizontal timeline of layer cards
    st.markdown("### Peeled Layer Timeline (Outer → Inner)")
    if not result.chain.layers:
        st.info("No layers were peeled from this input.")
    else:
        cols = st.columns(len(result.chain.layers), gap="small")
        for col, layer in zip(cols, result.chain.layers):
            with col:
                lang_changed = (
                    layer.language_before != layer.language_after
                    and layer.language_before != "unknown"
                    and layer.language_after != "unknown"
                )
                xlang_html = (
                    '<div class="xlang-tag">cross-language</div>'
                    if lang_changed
                    else ""
                )
                params_str = json.dumps(layer.params) if layer.params else "{}"
                if len(params_str) > 48:
                    params_str = params_str[:45] + "..."
                st.markdown(
                    f"""
                    <div class="layer-card">
                        <div class="layer-card-title">
                            Layer {layer.index}: {html.escape(layer.effective_name())}
                        </div>
                        <div class="layer-card-meta">
                            <strong>Decoder:</strong> {html.escape(layer.decoder_name)} ({layer.confidence}%)<br>
                            <strong>Params:</strong> <code>{html.escape(params_str)}</code><br>
                            <strong>Readability:</strong> {layer.readability_before:.1f} → {layer.readability_after:.1f}<br>
                            <strong>Language:</strong> {html.escape(layer.language_before)} → {html.escape(layer.language_after)}
                        </div>
                        {xlang_html}
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
                if st.button(
                    f"Inspect Layer {layer.index}",
                    key=f"inspect_layer_{layer.index}",
                    use_container_width=True,
                ):
                    st.session_state["tl_selected_layer"] = layer.index

        sel_idx = st.session_state.get("tl_selected_layer", 1)
        chosen_layer = next(
            (l for l in result.chain.layers if l.index == sel_idx),
            result.chain.layers[0],
        )
        with st.expander(
            f"Layer {chosen_layer.index} Output Preview ({chosen_layer.effective_name()})",
            expanded=True,
        ):
            st.code(chosen_layer.output_preview, language="text")
            if chosen_layer.notes:
                st.caption("Notes: " + " | ".join(chosen_layer.notes))

    # Final payload view (st.code includes built-in copy button)
    st.markdown("### Final Unpacked Output (Static Text Only)")
    final_text = bytes_to_text_safe(result.final_bytes)
    code_lang = (
        result.final_language
        if result.final_language in {"javascript", "powershell"}
        else "text"
    )
    st.code(final_text, language=code_lang)

    # Side-by-side ground truth comparison
    if truth_for_result is not None:
        st.markdown("### Ground-Truth Chain Comparison")
        cmp = compare_chain(
            result.chain.chain_names(), truth_for_result["layer_chain"]
        )
        c_exp, c_disc = st.columns(2, gap="medium")
        with c_exp:
            st.markdown(
                f"""
                <div class="gt-box">
                    <strong>Expected Chain (outer → inner, noise ignored):</strong><br>
                    <code>{html.escape(" → ".join(cmp["truth_normalized"]) or "(none)")}</code>
                </div>
                """,
                unsafe_allow_html=True,
            )
        with c_disc:
            st.markdown(
                f"""
                <div class="gt-box">
                    <strong>Discovered Chain ({html.escape(cmp["category"].upper())}):</strong><br>
                    <code>{html.escape(" → ".join(cmp["discovered_normalized"]) or "(none)")}</code><br>
                    <span style="font-size:0.84rem; color:#0369A1;">
                        Exact match: {cmp["exact_match"]} | Edit distance: {cmp["edit_distance"]} | Matched prefix: {cmp["matched_prefix_length"]}
                    </span>
                </div>
                """,
                unsafe_allow_html=True,
            )


if __name__ == "__main__":
    main()
