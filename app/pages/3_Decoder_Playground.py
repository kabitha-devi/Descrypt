"""Streamlit Decoder Playground page for DeScrypt Milestone 3."""

from __future__ import annotations

import base64
import html
import json
import sys
from pathlib import Path

import streamlit as st

_ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(_ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(_ROOT_DIR))

from descrypt.decoders import (
    DecodeResult,
    bytes_to_text_safe,
    explain_readability,
    get_all_decoders,
    score_readability,
)

_PS_ENC_DEMO = base64.b64encode(
    'Write-Host "Hello from http://example.com/status"'.encode("utf-16le")
).decode("ascii")

_PLAYGROUND_SAMPLES: dict[str, str] = {
    "PS -EncodedCommand": (
        f'powershell.exe -NoProfile -EncodedCommand "{_PS_ENC_DEMO}"'
    ),
    "JS Char-Code Array": (
        'const banner = String.fromCharCode(99, 111, 110, 115, 111, 108, 101, 46, '
        '108, 111, 103, 40, 34, 104, 116, 116, 112, 58, 47, 47, 101, 120, 97, '
        '109, 112, 108, 101, 46, 99, 111, 109, 34, 41, 59);'
    ),
    "Plain English (Control)": (
        "This is ordinary English prose mentioning example.com with no encoding."
    ),
}


def _inject_playground_css() -> None:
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
        .pg-header {
            display: flex;
            align-items: center;
            justify-content: space-between;
            flex-wrap: wrap;
            gap: 0.75rem;
            margin-bottom: 0.9rem;
        }
        .pg-title {
            font-size: 2.05rem;
            font-weight: 800;
            color: #0C4A6E;
            margin: 0;
        }
        .pg-subtitle {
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
        .metric-card {
            background-color: #FFFFFF;
            border: 1px solid #BAE6FD;
            border-radius: 14px;
            padding: 0.85rem 0.95rem;
            box-shadow: 0 2px 10px rgba(14, 116, 144, 0.05);
            margin-bottom: 0.65rem;
        }
        .metric-card-title {
            font-size: 0.76rem;
            font-weight: 700;
            color: #0284C7;
            text-transform: uppercase;
            letter-spacing: 0.04em;
            margin-bottom: 0.2rem;
        }
        .metric-card-value {
            font-size: 1.35rem;
            font-weight: 800;
            color: #0C4A6E;
        }
        .highlight-box {
            background-color: #FFFFFF;
            border: 1px solid #BAE6FD;
            border-radius: 12px;
            padding: 0.85rem 1rem;
            font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
            font-size: 0.86rem;
            white-space: pre-wrap;
            word-break: break-word;
            color: #0C4A6E;
        }
        .blob-highlight {
            background-color: #BAE6FD;
            color: #0C4A6E;
            border-bottom: 2px solid #0284C7;
            border-radius: 4px;
            padding: 0.05rem 0.15rem;
            font-weight: 700;
        }
        .stTextArea textarea {
            background-color: #FFFFFF !important;
            color: #0C4A6E !important;
            border: 1.5px solid #7DD3FC !important;
            border-radius: 14px !important;
            font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace !important;
            font-size: 0.9rem !important;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def _render_metric_card(title: str, value: str) -> None:
    st.markdown(
        f"""
        <div class="metric-card">
            <div class="metric-card-title">{html.escape(title)}</div>
            <div class="metric-card-value">{html.escape(value)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def _render_highlighted_span(source_text: str, span: tuple[int, int] | None) -> str:
    """Render input text as safe escaped HTML with the matched span highlighted."""
    if span is None:
        return (
            '<div class="highlight-box">'
            f'<span class="blob-highlight">{html.escape(source_text)}</span>'
            "</div>"
        )
    start, end = span
    start = max(0, min(start, len(source_text)))
    end = max(start, min(end, len(source_text)))
    before = html.escape(source_text[:start])
    matched = html.escape(source_text[start:end])
    after = html.escape(source_text[end:])
    return (
        '<div class="highlight-box">'
        f'{before}<span class="blob-highlight">{matched}</span>{after}'
        "</div>"
    )


def main() -> None:
    st.set_page_config(
        page_title="DeScrypt — Decoder Playground",
        page_icon="🧩",
        layout="wide",
    )
    _inject_playground_css()

    st.markdown(
        """
        <div class="pg-header">
            <div>
                <h1 class="pg-title">Decoder Playground</h1>
                <p class="pg-subtitle">
                    Test individual static decoders, inspect matched spans, and view readability scores
                </p>
            </div>
            <div class="safety-pill">
                &#128737;&#65039; Static analysis only. Scripts are never executed.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if "pg_input" not in st.session_state:
        st.session_state["pg_input"] = ""

    st.caption("Load a quick harmless sample or paste arbitrary text below:")
    sample_cols = st.columns(len(_PLAYGROUND_SAMPLES))
    for col, (label, snippet) in zip(sample_cols, _PLAYGROUND_SAMPLES.items()):
        with col:
            if st.button(label, use_container_width=True):
                st.session_state["pg_input"] = snippet
                st.session_state["pg_last_input"] = snippet

    raw_text = st.text_area(
        "Input text to decode",
        key="pg_input",
        height=170,
        placeholder="Paste Base64, -EncodedCommand, hex, %XX URL, char codes, concatenation, or XOR text...",
    )

    all_decoders = get_all_decoders()
    decoder_names = [d.name for d in all_decoders]
    selected_names = st.multiselect(
        "Active decoders",
        options=decoder_names,
        default=decoder_names,
    )

    if st.button("Run decoders", type="primary"):
        st.session_state["pg_last_input"] = raw_text

    target_text = st.session_state.get("pg_last_input")
    if target_text is None:
        return

    st.divider()
    input_bytes = target_text.encode("utf-8", errors="replace")

    st.markdown("### Input Readability Baseline")
    input_sub = explain_readability(input_bytes)
    r_cols = st.columns(6, gap="small")
    labels = [
        ("Overall", f"{input_sub['overall']:.1f}"),
        ("Printable", f"{input_sub['printable_ratio']:.1f}%"),
        ("Valid UTF-8", f"{input_sub['valid_encoding_ratio']:.1f}%"),
        ("Tokens", f"{input_sub['token_score']:.1f}"),
        ("Entropy", f"{input_sub['entropy_score']:.1f}"),
        ("Balance", f"{input_sub['balance_score']:.1f}"),
    ]
    for col, (title, val) in zip(r_cols, labels):
        with col:
            _render_metric_card(title, val)

    selected_decoders = [d for d in all_decoders if d.name in selected_names]
    all_candidates: list[DecodeResult] = []
    for dec in selected_decoders:
        all_candidates.extend(dec.find_candidates(input_bytes))

    all_candidates.sort(key=lambda item: (-item.confidence, item.decoder_name))

    st.markdown("### Decoder Candidates")
    if not all_candidates:
        st.info("No plausible encoded layers detected by the selected decoders.")
        return

    table_rows = [
        {
            "Decoder": cand.decoder_name,
            "Confidence": cand.confidence,
            "Readability": score_readability(cand.output),
            "Params": json.dumps(cand.params, sort_keys=True),
            "Span": f"{cand.span[0]}:{cand.span[1]}" if cand.span else "Whole input",
        }
        for cand in all_candidates
    ]
    st.dataframe(table_rows, use_container_width=True, hide_index=True)

    st.markdown("### Inspect Candidate Outputs")
    for idx, cand in enumerate(all_candidates, start=1):
        cand_read = explain_readability(cand.output)
        span_desc = f"{cand.span[0]}:{cand.span[1]}" if cand.span else "whole input"
        header = (
            f"#{idx} — {cand.decoder_name} | confidence {cand.confidence}/100 | "
            f"readability {cand_read['overall']:.1f}/100 | span {span_desc}"
        )
        with st.expander(header, expanded=(idx == 1)):
            c_left, c_right = st.columns(2, gap="medium")
            with c_left:
                st.markdown("**Decoded Output (Static Text Only)**")
                st.code(bytes_to_text_safe(cand.output), language="text")
                if cand.notes:
                    st.caption("Notes: " + " ".join(cand.notes))
            with c_right:
                st.markdown("**Matched Blob Highlighted in Input**")
                st.markdown(
                    _render_highlighted_span(target_text, cand.span),
                    unsafe_allow_html=True,
                )

            st.markdown("**Output Readability Sub-Scores**")
            m_cols = st.columns(6, gap="small")
            sub_items = [
                ("Overall", f"{cand_read['overall']:.1f}"),
                ("Printable", f"{cand_read['printable_ratio']:.1f}%"),
                ("Valid UTF-8", f"{cand_read['valid_encoding_ratio']:.1f}%"),
                ("Tokens", f"{cand_read['token_score']:.1f}"),
                ("Entropy", f"{cand_read['entropy_score']:.1f}"),
                ("Balance", f"{cand_read['balance_score']:.1f}"),
            ]
            for col, (title, val) in zip(m_cols, sub_items):
                with col:
                    _render_metric_card(title, val)


if __name__ == "__main__":
    main()
