"""Streamlit light-theme UI shell for DeScrypt static script analysis."""

from __future__ import annotations

import html
import sys
from pathlib import Path

import streamlit as st

# Ensure repository root is importable when launched via `streamlit run app/ui.py`.
_ROOT_DIR = Path(__file__).resolve().parent.parent
if str(_ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(_ROOT_DIR))

from descrypt.detect import detect_language
from descrypt.fingerprint import compute_fingerprint
from descrypt.models import DetectionResult, FingerprintResult

_BADGE_STYLES: dict[str, tuple[str, str, str]] = {
    "javascript": ("#FEF3C7", "#92400E", "#F59E0B"),
    "powershell": ("#DBEAFE", "#1E40AF", "#3B82F6"),
    "mixed": ("#EDE9FE", "#5B21B6", "#8B5CF6"),
    "unknown": ("#E2E8F0", "#334155", "#94A3B8"),
}

_SAMPLE_SNIPPETS: dict[str, str] = {
    "Clean PowerShell": (
        "param([string]$Target = 'example.com')\n"
        "$message = \"Checking status for $Target\"\n"
        "Write-Output $message\n"
    ),
    "Obfuscated JS": (
        "const _0x4a1f = \"\\x48\\x65\\x6c\\x6c\\x6f\\x20\\x65\\x78\\x61\\x6d\\x70\\x6c\\x65\";\n"
        "const decoded = atob(\"aHR0cHM6Ly9leGFtcGxlLmNvbS9oZWxsby13b3JsZA==\");\n"
        "console.log(String.fromCharCode(72, 101, 108, 108, 111), decoded);\n"
    ),
    "Mixed (JS -> PowerShell)": (
        "const shell = new ActiveXObject(\"WScript.Shell\");\n"
        "const psCmd = \"powershell -NoProfile -EncodedCommand U3RhcnQtU2xlZXAgLXMgMTI7IFdyaXRlLUhvc3QgImV4YW1wbGUuY29tIg==\";\n"
        "console.log(psCmd);\n"
    ),
}


def _inject_custom_css() -> None:
    """Apply clean, rounded, spacious sky-blue light theme styling."""
    st.markdown(
        """
        <style>
        .stApp {
            background-color: #F0F9FF;
            color: #0C4A6E;
        }
        .block-container {
            max-width: 1020px;
            padding-top: 2.2rem;
            padding-bottom: 3rem;
        }
        .descrypt-header {
            display: flex;
            align-items: center;
            justify-content: space-between;
            flex-wrap: wrap;
            gap: 0.75rem;
            margin-bottom: 0.5rem;
        }
        .descrypt-title {
            font-size: 2.25rem;
            font-weight: 800;
            letter-spacing: -0.02em;
            color: #0C4A6E;
            margin: 0;
        }
        .descrypt-subtitle {
            color: #0369A1;
            font-size: 1rem;
            margin-top: 0.15rem;
            margin-bottom: 1.1rem;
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
        .sky-card {
            background-color: #FFFFFF;
            border: 1px solid #BAE6FD;
            border-radius: 16px;
            padding: 1.25rem 1.35rem;
            box-shadow: 0 4px 14px rgba(14, 116, 144, 0.06);
            margin-bottom: 1rem;
        }
        .card-label {
            font-size: 0.8rem;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            color: #0284C7;
            margin-bottom: 0.55rem;
        }
        .lang-badge {
            display: inline-block;
            padding: 0.35rem 0.95rem;
            border-radius: 999px;
            font-weight: 700;
            font-size: 1.05rem;
            letter-spacing: 0.02em;
        }
        .metric-card {
            background-color: #FFFFFF;
            border: 1px solid #BAE6FD;
            border-radius: 14px;
            padding: 0.95rem 1rem;
            box-shadow: 0 2px 10px rgba(14, 116, 144, 0.05);
            text-align: left;
            margin-bottom: 0.75rem;
        }
        .metric-card-title {
            font-size: 0.78rem;
            font-weight: 600;
            color: #0369A1;
            margin-bottom: 0.25rem;
        }
        .metric-card-value {
            font-size: 1.45rem;
            font-weight: 800;
            color: #0C4A6E;
        }
        .stTextArea textarea {
            background-color: #FFFFFF !important;
            color: #0C4A6E !important;
            border: 1.5px solid #7DD3FC !important;
            border-radius: 14px !important;
            font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace !important;
            font-size: 0.9rem !important;
        }
        .stButton > button {
            border-radius: 12px !important;
            font-weight: 700 !important;
            padding: 0.5rem 1.4rem !important;
        }
        div[data-testid="stDataFrame"] {
            border: 1px solid #BAE6FD;
            border-radius: 14px;
            overflow: hidden;
            background-color: #FFFFFF;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def _render_language_badge(detection: DetectionResult) -> str:
    """Return HTML for the detected language badge and optional mixed-layer details."""
    bg, fg, border = _BADGE_STYLES.get(
        detection.label, _BADGE_STYLES["unknown"]
    )
    label_text = html.escape(detection.label.upper())
    badge_html = (
        f'<span class="lang-badge" style="background:{bg}; color:{fg}; '
        f'border:1.5px solid {border};">{label_text}</span>'
    )
    mixed_html = ""
    if detection.mixed_layers is not None:
        outer = html.escape(detection.mixed_layers.outer_language.title())
        embedded = html.escape(detection.mixed_layers.embedded_language.title())
        reason = html.escape(detection.mixed_layers.reason)
        mixed_html = (
            f'<div style="margin-top:0.65rem; font-size:0.9rem; color:#0C4A6E;">'
            f"<strong>Outer layer:</strong> {outer} &nbsp;|&nbsp; "
            f"<strong>Embedded:</strong> {embedded}<br>"
            f'<span style="color:#0369A1; font-size:0.84rem;">{reason}</span>'
            f"</div>"
        )
    return badge_html + mixed_html


def _render_gauge_svg(score: int) -> str:
    """Render a semicircular SVG gauge for the 0-100 obfuscation likelihood score."""
    clamped = max(0, min(100, score))
    arc_length = 188.5  # Half-circumference for r=60 (pi * 60)
    filled = arc_length * (clamped / 100.0)
    if clamped >= 65:
        stroke = "#EF4444"
        tier = "High Likelihood"
    elif clamped >= 30:
        stroke = "#F59E0B"
        tier = "Moderate Likelihood"
    else:
        stroke = "#0EA5E9"
        tier = "Low Likelihood"

    return f"""
    <div style="display:flex; flex-direction:column; align-items:center; justify-content:center;">
      <svg width="180" height="108" viewBox="0 0 160 98" aria-label="Obfuscation likelihood gauge">
        <path d="M 20 82 A 60 60 0 0 1 140 82"
              fill="none" stroke="#E0F2FE" stroke-width="14" stroke-linecap="round"/>
        <path d="M 20 82 A 60 60 0 0 1 140 82"
              fill="none" stroke="{stroke}" stroke-width="14" stroke-linecap="round"
              stroke-dasharray="{filled:.1f} {arc_length:.1f}"/>
        <text x="80" y="68" text-anchor="middle" font-size="24" font-weight="800" fill="#0C4A6E">
          {clamped}%
        </text>
        <text x="80" y="88" text-anchor="middle" font-size="11" font-weight="600" fill="#0369A1">
          {tier}
        </text>
      </svg>
    </div>
    """


def _render_metric_card(title: str, value: str) -> None:
    """Render a compact sky-blue rounded metric card."""
    st.markdown(
        f"""
        <div class="metric-card">
            <div class="metric-card-title">{html.escape(title)}</div>
            <div class="metric-card-value">{html.escape(value)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def _render_results(detection: DetectionResult, fingerprint: FingerprintResult) -> None:
    """Render detection summary, likelihood gauge, fingerprint cards, and evidence table."""
    col_lang, col_gauge = st.columns([1.25, 1.0], gap="medium")

    with col_lang:
        st.markdown(
            f"""
            <div class="sky-card">
                <div class="card-label">Detected Language</div>
                {_render_language_badge(detection)}
                <div style="margin-top:0.9rem; font-size:0.88rem; color:#0369A1;">
                    JS Score: <strong>{detection.scores.get('javascript', 0.0):.1f}</strong>
                    &nbsp;&bull;&nbsp;
                    PowerShell Score: <strong>{detection.scores.get('powershell', 0.0):.1f}</strong>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        st.markdown(
            f"**Detection Confidence:** `{detection.confidence}%`"
        )
        st.progress(detection.confidence / 100.0)

    with col_gauge:
        st.markdown(
            f"""
            <div class="sky-card">
                <div class="card-label">Obfuscation Likelihood</div>
                {_render_gauge_svg(fingerprint.obfuscation_likelihood)}
                <div style="margin-top:0.4rem; font-size:0.86rem; color:#0369A1; text-align:center;">
                    {html.escape(fingerprint.explanation)}
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.markdown("### Obfuscation Fingerprint Metrics")
    row1 = st.columns(3, gap="medium")
    with row1[0]:
        _render_metric_card("Shannon Entropy", f"{fingerprint.entropy:.3f}")
    with row1[1]:
        _render_metric_card("Non-Alnum Ratio", f"{fingerprint.non_alnum_ratio:.1%}")
    with row1[2]:
        _render_metric_card("Longest String Literal", f"{fingerprint.longest_string_length} chars")

    row2 = st.columns(3, gap="medium")
    with row2[0]:
        _render_metric_card("Long Base64 Blobs", str(fingerprint.base64_blob_count))
    with row2[1]:
        _render_metric_card("Escape Sequences", str(fingerprint.escape_sequence_count))
    with row2[2]:
        _render_metric_card("Avg Line Length", f"{fingerprint.avg_line_length:.1f} chars")

    st.markdown("### Matched Evidence Signals")
    if detection.evidence:
        rows = [
            {
                "Signal": ev.name,
                "Language": ev.language,
                "Weight": ev.weight,
                "Matched Snippet": ev.matched_snippet,
            }
            for ev in detection.evidence
        ]
        st.dataframe(rows, use_container_width=True, hide_index=True)
    else:
        st.info("No language signals matched in the provided text.")


def main() -> None:
    st.set_page_config(
        page_title="DeScrypt — Static Script Analyzer",
        page_icon="🔍",
        layout="wide",
        initial_sidebar_state="collapsed",
    )
    _inject_custom_css()

    st.markdown(
        """
        <div class="descrypt-header">
            <div>
                <h1 class="descrypt-title">DeScrypt</h1>
                <p class="descrypt-subtitle">
                    Static language detection and obfuscation fingerprinting for JavaScript and PowerShell
                </p>
            </div>
            <div class="safety-pill">
                &#128737;&#65039; Static analysis only. Scripts are never executed.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if "script_input" not in st.session_state:
        st.session_state["script_input"] = ""

    st.caption("Load a harmless example snippet or paste your own text below:")
    sample_cols = st.columns(len(_SAMPLE_SNIPPETS))
    for col, (label, snippet) in zip(sample_cols, _SAMPLE_SNIPPETS.items()):
        with col:
            if st.button(label, use_container_width=True):
                st.session_state["script_input"] = snippet
                st.session_state["last_analyzed"] = snippet

    script_text = st.text_area(
        "Paste script content",
        key="script_input",
        height=200,
        placeholder="Paste JavaScript, PowerShell, or mixed script text here...",
    )

    analyze_clicked = st.button("Analyze", type="primary")
    if analyze_clicked:
        st.session_state["last_analyzed"] = script_text

    target_text = st.session_state.get("last_analyzed")
    if target_text is not None:
        st.divider()
        detection = detect_language(target_text)
        fingerprint = compute_fingerprint(target_text)
        _render_results(detection, fingerprint)


if __name__ == "__main__":
    main()
