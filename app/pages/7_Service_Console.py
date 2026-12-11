"""Read-only Streamlit Service Console page for Milestone 7."""

from __future__ import annotations

import html
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import httpx
import streamlit as st

_ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(_ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(_ROOT_DIR))

from descrypt.service.config import ServiceConfig


def _inject_console_css() -> None:
    st.markdown(
        """
        <style>
        .stApp { background-color: #F0F9FF; color: #0C4A6E; }
        .block-container { max-width: 1120px; padding-top: 2rem; padding-bottom: 3rem; }
        .sc-header {
            display: flex; align-items: center; justify-content: space-between;
            flex-wrap: wrap; gap: 0.75rem; margin-bottom: 1rem;
        }
        .sc-title { font-size: 2.05rem; font-weight: 800; color: #0C4A6E; margin: 0; }
        .sc-subtitle { color: #0369A1; font-size: 0.98rem; margin: 0.2rem 0 0 0; }
        .safety-pill {
            display: inline-flex; align-items: center; gap: 0.45rem;
            background-color: #E0F2FE; color: #0369A1; border: 1px solid #7DD3FC;
            border-radius: 999px; padding: 0.4rem 0.95rem; font-size: 0.88rem; font-weight: 600;
        }
        .stat-card {
            background-color: #FFFFFF; border: 1px solid #BAE6FD; border-radius: 16px;
            padding: 1rem 1.1rem; box-shadow: 0 3px 12px rgba(14, 116, 144, 0.06);
        }
        .stat-label { font-size: 0.76rem; font-weight: 700; color: #0284C7; text-transform: uppercase; }
        .stat-value { font-size: 1.55rem; font-weight: 800; color: #0C4A6E; margin-top: 0.2rem; }
        </style>
        """,
        unsafe_allow_html=True,
    )


def _render_card(title: str, value: str) -> None:
    st.markdown(
        f"""
        <div class="stat-card">
            <div class="stat-label">{html.escape(title)}</div>
            <div class="stat-value">{html.escape(value)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def _fetch_service_status(cfg: ServiceConfig) -> dict[str, Any]:
    base_url = f"http://{cfg.host}:{cfg.port}"
    result: dict[str, Any] = {
        "online": False,
        "version": "-",
        "items": [],
        "audit": [],
        "error": None,
    }
    token = (
        cfg.token_path.read_text(encoding="utf-8").strip()
        if cfg.token_path.exists()
        else ""
    )
    try:
        with httpx.Client(base_url=base_url, timeout=3.0) as client:
            h_res = client.get("/health")
            if h_res.status_code == 200:
                result["online"] = True
                result["version"] = h_res.json().get("version", "?")
            if token:
                headers = {"Authorization": f"Bearer {token}"}
                i_res = client.get("/v1/items?limit=200", headers=headers)
                if i_res.status_code == 200:
                    result["items"] = i_res.json().get("items", [])
                a_res = client.get("/v1/audit?limit=100", headers=headers)
                if a_res.status_code == 200:
                    result["audit"] = a_res.json().get("entries", [])
    except httpx.HTTPError as exc:
        result["error"] = f"Service offline ({type(exc).__name__})."
    return result


def main() -> None:
    st.set_page_config(page_title="DeScrypt — Service Console", page_icon="🔒", layout="wide")
    _inject_console_css()

    st.markdown(
        """
        <div class="sc-header">
            <div>
                <h1 class="sc-title">Service Console</h1>
                <p class="sc-subtitle">
                    Read-only local quarantine status, verdict counts, disk usage, and audit log
                </p>
            </div>
            <div class="safety-pill">&#128737;&#65039; Static analysis only. Scripts are never executed.</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    cfg = ServiceConfig()
    if st.button("Refresh status"):
        st.rerun()

    status_data = _fetch_service_status(cfg)
    disk_bytes = (
        sum(p.stat().st_size for p in cfg.quarantine_dir.glob("*.blob") if p.is_file())
        if cfg.quarantine_dir.exists()
        else 0
    )

    items = status_data["items"]
    c1, c2, c3, c4 = st.columns(4, gap="medium")
    with c1:
        _render_card(
            "Service Health",
            f"ONLINE (v{status_data['version']})" if status_data["online"] else "OFFLINE",
        )
    with c2:
        _render_card("Quarantined Items", str(len(items)))
    with c3:
        _render_card("Quarantine Disk Usage", f"{disk_bytes / 1024:.1f} KB")
    with c4:
        _render_card("Retention Window", f"{cfg.retention_days} days")

    if not status_data["online"]:
        st.info(
            "Local FastAPI service is not currently running on "
            f"`127.0.0.1:{cfg.port}`. Start it with `python -m descrypt.service.main`."
        )
        return

    state_counts = Counter(item["state"] for item in items)
    verdict_counts = Counter(item.get("verdict") or "UNSCANNED" for item in items)

    col_s, col_v = st.columns(2, gap="medium")
    with col_s:
        st.markdown("### Items by State")
        if state_counts:
            st.bar_chart(dict(state_counts), color="#38BDF8")
        else:
            st.info("No items recorded.")
    with col_v:
        st.markdown("### Items by Verdict")
        if verdict_counts:
            st.bar_chart(dict(verdict_counts), color="#0284C7")
        else:
            st.info("No verdicts recorded.")

    st.markdown("### Quarantined Items (Untrusted Display Metadata)")
    if items:
        st.dataframe(
            [
                {
                    "Item ID": it["item_id"],
                    "State": it["state"],
                    "Verdict": it.get("verdict") or "-",
                    "Score": it.get("score") if it.get("score") is not None else "-",
                    "Size (B)": it["size_bytes"],
                    "Untrusted Name": it["original_filename"],
                    "Source (Defanged)": it["source_url"],
                    "Created": it["created_at"],
                }
                for it in items
            ],
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("Quarantine is empty.")

    st.markdown("### Recent Audit Log")
    audit = status_data["audit"]
    if audit:
        st.dataframe(
            [
                {
                    "ID": row["id"],
                    "Timestamp": row["timestamp"],
                    "Action": row["action"],
                    "Item ID": row.get("item_id") or "-",
                    "Verdict": row.get("verdict") or "-",
                    "Detail": row["detail"],
                }
                for row in audit
            ],
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("No audit entries yet.")


if __name__ == "__main__":
    main()
