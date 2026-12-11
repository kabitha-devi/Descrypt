"""Isolated multiprocessing scan worker with disabled sockets and hard timeouts."""

from __future__ import annotations

import multiprocessing
import os
import socket
import sys
import threading
import re
from multiprocessing.connection import Connection
from pathlib import Path
from typing import Any

from descrypt.analysis import AnalysisConfig, Verdict, analyze
from descrypt.analysis.indicators import defang_value
from descrypt.analysis.reasons import WHAT_TO_DO_BY_VERDICT
from descrypt.service.config import ServiceConfig
from descrypt.service.quarantine import ITEM_ID_RE
from descrypt.service.triage import TriageResult


class WorkerBusyError(Exception):
    """Raised when all concurrent scan worker slots are occupied."""


def disable_network_sockets() -> None:
    """Replace socket entry points so no outbound network call is possible."""

    def _blocked(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("Outbound network sockets are disabled in the DeScrypt scan worker.")

    socket.socket = _blocked  # type: ignore[assignment,misc]
    socket.create_connection = _blocked  # type: ignore[assignment]
    socket.getaddrinfo = _blocked  # type: ignore[assignment]
    socket.gethostbyname = _blocked  # type: ignore[assignment]
    socket.gethostbyaddr = _blocked  # type: ignore[assignment]


def _apply_process_limits(timeout_sec: float) -> None:
    """Apply POSIX resource limits where supported (no-op on Windows)."""
    try:
        import resource  # type: ignore[import-not-found]
    except ImportError:
        return

    cpu_limit = max(2, int(timeout_sec) + 2)
    if hasattr(resource, "RLIMIT_CPU"):
        try:
            resource.setrlimit(resource.RLIMIT_CPU, (cpu_limit, cpu_limit))
        except (OSError, ValueError):
            pass
    if hasattr(resource, "RLIMIT_AS"):
        mem_cap = 1024 * 1024 * 1024  # 1 GB virtual address cap
        try:
            _, hard = resource.getrlimit(resource.RLIMIT_AS)
            target = mem_cap if hard == resource.RLIM_INFINITY else min(mem_cap, hard)
            resource.setrlimit(resource.RLIMIT_AS, (target, target))
        except (OSError, ValueError):
            pass


_RAW_URL_IN_TEXT_RE = re.compile(r"https?://[^\s\"'<>`\)\]]+", re.IGNORECASE)


def _defang_urls_in_text(text: str) -> str:
    return _RAW_URL_IN_TEXT_RE.sub(lambda m: defang_value("url", m.group(0)), text)


def _strip_raw_indicators(report_dict: dict[str, Any]) -> dict[str, Any]:
    """Ensure API/worker payloads never expose raw clickable indicator values or raw URLs."""
    cleaned = dict(report_dict)
    safe_inds: list[dict[str, Any]] = []
    for ind in cleaned.get("indicators", []):
        copy_ind = dict(ind)
        copy_ind.pop("raw_do_not_render", None)
        if "snippet" in copy_ind:
            copy_ind["snippet"] = _defang_urls_in_text(str(copy_ind["snippet"]))
        safe_inds.append(copy_ind)
    cleaned["indicators"] = safe_inds

    safe_reasons: list[dict[str, Any]] = []
    for reason in cleaned.get("reasons", []):
        copy_r = dict(reason)
        copy_r["text"] = _defang_urls_in_text(str(copy_r.get("text", "")))
        copy_r["evidence_snippets"] = [
            _defang_urls_in_text(str(s)) for s in copy_r.get("evidence_snippets", [])
        ]
        safe_reasons.append(copy_r)
    cleaned["reasons"] = safe_reasons

    safe_techs: list[dict[str, Any]] = []
    for tech in cleaned.get("techniques", []):
        copy_t = dict(tech)
        copy_t["evidence_snippets"] = [
            _defang_urls_in_text(str(s)) for s in copy_t.get("evidence_snippets", [])
        ]
        safe_techs.append(copy_t)
    cleaned["techniques"] = safe_techs

    safe_chain: list[dict[str, Any]] = []
    for layer in cleaned.get("chain_summary", []):
        copy_l = dict(layer)
        if "output_preview" in copy_l:
            copy_l["output_preview"] = _defang_urls_in_text(str(copy_l["output_preview"]))
        safe_chain.append(copy_l)
    cleaned["chain_summary"] = safe_chain

    if "final_text_preview" in cleaned:
        cleaned["final_text_preview"] = _defang_urls_in_text(str(cleaned["final_text_preview"]))
    return cleaned


def _safe_failure_report(
    sha256: str,
    size_bytes: int,
    reason_text: str,
    triage: TriageResult | None = None,
) -> dict[str, Any]:
    notes = list(triage.notes) if triage else []
    headline = (
        f"Could not scan: {reason_text}."
        if not (triage and (triage.extension_mismatch or triage.double_extension))
        else f"Could not scan (SUSPICIOUS-LOOKING FILE TYPE): {reason_text}."
    )
    reasons = [
        {
            "text": reason_text,
            "evidence_ids": ["could_not_scan"],
            "evidence_snippets": notes or [reason_text],
        }
    ]
    for idx, note in enumerate(notes, start=1):
        reasons.append(
            {
                "text": note,
                "evidence_ids": [f"triage:{triage.flags[idx - 1] if triage and idx - 1 < len(triage.flags) else 'note'}"],
                "evidence_snippets": [note],
            }
        )
    return {
        "verdict": Verdict.COULD_NOT_SCAN.value,
        "score": 0,
        "score_items": [{"id": "could_not_scan", "points": 0, "label": reason_text}],
        "headline": headline,
        "reasons": reasons[:5],
        "what_to_do": WHAT_TO_DO_BY_VERDICT[Verdict.COULD_NOT_SCAN],
        "indicators": [],
        "behaviors": [],
        "techniques": [],
        "chain_summary": [],
        "stop_reason": "COULD_NOT_SCAN",
        "languages": [],
        "metadata": {"sha256": sha256, "size_bytes": size_bytes},
        "final_text_preview": "",
    }


def _worker_entrypoint(
    item_id: str,
    quarantine_dir_str: str,
    lab_mode: bool,
    timeout_sec: float,
    conn: Connection,
    test_mode: str = "normal",
) -> None:
    """Child process entry point: locks sockets, reads blob, runs M5 analyze()."""
    try:
        disable_network_sockets()
        _apply_process_limits(timeout_sec)

        if test_mode == "hang":
            import time

            time.sleep(max(5.0, timeout_sec + 5.0))
        elif test_mode == "crash":
            os._exit(1)
        elif test_mode == "test_socket":
            socket.socket()

        if not ITEM_ID_RE.fullmatch(item_id):
            raise ValueError("Invalid item ID.")

        qdir = Path(quarantine_dir_str).resolve()
        blob_path = (qdir / f"{item_id}.blob").resolve()
        if blob_path.parent != qdir or not blob_path.exists():
            raise FileNotFoundError("Quarantine blob missing.")

        raw_bytes = blob_path.read_bytes()
        report = analyze(raw_bytes, config=AnalysisConfig(lab_mode=lab_mode))
        conn.send({"ok": True, "report": _strip_raw_indicators(report.to_dict())})
    except Exception as exc:
        try:
            conn.send({"ok": False, "error": str(exc)})
        except Exception:
            pass
    finally:
        try:
            conn.close()
        except Exception:
            pass


class WorkerPool:
    """Bounded concurrent worker launcher using multiprocessing 'spawn'."""

    def __init__(self, config: ServiceConfig) -> None:
        self.config = config
        self._sem = threading.BoundedSemaphore(config.max_concurrent_workers)
        self._ctx = multiprocessing.get_context("spawn")

    def scan_item(
        self,
        item_id: str,
        triage: TriageResult,
        *,
        test_mode: str = "normal",
    ) -> dict[str, Any]:
        """Run isolated analysis or return COULD_NOT_SCAN for non-script files."""
        if not triage.is_script_candidate and test_mode == "normal":
            return _safe_failure_report(
                triage.sha256,
                triage.size_bytes,
                "unsupported file type",
                triage=triage,
            )

        acquired = self._sem.acquire(timeout=0.35)
        if not acquired:
            raise WorkerBusyError("Scan worker pool is busy; retry shortly.")

        parent_conn, child_conn = self._ctx.Pipe(duplex=False)
        proc = self._ctx.Process(
            target=_worker_entrypoint,
            args=(
                item_id,
                str(self.config.quarantine_dir),
                self.config.lab_mode,
                self.config.scan_timeout_sec,
                child_conn,
                test_mode,
            ),
            daemon=True,
        )

        try:
            proc.start()
            child_conn.close()
            proc.join(timeout=self.config.scan_timeout_sec)

            if proc.is_alive():
                proc.terminate()
                proc.join(timeout=2.0)
                if proc.is_alive() and hasattr(proc, "kill"):
                    proc.kill()
                    proc.join(timeout=1.0)
                return _safe_failure_report(
                    triage.sha256,
                    triage.size_bytes,
                    "analysis did not finish safely (timeout)",
                    triage=triage,
                )

            if proc.exitcode != 0 or not parent_conn.poll(timeout=0.5):
                return _safe_failure_report(
                    triage.sha256,
                    triage.size_bytes,
                    "analysis did not finish safely",
                    triage=triage,
                )

            msg = parent_conn.recv()
            if not msg.get("ok"):
                return _safe_failure_report(
                    triage.sha256,
                    triage.size_bytes,
                    "analysis did not finish safely",
                    triage=triage,
                )
            return msg["report"]
        except Exception:
            if proc.is_alive():
                proc.terminate()
            return _safe_failure_report(
                triage.sha256,
                triage.size_bytes,
                "analysis did not finish safely",
                triage=triage,
            )
        finally:
            try:
                parent_conn.close()
            except Exception:
                pass
            self._sem.release()
