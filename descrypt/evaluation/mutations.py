"""Semantics-preserving outermost-layer mutations for robustness evaluation."""

from __future__ import annotations

import random
import re
from typing import Any, Callable

from descrypt.decoders.base import bytes_to_text_safe
from descrypt.evaluation.datasets import DatasetBundle
from descrypt.evaluation.metrics import bootstrap_ci
from descrypt.orchestrator import OrchestratorConfig, StopReason, unpack

_B64_LITERAL_RE = re.compile(r"\"([A-Za-z0-9+/]{40,}={0,2})\"")
_PS_KEYWORDS_RE = re.compile(
    r"\b(?:function|param|Write-Host|Write-Output|Write-Verbose|"
    r"ForEach-Object|Where-Object|return)\b",
    re.IGNORECASE,
)


def _normalize_ws(text: str) -> str:
    return " ".join(text.strip().split())


def mutate_extra_whitespace(text: str, language: str, rng: random.Random) -> str:
    lines = text.splitlines()
    padded = ["  " + line + "   " for line in lines]
    return "\n\n" + "\n\n".join(padded) + "\n\n"


def mutate_crlf(text: str, language: str, rng: random.Random) -> str:
    return text.replace("\r\n", "\n").replace("\n", "\r\n")


def mutate_wrap_base64_76(text: str, language: str, rng: random.Random) -> str:
    def _wrap(match: re.Match[str]) -> str:
        blob = match.group(1)
        lines = [blob[i : i + 76] for i in range(0, len(blob), 76)]
        return '"' + "\n".join(lines) + '"'

    return _B64_LITERAL_RE.sub(_wrap, text)


def mutate_ps_keyword_case(text: str, language: str, rng: random.Random) -> str:
    if language != "powershell":
        return text

    def _toggle(match: re.Match[str]) -> str:
        word = match.group(0)
        return "".join(
            ch.upper() if rng.random() < 0.5 else ch.lower() for ch in word
        )

    return _PS_KEYWORDS_RE.sub(_toggle, text)


def mutate_insert_comments(text: str, language: str, rng: random.Random) -> str:
    prefix = "// Static audit wrapper comment\n" if language == "javascript" else "# Static audit wrapper comment\n"
    suffix = "\n// End static note" if language == "javascript" else "\n# End static note"
    return prefix + text + suffix


def mutate_utf8_bom(text: str, language: str, rng: random.Random) -> str:
    return "\ufeff" + text


MUTATIONS: dict[str, Callable[[str, str, random.Random], str]] = {
    "extra_whitespace": mutate_extra_whitespace,
    "crlf_line_endings": mutate_crlf,
    "wrapped_base64_76": mutate_wrap_base64_76,
    "ps_keyword_case": mutate_ps_keyword_case,
    "inserted_comments": mutate_insert_comments,
    "utf8_bom": mutate_utf8_bom,
}


def run_mutations(
    bundle: DatasetBundle,
    baseline_records: list[dict[str, Any]],
    seed: int = 1337,
) -> list[dict[str, Any]]:
    """Run outermost mutations in memory over originally successful TEST samples."""
    successful_ids = {
        r["sample_id"]
        for r in baseline_records
        if r["label"] == "malicious_like" and r["clean_terminal_payload"]
    }
    target_entries = [
        e for e in bundle.samples if e["sample_id"] in successful_ids
    ]

    rng = random.Random(seed)
    cfg = OrchestratorConfig()
    report_rows: list[dict[str, Any]] = []

    for mut_name, mut_fn in MUTATIONS.items():
        retained_flags: list[int] = []
        for entry in target_entries:
            if mut_name == "ps_keyword_case" and entry["language"] != "powershell":
                continue
            raw_text = (bundle.root_dir / entry["file_path"]).read_text(encoding="utf-8")
            mutated_text = mut_fn(raw_text, entry["language"], rng)
            if mut_name == "wrapped_base64_76" and mutated_text == raw_text:
                # Only evaluate wrapped_base64_76 on samples that actually had a wrap-eligible literal
                continue

            res = unpack(mutated_text.encode("utf-8"), config=cfg)
            orig_text = bundle.payload_texts.get(entry.get("original_payload_id", ""), "")
            final_text = bytes_to_text_safe(res.final_bytes)
            ok = (
                res.stop_reason == StopReason.TERMINAL_PAYLOAD
                and bool(orig_text)
                and _normalize_ws(final_text) == _normalize_ws(orig_text)
            )
            retained_flags.append(1 if ok else 0)

        ci = bootstrap_ci(retained_flags, seed=seed)
        report_rows.append(
            {
                "mutation": mut_name,
                "tested_n": ci["n"],
                "retained_count": sum(retained_flags),
                "retention_rate": ci["rate"],
                "ci_low": ci["ci_low"],
                "ci_high": ci["ci_high"],
                "low_sample_size": ci["low_sample_size"],
            }
        )

    return report_rows
