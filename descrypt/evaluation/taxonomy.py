"""Failure cause taxonomy classification using recorded evaluation metadata."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from descrypt.orchestrator.chain_compare import M2_TO_M3_LAYER_MAP

TAXONOMY_CAUSES: tuple[str, ...] = (
    "MISSING_DECODER",
    "DECODER_MISS",
    "WRONG_BEAM_CHOICE",
    "READABILITY_MISJUDGED",
    "BUDGET_OR_DEPTH",
    "SCORING_MISS",
    "UNKNOWN",
)


def classify_failure(record: dict[str, Any]) -> str:
    """Assign ONE primary failure cause from existing record fields."""
    truth_layers = [
        name for name in record.get("truth_layer_types", []) if name != "junk_code"
    ]
    for name in truth_layers:
        if name not in M2_TO_M3_LAYER_MAP:
            return "MISSING_DECODER"

    stop_reason = record.get("stop_reason", "")
    layers_peeled = int(record.get("layers_peeled", 0))
    cat = record.get("chain_category", "wrong")

    if stop_reason in {"DEPTH_LIMIT", "TIME_BUDGET", "BYTE_BUDGET"}:
        return "BUDGET_OR_DEPTH"

    if record.get("clean_terminal_payload") and record.get("verdict") == "SAFE":
        return "SCORING_MISS"

    if stop_reason in {"NO_IMPROVEMENT", "LOOP_DETECTED"}:
        return "READABILITY_MISJUDGED"

    if stop_reason == "TERMINAL_PAYLOAD" and not record.get("clean_terminal_payload"):
        return "READABILITY_MISJUDGED"

    if layers_peeled == 0 and stop_reason == "NO_APPLICABLE_DECODER":
        return "DECODER_MISS"

    if layers_peeled > 0 and cat in {"partial", "wrong"}:
        return "WRONG_BEAM_CHOICE"

    return "UNKNOWN"


def build_failure_taxonomy(
    records: list[dict[str, Any]],
    output_path: Path | str = Path("eval/failure_taxonomy.json"),
) -> dict[str, Any]:
    """Classify all failed/partial malicious_like records and save taxonomy JSON."""
    counts: Counter[str] = Counter()
    examples: dict[str, list[dict[str, Any]]] = defaultdict(list)

    failed_records = [
        r
        for r in records
        if r["label"] == "malicious_like"
        and (
            not r["clean_terminal_payload"]
            or r["chain_category"] not in {"exact", "equivalent"}
            or r["verdict"] == "SAFE"
        )
    ]

    for rec in failed_records:
        cause = classify_failure(rec)
        counts[cause] += 1
        if len(examples[cause]) < 10:
            examples[cause].append(
                {
                    "sample_id": rec["sample_id"],
                    "difficulty": rec["difficulty"],
                    "expected": rec["truth_chain_outer_to_inner"],
                    "discovered": rec["discovered_chain"],
                    "stop_reason": rec["stop_reason"],
                    "verdict": rec["verdict"],
                    "score": rec["score"],
                }
            )

    table = [
        {
            "cause": cause,
            "count": counts.get(cause, 0),
            "top_sample_ids": [ex["sample_id"] for ex in examples.get(cause, [])],
        }
        for cause in TAXONOMY_CAUSES
    ]

    payload = {
        "total_malicious_like": sum(1 for r in records if r["label"] == "malicious_like"),
        "total_issues": len(failed_records),
        "table": table,
        "examples_by_cause": {c: examples.get(c, []) for c in TAXONOMY_CAUSES if counts.get(c, 0) > 0},
    }

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return payload
