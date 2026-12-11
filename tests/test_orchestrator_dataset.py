"""Dataset evaluation test across all 60 M2 malicious_like samples."""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

from descrypt.orchestrator import compare_chain, unpack

_ROOT = Path(__file__).resolve().parent.parent
_DATASET_DIR = _ROOT / "dataset"
_MANIFEST_PATH = _DATASET_DIR / "ground_truth.json"
_FAILURES_PATH = _ROOT / "eval" / "m4_failures.json"


def test_orchestrator_on_m2_dataset_and_write_failures() -> None:
    assert _MANIFEST_PATH.exists(), "Run `python -m descrypt.generator.cli --seed 42` first."
    manifest = json.loads(_MANIFEST_PATH.read_text(encoding="utf-8"))
    malicious_samples = [
        s for s in manifest["samples"] if s["label"] == "malicious_like"
    ]
    assert len(malicious_samples) == 60

    tier_stats: dict[str, list[dict]] = defaultdict(list)
    failures: list[dict] = []

    for entry in malicious_samples:
        sample_path = _DATASET_DIR / entry["file_path"]
        raw_bytes = sample_path.read_bytes()
        result = unpack(raw_bytes)
        cmp = compare_chain(result.chain.chain_names(), entry["layer_chain"])

        tier_stats[entry["difficulty"]].append(
            {
                "success": result.success,
                "exact_or_equiv": cmp["category"] in {"exact", "equivalent"},
                "exact": cmp["exact_match"],
                "layers": result.layers_peeled,
                "elapsed_ms": result.total_elapsed_ms,
            }
        )

        if not result.success or cmp["category"] not in {"exact", "equivalent"}:
            failures.append(
                {
                    "sample_id": entry["sample_id"],
                    "difficulty": entry["difficulty"],
                    "language": entry["language"],
                    "cross_language": entry["cross_language"],
                    "expected_chain_inner_to_outer": [
                        l["name"] for l in entry["layer_chain"]
                    ],
                    "expected_chain_outer_to_inner": cmp["truth_normalized"],
                    "discovered_chain": result.chain.chain_names(),
                    "compare_category": cmp["category"],
                    "stop_reason": result.stop_reason.value,
                    "success": result.success,
                    "final_readability": result.final_readability,
                }
            )

    _FAILURES_PATH.parent.mkdir(parents=True, exist_ok=True)
    _FAILURES_PATH.write_text(
        json.dumps(
            {
                "total_malicious_like": len(malicious_samples),
                "failure_count": len(failures),
                "failures": failures,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    print("\n=== Milestone 4 Dataset Evaluation (60 malicious_like samples) ===")
    print(
        f"{'Tier':<8} | {'Count':>5} | {'Success%':>8} | {'Exact/Eq%':>9} | "
        f"{'Exact%':>7} | {'AvgLayers':>9} | {'AvgTime(ms)':>11}"
    )
    print("-" * 74)

    summary_rates: dict[str, float] = {}
    for tier in ("easy", "medium", "hard"):
        rows = tier_stats[tier]
        n = len(rows)
        succ_rate = sum(1 for r in rows if r["success"]) / n
        eq_rate = sum(1 for r in rows if r["exact_or_equiv"]) / n
        ex_rate = sum(1 for r in rows if r["exact"]) / n
        avg_layers = sum(r["layers"] for r in rows) / n
        avg_ms = sum(r["elapsed_ms"] for r in rows) / n
        summary_rates[tier] = succ_rate
        print(
            f"{tier:<8} | {n:>5} | {succ_rate*100:>7.1f}% | {eq_rate*100:>8.1f}% | "
            f"{ex_rate*100:>6.1f}% | {avg_layers:>9.2f} | {avg_ms:>11.1f}"
        )

    assert _FAILURES_PATH.exists()

    # Sensible floor assertions:
    # - Easy (1 layer) should unpack reliably (>= 85%).
    # - Medium (2-3 layers, incl. cross-language) should unpack >= 60%.
    # - Hard (4-5 layers + junk + var renaming) should still unpack >= 40%.
    assert summary_rates["easy"] >= 0.85
    assert summary_rates["medium"] >= 0.60
    assert summary_rates["hard"] >= 0.40
