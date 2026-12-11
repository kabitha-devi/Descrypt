"""Unit tests for baselines comparison on multi-layer samples."""

from __future__ import annotations

from pathlib import Path

from descrypt.evaluation.baselines import run_baselines
from descrypt.evaluation.datasets import DatasetBundle, load_dataset


def test_full_descrypt_beats_single_pass_base64_on_multilayer_subset() -> None:
    dev = load_dataset(Path("dataset"), name="dev")
    multi_samples = [
        s
        for s in dev.samples
        if s["label"] == "malicious_like" and s["difficulty"] in {"medium", "hard"}
    ][:8]
    bundle = DatasetBundle(
        name="multi_sub",
        seed=42,
        root_dir=dev.root_dir,
        samples=multi_samples,
        payload_texts=dev.payload_texts,
    )

    res = run_baselines(bundle, seed=42)
    table = res["comparison_table"]
    full_row = next(r for r in table if "DeScrypt" in r["name"])
    base_a = next(r for r in table if "Baseline A" in r["name"])

    assert (
        full_row["clean_terminal_payload_rate"]["rate"]
        > base_a["clean_terminal_payload_rate"]["rate"]
    )
