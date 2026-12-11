"""Unit tests for evaluation runner isolation, JSON records, and determinism."""

from __future__ import annotations

import json
from pathlib import Path

from descrypt.evaluation.datasets import DatasetBundle, load_dataset
from descrypt.evaluation.runner import run_evaluation


def test_runner_isolates_missing_bad_sample_and_writes_jsonl(tmp_path: Path) -> None:
    dev = load_dataset(Path("dataset"), name="dev")
    subset = [
        dev.samples[0],
        {
            "sample_id": "broken_missing_001",
            "file_path": "malicious_like/DOES_NOT_EXIST.js",
            "language": "javascript",
            "label": "malicious_like",
            "difficulty": "easy",
            "layer_chain": [{"name": "base64", "language": "javascript", "params": {}}],
            "original_payload_id": "js_payload_01",
            "planted_indicators": [],
            "cross_language": False,
        },
        dev.samples[-1],
    ]
    bundle = DatasetBundle(
        name="mini_err",
        seed=42,
        root_dir=dev.root_dir,
        samples=subset,
        payload_texts=dev.payload_texts,
    )

    out = run_evaluation(bundle, run_name="mini_err", eval_root=tmp_path)
    records = out["records"]
    assert len(records) == 3
    assert records[1]["sample_id"] == "broken_missing_001"
    assert records[1]["error"] is not None
    assert records[1]["stop_reason"] == "ERROR"

    jsonl_lines = (tmp_path / "mini_err" / "records.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(jsonl_lines) == 3
    for line in jsonl_lines:
        json.loads(line)


def test_evaluation_metrics_deterministic_across_two_runs(tmp_path: Path) -> None:
    dev = load_dataset(Path("dataset"), name="dev")
    small_samples = [
        s for s in dev.samples if s["difficulty"] in {"easy", "none"}
    ][:8]
    bundle = DatasetBundle(
        name="mini_det",
        seed=42,
        root_dir=dev.root_dir,
        samples=small_samples,
        payload_texts=dev.payload_texts,
    )

    r1 = run_evaluation(bundle, run_name="det1", eval_root=tmp_path, ci_seed=42)
    r2 = run_evaluation(bundle, run_name="det2", eval_root=tmp_path, ci_seed=42)

    m1 = dict(r1["summary"]["metrics"])
    m2 = dict(r2["summary"]["metrics"])
    m1.pop("efficiency", None)
    m2.pop("efficiency", None)
    assert m1 == m2
