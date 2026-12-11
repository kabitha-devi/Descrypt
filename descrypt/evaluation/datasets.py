"""DEV, unseen TEST, and external unlabeled dataset loaders for Milestone 6."""

from __future__ import annotations

import hashlib
import json
import random
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from descrypt.analysis.config import AnalysisConfig
from descrypt.generator.builder import (
    _select_chain_plan,
    _sha256_text,
    _write_sample_file,
)
from descrypt.generator.layers import LayerSpec, decode_chain, encode_layer
from descrypt.generator.payloads import (
    BENIGN_DECOYS,
    BENIGN_PAYLOADS,
    MALICIOUS_LIKE_BASE_PAYLOADS,
    BasePayload,
)
from descrypt.orchestrator.models import OrchestratorConfig


@dataclass
class DatasetBundle:
    """Loaded evaluation dataset and reference original payload texts."""

    name: str
    seed: int | None
    root_dir: Path
    samples: list[dict[str, Any]]
    payload_texts: dict[str, str]
    labeled: bool = True


def compute_config_hash(
    orch_cfg: OrchestratorConfig | None = None,
    analysis_cfg: AnalysisConfig | None = None,
) -> str:
    """Return a short deterministic SHA-256 hash of orchestrator + analysis configs."""
    o_dict = asdict(orch_cfg or OrchestratorConfig())
    a_dict = asdict(analysis_cfg or AnalysisConfig())
    blob = json.dumps({"orchestrator": o_dict, "analysis": a_dict}, sort_keys=True)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]


def _default_payload_map() -> dict[str, str]:
    return {
        p.id: p.code
        for p in (MALICIOUS_LIKE_BASE_PAYLOADS + BENIGN_PAYLOADS + BENIGN_DECOYS)
    }


def load_dataset(
    dataset_dir: Path | str = Path("dataset"),
    name: str = "dev",
) -> DatasetBundle:
    """Load an existing generated dataset and its ground_truth.json manifest."""
    root = Path(dataset_dir)
    manifest_path = root / "ground_truth.json"
    if not manifest_path.exists():
        raise FileNotFoundError(f"Missing ground_truth.json in {root}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    seed = manifest.get("meta", {}).get("seed")
    return DatasetBundle(
        name=name,
        seed=seed,
        root_dir=root,
        samples=manifest.get("samples", []),
        payload_texts=_default_payload_map(),
        labeled=True,
    )


def ensure_test_dataset(
    seed: int = 1337,
    output_dir: Path | str = Path("eval/test_dataset"),
    n_easy: int = 50,
    n_medium: int = 62,
    n_hard: int = 38,
    n_benign: int = 50,
    n_decoy: int = 25,
    force: bool = False,
) -> DatasetBundle:
    """Generate a larger unseen TEST dataset with a fresh seed (default 1337).

    Uses M2 payloads and layers strictly as a data source without modifying M2's
    existing `dataset/` DEV split.
    """
    out_root = Path(output_dir)
    manifest_path = out_root / "ground_truth.json"
    expected_total = n_easy + n_medium + n_hard + n_benign + n_decoy

    if not force and manifest_path.exists():
        existing = json.loads(manifest_path.read_text(encoding="utf-8"))
        meta = existing.get("meta", {})
        if (
            meta.get("seed") == seed
            and meta.get("counts", {}).get("total") == expected_total
        ):
            return load_dataset(out_root, name="test")

    rng = random.Random(seed)
    mal_dir = out_root / "malicious_like"
    ben_dir = out_root / "benign"
    mal_dir.mkdir(parents=True, exist_ok=True)
    ben_dir.mkdir(parents=True, exist_ok=True)

    payloads_by_lang: dict[str, list[BasePayload]] = {
        "javascript": [p for p in MALICIOUS_LIKE_BASE_PAYLOADS if p.language == "javascript"],
        "powershell": [p for p in MALICIOUS_LIKE_BASE_PAYLOADS if p.language == "powershell"],
    }

    specs: list[dict[str, Any]] = []
    for i in range(n_easy):
        specs.append(
            {
                "difficulty": "easy",
                "outer_language": "javascript" if i % 2 == 0 else "powershell",
                "cross_language": False,
            }
        )
    for i in range(n_medium):
        specs.append(
            {
                "difficulty": "medium",
                "outer_language": "javascript" if i % 2 == 0 else "powershell",
                "cross_language": i < (n_medium // 4),
            }
        )
    for i in range(n_hard):
        specs.append(
            {
                "difficulty": "hard",
                "outer_language": "javascript" if i % 2 == 0 else "powershell",
                "cross_language": i < max(6, n_hard // 3),
            }
        )
    rng.shuffle(specs)

    entries: list[dict[str, Any]] = []
    for idx, spec in enumerate(specs, start=1):
        difficulty = spec["difficulty"]
        outer_language = spec["outer_language"]
        cross_language = spec["cross_language"]

        payload_lang, chain_plan = _select_chain_plan(
            rng=rng,
            difficulty=difficulty,
            outer_language=outer_language,
            cross_language=cross_language,
            index=idx - 1,
        )
        base_payload = rng.choice(payloads_by_lang[payload_lang])

        rename_vars = difficulty == "hard"
        current_text = base_payload.code
        applied_layers: list[LayerSpec] = []
        for layer_name, layer_lang in chain_plan:
            current_text, layer_spec = encode_layer(
                layer_name=layer_name,
                text=current_text,
                language=layer_lang,
                rng=rng,
                rename_vars=rename_vars,
            )
            applied_layers.append(layer_spec)

        recovered = decode_chain(current_text, applied_layers)
        if recovered != base_payload.code:
            raise RuntimeError(f"TEST dataset round-trip failed on test_mal_{idx:03d}")

        ext = ".js" if outer_language == "javascript" else ".ps1"
        lang_tag = "js" if outer_language == "javascript" else "ps"
        xlang_tag = "_xlang" if cross_language else ""
        sample_id = f"tmal_{idx:03d}"
        file_path = mal_dir / f"{sample_id}_{difficulty}_{lang_tag}{xlang_tag}{ext}"
        _write_sample_file(file_path, current_text)

        entries.append(
            {
                "sample_id": sample_id,
                "file_path": file_path.relative_to(out_root).as_posix(),
                "sha256": _sha256_text(current_text),
                "language": outer_language,
                "label": "malicious_like",
                "difficulty": difficulty,
                "layer_chain": [layer.to_dict() for layer in applied_layers],
                "original_payload_id": base_payload.id,
                "planted_indicators": list(base_payload.planted_indicators),
                "cross_language": cross_language,
                "seed": seed,
            }
        )

    for idx in range(1, n_benign + 1):
        payload = BENIGN_PAYLOADS[(idx - 1) % len(BENIGN_PAYLOADS)]
        ext = ".js" if payload.language == "javascript" else ".ps1"
        lang_tag = "js" if payload.language == "javascript" else "ps"
        sample_id = f"tben_{idx:03d}"
        file_path = ben_dir / f"{sample_id}_{lang_tag}{ext}"
        _write_sample_file(file_path, payload.code)
        entries.append(
            {
                "sample_id": sample_id,
                "file_path": file_path.relative_to(out_root).as_posix(),
                "sha256": _sha256_text(payload.code),
                "language": payload.language,
                "label": "benign",
                "difficulty": "none",
                "layer_chain": [],
                "original_payload_id": payload.id,
                "planted_indicators": list(payload.planted_indicators),
                "cross_language": False,
                "seed": seed,
            }
        )

    for idx in range(1, n_decoy + 1):
        payload = BENIGN_DECOYS[(idx - 1) % len(BENIGN_DECOYS)]
        ext = ".js" if payload.language == "javascript" else ".ps1"
        lang_tag = "js" if payload.language == "javascript" else "ps"
        sample_id = f"tdec_{idx:03d}"
        file_path = ben_dir / f"{sample_id}_decoy_{lang_tag}{ext}"
        _write_sample_file(file_path, payload.code)
        entries.append(
            {
                "sample_id": sample_id,
                "file_path": file_path.relative_to(out_root).as_posix(),
                "sha256": _sha256_text(payload.code),
                "language": payload.language,
                "label": "benign_decoy",
                "difficulty": "none",
                "layer_chain": [],
                "original_payload_id": payload.id,
                "planted_indicators": list(payload.planted_indicators),
                "cross_language": False,
                "seed": seed,
            }
        )

    manifest = {
        "meta": {
            "seed": seed,
            "generator_version": "1.0.0",
            "layer_order": "inner_to_outer",
            "counts": {
                "total": len(entries),
                "by_label": dict(sorted(Counter(e["label"] for e in entries).items())),
                "by_difficulty": dict(sorted(Counter(e["difficulty"] for e in entries).items())),
                "by_language": dict(sorted(Counter(e["language"] for e in entries).items())),
                "cross_language": sum(1 for e in entries if e["cross_language"]),
            },
        },
        "samples": entries,
    }
    with manifest_path.open("w", encoding="utf-8", newline="\n") as handle:
        json.dump(manifest, handle, indent=2)
        handle.write("\n")

    return load_dataset(out_root, name="test")


def load_external_folder(folder_path: Path | str) -> DatasetBundle:
    """Load an unlabeled external folder of user-supplied scripts (text-only)."""
    root = Path(folder_path)
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError(f"External folder not found: {root}")

    samples: list[dict[str, Any]] = []
    for idx, file_path in enumerate(sorted(root.rglob("*")), start=1):
        if not file_path.is_file():
            continue
        samples.append(
            {
                "sample_id": f"ext_{idx:03d}",
                "file_path": file_path.relative_to(root).as_posix(),
                "language": "unknown",
                "label": "unlabeled",
                "difficulty": "unknown",
                "layer_chain": [],
                "planted_indicators": [],
                "cross_language": False,
            }
        )

    return DatasetBundle(
        name="external_unlabeled",
        seed=None,
        root_dir=root,
        samples=samples,
        payload_texts={},
        labeled=False,
    )
