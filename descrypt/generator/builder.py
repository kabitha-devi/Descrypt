"""Seeded test-set builder with round-trip self-verification."""

from __future__ import annotations

import hashlib
import json
import random
from collections import Counter
from pathlib import Path
from typing import Any

from descrypt.generator.layers import (
    DUAL_LANGUAGE_LAYERS,
    LayerSpec,
    decode_chain,
    encode_layer,
)
from descrypt.generator.payloads import (
    BENIGN_DECOYS,
    BENIGN_PAYLOADS,
    MALICIOUS_LIKE_BASE_PAYLOADS,
    BasePayload,
)

GENERATOR_VERSION = "1.0.0"

_ENCODING_LAYERS: tuple[str, ...] = tuple(
    name for name in DUAL_LANGUAGE_LAYERS if name != "junk_code"
)


def _sha256_text(text: str) -> str:
    """Return lowercase hex SHA-256 of UTF-8 encoded text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _select_chain_plan(
    rng: random.Random,
    difficulty: str,
    outer_language: str,
    cross_language: bool,
    index: int,
) -> tuple[str, list[tuple[str, str]]]:
    """Choose payload language and ordered (layer_name, layer_language) plan."""
    inner_language = (
        ("powershell" if outer_language == "javascript" else "javascript")
        if cross_language
        else outer_language
    )

    if difficulty == "easy":
        # Rotate through all encoding layers deterministically so every layer is covered.
        pool = list(_ENCODING_LAYERS)
        if outer_language == "powershell":
            pool.append("ps_encoded_command")
        layer_name = pool[index % len(pool)]
        return inner_language, [(layer_name, outer_language)]

    if difficulty == "medium":
        num_layers = rng.choice([2, 3])
        if cross_language:
            inner_candidates = (
                ["ps_encoded_command", "base64", "char_code", "string_split"]
                if inner_language == "powershell"
                else ["base64", "char_code", "string_split", "url"]
            )
            inner_layer = rng.choice(inner_candidates)
            outer_candidates = [l for l in _ENCODING_LAYERS if l != inner_layer]
            outer_layers = rng.sample(outer_candidates, k=num_layers - 1)
            plan = [(inner_layer, inner_language)] + [
                (layer_name, outer_language) for layer_name in outer_layers
            ]
            return inner_language, plan

        candidates = list(_ENCODING_LAYERS)
        if outer_language == "powershell":
            candidates.append("ps_encoded_command")
        chosen = rng.sample(candidates, k=num_layers)
        # Ensure ps_encoded_command (if chosen) stays inner or outer safely; inner/middle is great.
        return inner_language, [(name, outer_language) for name in chosen]

    if difficulty == "hard":
        # 4 to 5 layers total, always including junk_code + variable renaming.
        total_layers = rng.choice([4, 5])
        encode_count = total_layers - 1
        if cross_language:
            inner_layer = (
                "ps_encoded_command"
                if inner_language == "powershell"
                else rng.choice(["char_code", "base64", "url"])
            )
            outer_pool = [
                l
                for l in _ENCODING_LAYERS
                if l not in {inner_layer, "char_code"}
            ]
            outer_encodings = rng.sample(outer_pool, k=encode_count - 1)
            plan: list[tuple[str, str]] = [(inner_layer, inner_language)]
            plan.extend((name, outer_language) for name in outer_encodings)
            # Insert junk_code near the outer edge (either top or second-to-top).
            junk_pos = len(plan) if rng.random() < 0.6 else len(plan) - 1
            plan.insert(junk_pos, ("junk_code", outer_language))
            return inner_language, plan

        # Keep char_code at most once and avoid stacking two huge expansions early.
        pool = [l for l in _ENCODING_LAYERS if l != "char_code"]
        chosen_enc = rng.sample(pool, k=encode_count)
        if outer_language == "powershell" and rng.random() < 0.5:
            chosen_enc[0] = "ps_encoded_command"
        elif rng.random() < 0.4:
            chosen_enc[-1] = "char_code"

        plan = [(name, outer_language) for name in chosen_enc]
        junk_pos = len(plan) if rng.random() < 0.65 else max(1, len(plan) - 1)
        plan.insert(junk_pos, ("junk_code", outer_language))
        return inner_language, plan

    raise ValueError(f"Unsupported difficulty tier: {difficulty!r}")


def _build_sample_specs(rng: random.Random) -> list[dict[str, Any]]:
    """Construct the deterministic blueprint for 60 malicious-like samples."""
    specs: list[dict[str, Any]] = []

    # 20 Easy: 10 JS, 10 PS (no cross-language since 1 layer)
    easy_langs = ["javascript"] * 10 + ["powershell"] * 10
    rng.shuffle(easy_langs)
    for lang in easy_langs:
        specs.append(
            {
                "difficulty": "easy",
                "outer_language": lang,
                "cross_language": False,
            }
        )

    # 25 Medium: 13 JS, 12 PS; 6 cross-language (3 JS<-PS, 3 PS<-JS)
    med_specs: list[dict[str, Any]] = []
    for idx in range(13):
        med_specs.append(
            {
                "difficulty": "medium",
                "outer_language": "javascript",
                "cross_language": idx < 3,
            }
        )
    for idx in range(12):
        med_specs.append(
            {
                "difficulty": "medium",
                "outer_language": "powershell",
                "cross_language": idx < 3,
            }
        )
    rng.shuffle(med_specs)
    specs.extend(med_specs)

    # 15 Hard: 7 JS, 8 PS; 6 cross-language (3 JS<-PS, 3 PS<-JS) -> total 12 cross-language
    hard_specs: list[dict[str, Any]] = []
    for idx in range(7):
        hard_specs.append(
            {
                "difficulty": "hard",
                "outer_language": "javascript",
                "cross_language": idx < 3,
            }
        )
    for idx in range(8):
        hard_specs.append(
            {
                "difficulty": "hard",
                "outer_language": "powershell",
                "cross_language": idx < 3,
            }
        )
    rng.shuffle(hard_specs)
    specs.extend(hard_specs)

    return specs


def _clear_sample_dir(directory: Path) -> None:
    """Remove previously generated .js/.ps1 files so regeneration is clean."""
    if not directory.exists():
        return
    for item in directory.iterdir():
        if item.is_file() and item.suffix in {".js", ".ps1"}:
            item.unlink()


def _write_sample_file(path: Path, content: str) -> None:
    """Write sample text using LF line endings for cross-platform determinism."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)


def build_dataset(
    seed: int = 42,
    output_dir: Path | str = Path("dataset"),
) -> dict[str, Any]:
    """Generate the Milestone 2 dataset and ground_truth.json deterministically."""
    rng = random.Random(seed)
    out_root = Path(output_dir)
    mal_dir = out_root / "malicious_like"
    ben_dir = out_root / "benign"

    mal_dir.mkdir(parents=True, exist_ok=True)
    ben_dir.mkdir(parents=True, exist_ok=True)
    _clear_sample_dir(mal_dir)
    _clear_sample_dir(ben_dir)

    payloads_by_lang: dict[str, list[BasePayload]] = {
        "javascript": [
            p for p in MALICIOUS_LIKE_BASE_PAYLOADS if p.language == "javascript"
        ],
        "powershell": [
            p for p in MALICIOUS_LIKE_BASE_PAYLOADS if p.language == "powershell"
        ],
    }

    entries: list[dict[str, Any]] = []
    malicious_specs = _build_sample_specs(rng)

    # 1. Generate 60 malicious-like samples with round-trip verification
    for idx, spec in enumerate(malicious_specs, start=1):
        difficulty = spec["difficulty"]
        outer_language = spec["outer_language"]
        cross_language = spec["cross_language"]

        payload_language, chain_plan = _select_chain_plan(
            rng=rng,
            difficulty=difficulty,
            outer_language=outer_language,
            cross_language=cross_language,
            index=idx - 1,
        )
        base_payload = rng.choice(payloads_by_lang[payload_language])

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

        # Round-trip self-verification before writing anything to disk
        recovered = decode_chain(current_text, applied_layers)
        if recovered != base_payload.code:
            chain_desc = " -> ".join(layer.name for layer in applied_layers)
            raise RuntimeError(
                f"Round-trip self-verification failed for mal_{idx:03d} "
                f"(payload={base_payload.id}, chain=[{chain_desc}])."
            )

        ext = ".js" if outer_language == "javascript" else ".ps1"
        xlang_tag = "_xlang" if cross_language else ""
        lang_tag = "js" if outer_language == "javascript" else "ps"
        sample_id = f"mal_{idx:03d}"
        filename = f"{sample_id}_{difficulty}_{lang_tag}{xlang_tag}{ext}"
        file_path = mal_dir / filename
        _write_sample_file(file_path, current_text)

        rel_path = file_path.relative_to(out_root).as_posix()
        entries.append(
            {
                "sample_id": sample_id,
                "file_path": rel_path,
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

    # 2. Generate 12 clean benign samples
    for idx, payload in enumerate(BENIGN_PAYLOADS, start=1):
        ext = ".js" if payload.language == "javascript" else ".ps1"
        lang_tag = "js" if payload.language == "javascript" else "ps"
        sample_id = f"ben_{idx:03d}"
        filename = f"{sample_id}_{lang_tag}{ext}"
        file_path = ben_dir / filename
        _write_sample_file(file_path, payload.code)

        rel_path = file_path.relative_to(out_root).as_posix()
        entries.append(
            {
                "sample_id": sample_id,
                "file_path": rel_path,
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

    # 3. Generate 8 benign decoys
    for idx, payload in enumerate(BENIGN_DECOYS, start=1):
        ext = ".js" if payload.language == "javascript" else ".ps1"
        lang_tag = "js" if payload.language == "javascript" else "ps"
        sample_id = f"dec_{idx:03d}"
        filename = f"{sample_id}_decoy_{lang_tag}{ext}"
        file_path = ben_dir / filename
        _write_sample_file(file_path, payload.code)

        rel_path = file_path.relative_to(out_root).as_posix()
        entries.append(
            {
                "sample_id": sample_id,
                "file_path": rel_path,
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

    label_counts = Counter(e["label"] for e in entries)
    diff_counts = Counter(e["difficulty"] for e in entries)
    lang_counts = Counter(e["language"] for e in entries)
    cross_count = sum(1 for e in entries if e["cross_language"])

    manifest: dict[str, Any] = {
        "meta": {
            "seed": seed,
            "generator_version": GENERATOR_VERSION,
            "layer_order": "inner_to_outer",
            "counts": {
                "total": len(entries),
                "by_label": dict(sorted(label_counts.items())),
                "by_difficulty": dict(sorted(diff_counts.items())),
                "by_language": dict(sorted(lang_counts.items())),
                "cross_language": cross_count,
            },
        },
        "samples": entries,
    }

    manifest_path = out_root / "ground_truth.json"
    with manifest_path.open("w", encoding="utf-8", newline="\n") as handle:
        json.dump(manifest, handle, indent=2)
        handle.write("\n")

    return manifest
