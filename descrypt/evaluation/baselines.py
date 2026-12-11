"""Single-decoder and greedy baseline evaluations against full DeScrypt."""

from __future__ import annotations

from typing import Any

from descrypt.decoders import get_all_decoders
from descrypt.decoders.base import Decoder, bytes_to_text_safe
from descrypt.decoders.base64_dec import Base64Decoder
from descrypt.evaluation.datasets import DatasetBundle
from descrypt.evaluation.metrics import bootstrap_ci
from descrypt.orchestrator import OrchestratorConfig, StopReason, compare_chain
from descrypt.orchestrator.engine import run_unpack_loop


def _normalize_ws(text: str) -> str:
    return " ".join(text.strip().split())


def _eval_with_engine_variant(
    bundle: DatasetBundle,
    name: str,
    orch_cfg: OrchestratorConfig,
    decoders: tuple[Decoder, ...],
    seed: int = 42,
) -> dict[str, Any]:
    mal_samples = [s for s in bundle.samples if s["label"] == "malicious_like"]
    invoked_flags: list[int] = []
    clean_flags: list[int] = []
    exact_chain_flags: list[int] = []

    for entry in mal_samples:
        raw_bytes = (bundle.root_dir / entry["file_path"]).read_bytes()
        res = run_unpack_loop(raw_bytes, config=orch_cfg, decoders=decoders)
        orig_text = bundle.payload_texts.get(entry.get("original_payload_id", ""), "")
        final_text = bytes_to_text_safe(res.final_bytes)
        clean = (
            res.stop_reason == StopReason.TERMINAL_PAYLOAD
            and bool(orig_text)
            and _normalize_ws(final_text) == _normalize_ws(orig_text)
        )
        cmp = compare_chain(res.chain.chain_names(), entry.get("layer_chain", []))

        invoked_flags.append(1 if res.layers_peeled >= 1 else 0)
        clean_flags.append(1 if clean else 0)
        exact_chain_flags.append(1 if cmp["category"] in {"exact", "equivalent"} else 0)

    return {
        "name": name,
        "tool_invoked_rate": bootstrap_ci(invoked_flags, seed=seed),
        "clean_terminal_payload_rate": bootstrap_ci(clean_flags, seed=seed),
        "exact_or_equiv_chain_rate": bootstrap_ci(exact_chain_flags, seed=seed),
    }


def run_baselines(
    bundle: DatasetBundle,
    full_metrics: dict[str, Any] | None = None,
    seed: int = 42,
) -> dict[str, Any]:
    """Run Baselines A, B (per single decoder), and C (greedy beam=1)."""
    # Baseline A: Base64-only, single decode attempt (no loop)
    baseline_a = _eval_with_engine_variant(
        bundle,
        name="Baseline A: Base64 single-pass",
        orch_cfg=OrchestratorConfig(beam_width=1, max_depth=1),
        decoders=(Base64Decoder(),),
        seed=seed,
    )

    # Baseline B: Each single decoder run alone in a loop
    all_decs = get_all_decoders()
    single_runs = [
        _eval_with_engine_variant(
            bundle,
            name=f"Baseline B ({dec.name} loop)",
            orch_cfg=OrchestratorConfig(beam_width=1, max_depth=10),
            decoders=(dec,),
            seed=seed,
        )
        for dec in all_decs
    ]
    b_sorted = sorted(
        single_runs,
        key=lambda r: (
            r["clean_terminal_payload_rate"]["rate"],
            r["tool_invoked_rate"]["rate"],
        ),
        reverse=True,
    )
    b_best = dict(b_sorted[0])
    b_best["label"] = f"Baseline B Best ({b_sorted[0]['name']})"
    b_worst = dict(b_sorted[-1])
    b_worst["label"] = f"Baseline B Worst ({b_sorted[-1]['name']})"

    # Baseline C: Greedy (beam_width=1) with all decoders
    baseline_c = _eval_with_engine_variant(
        bundle,
        name="Baseline C: Greedy (beam=1)",
        orch_cfg=OrchestratorConfig(beam_width=1, max_depth=10),
        decoders=all_decs,
        seed=seed,
    )

    full_row = (
        {
            "name": "DeScrypt (Full Beam=3)",
            "tool_invoked_rate": full_metrics["headline"]["tool_invoked_rate"],
            "clean_terminal_payload_rate": full_metrics["headline"]["clean_terminal_payload_rate"],
            "exact_or_equiv_chain_rate": full_metrics["headline"]["exact_or_equiv_chain_rate"],
        }
        if full_metrics
        else _eval_with_engine_variant(
            bundle,
            name="DeScrypt (Full Beam=3)",
            orch_cfg=OrchestratorConfig(),
            decoders=all_decs,
            seed=seed,
        )
    )

    return {
        "comparison_table": [full_row, baseline_a, b_best, b_worst, baseline_c],
        "single_decoder_details": single_runs,
    }
