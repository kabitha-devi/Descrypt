"""Top-level Milestone 5 static analysis report pipeline."""

from __future__ import annotations

import hashlib
import time

from descrypt.analysis.attack_map import map_attack_techniques
from descrypt.analysis.behaviors import scan_behaviors
from descrypt.analysis.config import AnalysisConfig
from descrypt.analysis.indicators import extract_indicators_from_layers
from descrypt.analysis.models import (
    BehaviorHit,
    ReasonItem,
    Report,
    ScoreItem,
    Verdict,
)
from descrypt.analysis.reasons import WHAT_TO_DO_BY_VERDICT, generate_headline_and_reasons
from descrypt.analysis.scoring import compute_score_and_verdict
from descrypt.decoders.base import bytes_to_text_safe
from descrypt.decoders.readability import score_readability
from descrypt.detect import detect_language
from descrypt.orchestrator import OrchestratorConfig, StopReason, unpack


def _magic_hint(data: bytes) -> str:
    if not data:
        return "empty"
    if data[:2] == b"MZ":
        return "PE/MZ executable"
    if data[:4] == b"\x7fELF":
        return "ELF executable"
    if data[:4] == b"%PDF":
        return "PDF document"
    if data[:2] == b"PK":
        return "ZIP/Office archive"
    if data[:2] == b"\x1f\x8b":
        return "gzip stream"
    return "binary/unknown"


def _error_report(
    sha256: str,
    size: int,
    elapsed_ms: float,
    message: str,
    stop_reason: str = "INPUT_REJECTED",
) -> Report:
    return Report(
        verdict=Verdict.COULD_NOT_SCAN,
        score=0,
        score_items=[ScoreItem(id="could_not_scan", points=0, label=message)],
        headline=f"Could not scan: {message}.",
        reasons=[
            ReasonItem(
                text=message,
                evidence_ids=["could_not_scan"],
                evidence_snippets=[stop_reason],
            )
        ],
        what_to_do=WHAT_TO_DO_BY_VERDICT[Verdict.COULD_NOT_SCAN],
        indicators=[],
        behaviors=[],
        techniques=[],
        chain_summary=[],
        stop_reason=stop_reason,
        languages=[],
        metadata={"sha256": sha256, "size_bytes": size, "elapsed_ms": round(elapsed_ms, 2)},
        final_text_preview="",
    )


def analyze(data: bytes, config: AnalysisConfig | None = None) -> Report:
    """Run the full M1->M4->M5 static analysis pipeline without executing anything.

    Guaranteed never to raise on untrusted inputs.
    """
    t0 = time.monotonic()
    cfg = config or AnalysisConfig()

    if not isinstance(data, (bytes, bytearray)):
        return _error_report("", 0, 0.0, "Unsupported input type (bytes expected).")

    raw_bytes = bytes(data)
    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    size = len(raw_bytes)

    try:
        if not raw_bytes or not raw_bytes.strip():
            return _error_report(
                sha256,
                size,
                (time.monotonic() - t0) * 1000.0,
                "Input is empty.",
                stop_reason=StopReason.INPUT_REJECTED.value,
            )

        orch_cfg = OrchestratorConfig()
        if size > orch_cfg.max_input_bytes:
            return _error_report(
                sha256,
                size,
                (time.monotonic() - t0) * 1000.0,
                f"Input size ({size} bytes) exceeds {orch_cfg.max_input_bytes} byte limit.",
                stop_reason=StopReason.INPUT_REJECTED.value,
            )

        raw_text = bytes_to_text_safe(raw_bytes)
        initial_detect = detect_language(raw_text)
        initial_read = score_readability(raw_bytes)

        unpack_res = unpack(raw_bytes, config=orch_cfg)
        chain_summary = unpack_res.chain.to_list()
        final_text = bytes_to_text_safe(unpack_res.final_bytes)

        # Build layer texts for multi-layer indicator & behavior scanning
        layer_texts: list[tuple[int, str]] = [(0, raw_text)]
        for layer in unpack_res.chain.layers[:-1]:
            if layer.output_preview:
                layer_texts.append((layer.index, layer.output_preview))
        if unpack_res.layers_peeled > 0:
            layer_texts.append((unpack_res.layers_peeled, final_text))

        indicators = extract_indicators_from_layers(layer_texts)

        # Scan behaviors across final payload + raw/intermediate layers, deduplicating
        # by (behavior_id, snippet) so carrier wrappers (e.g. WScript.Shell) also count.
        seen_behaviors: set[tuple[str, str]] = set()
        behaviors: list[BehaviorHit] = []
        scan_targets = (
            [(unpack_res.layers_peeled, final_text, unpack_res.final_language), (0, raw_text, initial_detect.label)]
            if unpack_res.layers_peeled > 0
            else [(0, raw_text, initial_detect.label)]
        )
        for layer_idx, txt, lang in scan_targets:
            for hit in scan_behaviors(txt, source_layer=layer_idx, language=lang):
                key = (hit.behavior_id, hit.snippet)
                if key not in seen_behaviors:
                    seen_behaviors.add(key)
                    behaviors.append(hit)

        # Unsupported non-script binary detection
        magic = _magic_hint(raw_bytes)
        unsupported_type = (
            unpack_res.layers_peeled == 0
            and initial_detect.label == "unknown"
            and initial_read < 50.0
            and not behaviors
            and unpack_res.stop_reason in {StopReason.NO_APPLICABLE_DECODER, StopReason.INPUT_REJECTED}
        )

        languages: list[str] = []
        for lang in (
            [initial_detect.label]
            + [layer.language_after for layer in unpack_res.chain.layers]
            + [unpack_res.final_language]
        ):
            if lang not in {"unknown"} and lang not in languages:
                languages.append(lang)
        if not languages:
            languages = ["unknown"]

        techniques = map_attack_techniques(behaviors, chain_summary)

        score, score_items, verdict = compute_score_and_verdict(
            layers_peeled=unpack_res.layers_peeled,
            cross_language=unpack_res.cross_language,
            stop_reason=unpack_res.stop_reason.value,
            final_readability=unpack_res.final_readability,
            chain_summary=chain_summary,
            behaviors=behaviors,
            indicators=indicators,
            initial_language=initial_detect.label,
            final_language=unpack_res.final_language,
            input_rejected=(unpack_res.stop_reason == StopReason.INPUT_REJECTED),
            unsupported_type=unsupported_type,
            config=cfg,
        )

        if unsupported_type:
            headline = "Could not scan: unsupported file type."
            reasons = [
                ReasonItem(
                    text=f"Unsupported file type ({magic}); DeScrypt analyzes JavaScript and PowerShell text.",
                    evidence_ids=["could_not_scan"],
                    evidence_snippets=[f"magic={magic}, size={size}"],
                )
            ]
            what_to_do = WHAT_TO_DO_BY_VERDICT[Verdict.COULD_NOT_SCAN]
        else:
            headline, reasons, what_to_do = generate_headline_and_reasons(
                verdict=verdict,
                score=score,
                score_items=score_items,
                chain_summary=chain_summary,
                cross_language=unpack_res.cross_language,
                stop_reason=unpack_res.stop_reason.value,
                indicators=indicators,
                behaviors=behaviors,
                techniques=techniques,
            )

        elapsed_ms = (time.monotonic() - t0) * 1000.0
        return Report(
            verdict=verdict,
            score=score,
            score_items=score_items,
            headline=headline,
            reasons=reasons,
            what_to_do=what_to_do,
            indicators=indicators,
            behaviors=behaviors,
            techniques=techniques,
            chain_summary=chain_summary,
            stop_reason=unpack_res.stop_reason.value,
            languages=languages,
            metadata={
                "sha256": sha256,
                "size_bytes": size,
                "elapsed_ms": round(elapsed_ms, 2),
                "magic_hint": magic,
                "lab_mode": cfg.lab_mode,
                "layers_peeled": unpack_res.layers_peeled,
                "cross_language": unpack_res.cross_language,
                "final_readability": unpack_res.final_readability,
            },
            final_text_preview=unpack_res.final_text_preview,
        )
    except Exception as exc:
        return _error_report(
            sha256,
            size,
            (time.monotonic() - t0) * 1000.0,
            f"Unexpected static analysis error: {exc}",
            stop_reason="ERROR",
        )
