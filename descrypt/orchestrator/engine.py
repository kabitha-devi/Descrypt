"""Beam-search orchestrator engine chaining M1 detection and M3 decoders."""

from __future__ import annotations

import hashlib
import time

from descrypt.decoders import DecodeResult, get_all_decoders, score_readability
from descrypt.decoders.base import Decoder, bytes_to_text_safe
from descrypt.detect import detect_language
from descrypt.fingerprint import compute_fingerprint
from descrypt.orchestrator.budget import BudgetExceeded, BudgetTracker
from descrypt.orchestrator.models import (
    Chain,
    Layer,
    OrchestratorConfig,
    OrchestratorResult,
    StopReason,
)
from descrypt.orchestrator.selection import (
    BeamState,
    build_output_preview,
    is_plausible_transition,
    looks_like_binary_container,
    prune_beam,
    score_candidate_transition,
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _summarize_stub_context(input_text: str, span: tuple[int, int]) -> str:
    """Summarize surrounding stub text when only an embedded blob span is decoded."""
    start, end = span
    before = " ".join(input_text[:start].strip().split())
    after = " ".join(input_text[end:].strip().split())
    combined = f"{before} <BLOB> {after}".strip()
    if len(combined) > 100:
        combined = combined[:97] + "..."
    return (
        f"Extracted blob span [{start}:{end}] from {len(input_text)}-char stub; "
        f"context: '{combined}'"
    )


def _is_terminal_state(
    state: BeamState,
    has_plausible_candidates: bool,
    config: OrchestratorConfig,
) -> bool:
    """Return True when a peeled state looks like a clean terminal payload."""
    if not state.layers:
        return False
    if has_plausible_candidates:
        return False
    if state.readability < config.terminal_readability_min:
        return False
    if state.obfuscation_likelihood >= config.terminal_obfuscation_max:
        return False
    return True


def _pick_best_state(
    terminal_states: list[BeamState],
    active_beam: list[BeamState],
) -> tuple[BeamState, bool]:
    """Choose the best state overall: terminal success first, then readability & depth."""
    if terminal_states:
        best_term = sorted(
            terminal_states,
            key=lambda s: (-s.readability, len(s.layers), -s.score, s.data_sha256),
        )[0]
        return best_term, True

    best_partial = sorted(
        active_beam,
        key=lambda s: (-s.readability, -s.score, len(s.layers), s.data_sha256),
    )[0]
    return best_partial, False


def _detect_cross_language(initial_lang: str, layers: list[Layer]) -> bool:
    """Return True if detected language changed across peeled layers or initial input."""
    languages = [
        lang
        for lang in ([initial_lang] + [layer.language_after for layer in layers])
        if lang in {"javascript", "powershell", "mixed"}
    ]
    if "mixed" in languages:
        return True
    distinct = {lang for lang in languages if lang in {"javascript", "powershell"}}
    return len(distinct) >= 2


def run_unpack_loop(
    data: bytes,
    config: OrchestratorConfig | None = None,
    decoders: tuple[Decoder, ...] | None = None,
) -> OrchestratorResult:
    """Execute bounded beam-search unpacking over untrusted script bytes.

    Policy on multiple blobs: when a stub contains multiple independent encoded
    blobs at a single depth, each candidate is ranked independently by confidence
    and readability gain and the top-scoring transition is pursued per beam path
    (multi-blob merging is intentionally out of scope for Milestone 4).
    """
    cfg = config or OrchestratorConfig()
    active_decoders = decoders if decoders is not None else get_all_decoders()
    tracker = BudgetTracker(cfg)
    original_sha = _sha256_bytes(data)

    if not data or not data.strip():
        return OrchestratorResult(
            original_sha256=original_sha,
            final_bytes=data,
            final_text_preview=build_output_preview(data, cfg.preview_chars),
            chain=Chain(),
            stop_reason=StopReason.INPUT_REJECTED,
            success=False,
            layers_peeled=0,
            total_elapsed_ms=tracker.elapsed_ms(),
            bytes_processed=len(data),
            final_language="unknown",
            final_readability=0.0,
            cross_language=False,
            alternatives_explored=0,
            warnings=["Input is empty."],
        )

    if len(data) > cfg.max_input_bytes:
        return OrchestratorResult(
            original_sha256=original_sha,
            final_bytes=b"",
            final_text_preview="",
            chain=Chain(),
            stop_reason=StopReason.INPUT_REJECTED,
            success=False,
            layers_peeled=0,
            total_elapsed_ms=tracker.elapsed_ms(),
            bytes_processed=0,
            final_language="unknown",
            final_readability=0.0,
            cross_language=False,
            alternatives_explored=0,
            warnings=[
                f"Input size {len(data)} bytes exceeds limit ({cfg.max_input_bytes} bytes)."
            ],
        )

    initial_text = bytes_to_text_safe(data)
    initial_lang = detect_language(initial_text).label
    initial_read = score_readability(data)
    initial_obf = compute_fingerprint(initial_text).obfuscation_likelihood

    initial_state = BeamState(
        data=data,
        data_sha256=original_sha,
        layers=[],
        readability=initial_read,
        language=initial_lang,
        obfuscation_likelihood=initial_obf,
        score=0.0,
        non_improving_streak=0,
        best_readability_seen=initial_read,
    )

    beam: list[BeamState] = [initial_state]
    terminal_states: list[BeamState] = []
    seen_hashes: set[str] = {original_sha}
    alternatives_explored = 0
    warnings: list[str] = []
    stop_reason = StopReason.NO_APPLICABLE_DECODER

    try:
        for depth in range(cfg.max_depth + 1):
            tracker.check(depth=depth)

            next_states: list[BeamState] = []
            any_candidate_seen = False
            any_plausible_seen = False
            saw_loop_only = False

            for state in beam:
                tracker.check_time()
                state_text = bytes_to_text_safe(state.data)
                state_lang = detect_language(state_text).label

                raw_candidates: list[DecodeResult] = []
                for decoder in active_decoders:
                    tracker.check_time()
                    try:
                        found = decoder.find_candidates(state.data)
                    except Exception as exc:  # Defensive isolation for untrusted inputs
                        warnings.append(f"Decoder '{decoder.name}' ignored error: {exc}")
                        continue
                    raw_candidates.extend(found)

                if raw_candidates:
                    any_candidate_seen = True

                plausible_for_state: list[tuple[DecodeResult, float, str, int, str]] = []
                for cand in raw_candidates:
                    tracker.check_time()
                    alternatives_explored += 1
                    tracker.record_bytes(len(cand.output))

                    out_sha = _sha256_bytes(cand.output)
                    if out_sha in seen_hashes:
                        saw_loop_only = True
                        continue

                    out_text = bytes_to_text_safe(cand.output)
                    read_after = score_readability(cand.output)
                    lang_after = detect_language(out_text).label
                    if not is_plausible_transition(
                        cand,
                        readability_before=state.readability,
                        readability_after=read_after,
                        obfuscation_before=state.obfuscation_likelihood,
                        language_after=lang_after,
                        config=cfg,
                    ):
                        continue

                    obf_after = compute_fingerprint(out_text).obfuscation_likelihood
                    plausible_for_state.append(
                        (cand, read_after, lang_after, obf_after, out_sha)
                    )

                if not plausible_for_state:
                    if _is_terminal_state(
                        state, has_plausible_candidates=False, config=cfg
                    ):
                        terminal_states.append(state)
                    continue

                any_plausible_seen = True
                for cand, read_after, lang_after, obf_after, out_sha in plausible_for_state:
                    step_start = time.monotonic()
                    seen_hashes.add(out_sha)

                    notes = list(cand.notes)
                    if cand.span is not None:
                        notes.append(_summarize_stub_context(state_text, cand.span))

                    is_nested_progress = any(
                        "nested" in n.lower() or "compressed" in n.lower()
                        for n in cand.notes
                    )
                    improved = (
                        read_after > state.best_readability_seen + 0.5
                        or looks_like_binary_container(cand.output)
                        or looks_like_binary_container(state.data)
                        or is_nested_progress
                    )
                    new_streak = 0 if improved else state.non_improving_streak + 1
                    new_best_read = max(state.best_readability_seen, read_after)

                    step_elapsed = (time.monotonic() - step_start) * 1000.0
                    layer = Layer(
                        index=len(state.layers) + 1,
                        input_sha256=state.data_sha256,
                        output_sha256=out_sha,
                        decoder_name=cand.decoder_name,
                        params=dict(cand.params),
                        span=cand.span,
                        confidence=cand.confidence,
                        readability_before=state.readability,
                        readability_after=read_after,
                        language_before=state_lang,
                        language_after=lang_after,
                        elapsed_ms=step_elapsed,
                        notes=notes,
                        output_preview=build_output_preview(
                            cand.output, cfg.preview_chars
                        ),
                    )
                    transition_score = score_candidate_transition(
                        cand,
                        readability_before=state.readability,
                        readability_after=read_after,
                        obfuscation_after=obf_after,
                        config=cfg,
                    )
                    next_states.append(
                        BeamState(
                            data=cand.output,
                            data_sha256=out_sha,
                            layers=state.layers + [layer],
                            readability=read_after,
                            language=lang_after,
                            obfuscation_likelihood=obf_after,
                            score=state.score + transition_score,
                            non_improving_streak=new_streak,
                            best_readability_seen=new_best_read,
                        )
                    )

            if terminal_states and not next_states:
                stop_reason = StopReason.TERMINAL_PAYLOAD
                break

            if not next_states:
                if terminal_states:
                    stop_reason = StopReason.TERMINAL_PAYLOAD
                elif saw_loop_only and not any_plausible_seen:
                    stop_reason = StopReason.LOOP_DETECTED
                else:
                    stop_reason = StopReason.NO_APPLICABLE_DECODER
                break

            # Stop if every surviving state has stopped improving readability
            improving_states = [
                st
                for st in next_states
                if st.non_improving_streak < cfg.no_improvement_patience
            ]
            if not improving_states:
                beam = prune_beam(next_states, cfg.beam_width)
                stop_reason = StopReason.NO_IMPROVEMENT
                break

            beam = prune_beam(improving_states, cfg.beam_width)

            # Check if top beam state is already cleanly terminal without needing extra pass
            # (still allow one verification pass unless we hit depth limit next loop)

    except BudgetExceeded as exc:
        stop_reason = exc.reason
        warnings.append(exc.message)

    best_state, reached_terminal = _pick_best_state(terminal_states, beam)
    if reached_terminal:
        stop_reason = StopReason.TERMINAL_PAYLOAD
    elif (
        stop_reason == StopReason.NO_APPLICABLE_DECODER
        and best_state.readability < cfg.terminal_readability_min
    ):
        warnings.append("possible unsupported encoding or encryption")

    success = stop_reason == StopReason.TERMINAL_PAYLOAD
    final_chain = Chain(layers=best_state.layers)
    cross_lang = _detect_cross_language(initial_lang, best_state.layers)

    return OrchestratorResult(
        original_sha256=original_sha,
        final_bytes=best_state.data,
        final_text_preview=build_output_preview(best_state.data, cfg.preview_chars),
        chain=final_chain,
        stop_reason=stop_reason,
        success=success,
        layers_peeled=len(best_state.layers),
        total_elapsed_ms=tracker.elapsed_ms(),
        bytes_processed=tracker.bytes_processed,
        final_language=best_state.language,
        final_readability=best_state.readability,
        cross_language=cross_lang,
        alternatives_explored=alternatives_explored,
        warnings=warnings,
    )
