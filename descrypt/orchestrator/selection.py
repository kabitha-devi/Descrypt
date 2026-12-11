"""Candidate scoring and beam-pruning helpers for the Milestone 4 orchestrator."""

from __future__ import annotations

from dataclasses import dataclass

from descrypt.decoders.base import DecodeResult, bytes_to_text_safe
from descrypt.fingerprint import compute_fingerprint
from descrypt.orchestrator.models import Layer, OrchestratorConfig


@dataclass
class BeamState:
    """Single search-tree frontier state during beam unpacking."""

    data: bytes
    data_sha256: str
    layers: list[Layer]
    readability: float
    language: str
    obfuscation_likelihood: int
    score: float
    non_improving_streak: int = 0
    best_readability_seen: float = 0.0


def looks_like_binary_container(data: bytes) -> bool:
    """Detect gzip or valid zlib binary container headers."""
    if len(data) >= 3 and data[:2] == b"\x1f\x8b":
        return True
    if len(data) >= 2 and (data[0] & 0x0F) == 8 and (((data[0] << 8) + data[1]) % 31) == 0:
        return True
    return False


def score_candidate_transition(
    candidate: DecodeResult,
    readability_before: float,
    readability_after: float,
    obfuscation_after: int,
    config: OrchestratorConfig,
) -> float:
    """Compute a composite score balancing confidence, readability gain, and clarity."""
    score = float(candidate.confidence) * 0.65
    delta = readability_after - readability_before
    score += max(-20.0, min(40.0, delta * 0.6))

    # Bonus when the decoded output looks clean/unencoded
    if readability_after >= config.terminal_readability_min and obfuscation_after < config.terminal_obfuscation_max:
        score += 18.0
    elif looks_like_binary_container(candidate.output):
        # Intermediate compressed container likely leads to a readable next layer
        score += 12.0

    # Mild penalty for overly tiny fragments
    if len(candidate.output) < config.min_useful_output_bytes:
        score -= 35.0

    # Slight penalty for shrinking readable scripts into much shorter configs unless clearly better
    if readability_before >= 72.0 and readability_after < readability_before - 5.0:
        score -= 22.0

    return round(score, 3)


def is_plausible_transition(
    candidate: DecodeResult,
    readability_before: float,
    readability_after: float,
    obfuscation_before: int,
    language_after: str,
    config: OrchestratorConfig,
) -> bool:
    """Guard against useless, undersized, or over-eager transitions on benign scripts."""
    if len(candidate.output) < config.min_useful_output_bytes:
        return False
    if candidate.confidence < config.min_acceptance_confidence and not looks_like_binary_container(candidate.output):
        return False

    # Avoid unpacking legitimate Base64 config JSON / data URIs inside already clean,
    # readable scripts when the decoded content is non-code text ('unknown') with lower readability.
    if (
        candidate.decoder_name == "base64"
        and candidate.params.get("variant") != "powershell_encoded"
        and language_after == "unknown"
        and readability_before >= 70.0
        and obfuscation_before < 40
        and readability_after <= readability_before
        and not looks_like_binary_container(candidate.output)
    ):
        return False

    # Never accept severe readability collapse unless moving into a recognized binary container
    if (
        readability_before >= 50.0
        and readability_after < 25.0
        and not looks_like_binary_container(candidate.output)
    ):
        return False

    return True


def build_output_preview(data: bytes, max_chars: int = 200) -> str:
    """Safely render up to max_chars of output bytes as text."""
    text = bytes_to_text_safe(data)
    if len(text) <= max_chars:
        return text
    return text[: max_chars - 3] + "..."


def prune_beam(states: list[BeamState], beam_width: int) -> list[BeamState]:
    """Deduplicate states by output hash and keep the top beam_width candidates."""
    best_by_hash: dict[str, BeamState] = {}
    for state in states:
        existing = best_by_hash.get(state.data_sha256)
        if existing is None or state.score > existing.score:
            best_by_hash[state.data_sha256] = state

    ordered = sorted(
        best_by_hash.values(),
        key=lambda s: (-s.score, -s.readability, len(s.layers), s.data_sha256),
    )
    return ordered[: max(1, beam_width)]
