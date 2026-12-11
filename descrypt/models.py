"""Data models for DeScrypt static analysis results."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class SignalEvidence:
    """Single heuristic signal match observed in the analyzed text."""

    name: str
    language: str
    weight: float
    matched_snippet: str
    start: int = 0
    end: int = 0


@dataclass(frozen=True)
class MixedLayerInfo:
    """Describes outer and embedded languages when a script mixes both."""

    outer_language: str
    embedded_language: str
    reason: str


@dataclass
class DetectionResult:
    """Result of static language detection on a script string."""

    label: str
    confidence: int
    scores: dict[str, float] = field(default_factory=dict)
    evidence: list[SignalEvidence] = field(default_factory=list)
    mixed_layers: MixedLayerInfo | None = None


@dataclass
class FingerprintResult:
    """Statistical and structural obfuscation fingerprint metrics."""

    entropy: float
    non_alnum_ratio: float
    longest_string_length: int
    base64_blob_count: int
    escape_sequence_count: int
    avg_line_length: float
    obfuscation_likelihood: int
    explanation: str
