"""Core data models, configuration, and stop reasons for Milestone 4."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class StopReason(str, Enum):
    """Explicit termination reason for an orchestrator unpack run."""

    TERMINAL_PAYLOAD = "TERMINAL_PAYLOAD"
    NO_APPLICABLE_DECODER = "NO_APPLICABLE_DECODER"
    DEPTH_LIMIT = "DEPTH_LIMIT"
    TIME_BUDGET = "TIME_BUDGET"
    BYTE_BUDGET = "BYTE_BUDGET"
    NO_IMPROVEMENT = "NO_IMPROVEMENT"
    LOOP_DETECTED = "LOOP_DETECTED"
    INPUT_REJECTED = "INPUT_REJECTED"


@dataclass
class OrchestratorConfig:
    """Tunable parameters for beam search, budgets, and termination checks."""

    beam_width: int = 3
    max_depth: int = 10
    max_time_sec: float = 10.0
    max_total_bytes: int = 20 * 1024 * 1024  # 20 MB across all steps
    max_input_bytes: int = 5 * 1024 * 1024   # 5 MB single input cap
    min_acceptance_confidence: int = 40
    terminal_readability_min: float = 65.0
    terminal_obfuscation_max: int = 45
    no_improvement_patience: int = 2
    min_useful_output_bytes: int = 8
    preview_chars: int = 200


@dataclass
class Layer:
    """Record of a single peeled obfuscation layer."""

    index: int
    input_sha256: str
    output_sha256: str
    decoder_name: str
    params: dict[str, Any]
    span: tuple[int, int] | None
    confidence: int
    readability_before: float
    readability_after: float
    language_before: str
    language_after: str
    elapsed_ms: float
    notes: list[str] = field(default_factory=list)
    output_preview: str = ""

    def effective_name(self) -> str:
        """Return canonical layer name (expanding variants like gzip/powershell_encoded)."""
        if self.decoder_name == "compression":
            return str(self.params.get("container", "compression"))
        if self.decoder_name == "base64":
            if self.params.get("variant") == "powershell_encoded":
                return "powershell_encoded"
            return "base64"
        if self.decoder_name == "hex_url":
            return str(self.params.get("encoding", "hex"))
        if self.decoder_name == "strings":
            transform = str(self.params.get("transform", ""))
            if "reverse" in transform:
                return "string_reverse"
            return "string_split"
        return self.decoder_name

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "input_sha256": self.input_sha256,
            "output_sha256": self.output_sha256,
            "decoder_name": self.decoder_name,
            "effective_name": self.effective_name(),
            "params": dict(self.params),
            "span": list(self.span) if self.span is not None else None,
            "confidence": self.confidence,
            "readability_before": self.readability_before,
            "readability_after": self.readability_after,
            "language_before": self.language_before,
            "language_after": self.language_after,
            "elapsed_ms": round(self.elapsed_ms, 3),
            "notes": list(self.notes),
            "output_preview": self.output_preview,
        }


@dataclass
class Chain:
    """Ordered sequence of peeled layers (outer-to-inner discovery order)."""

    layers: list[Layer] = field(default_factory=list)

    def chain_names(self) -> list[str]:
        """Return effective layer names such as ['base64', 'gzip', 'charcodes']."""
        return [layer.effective_name() for layer in self.layers]

    def decoder_names(self) -> list[str]:
        """Return raw M3 decoder names."""
        return [layer.decoder_name for layer in self.layers]

    def to_list(self) -> list[dict[str, Any]]:
        return [layer.to_dict() for layer in self.layers]


@dataclass
class OrchestratorResult:
    """Complete result returned by descrypt.orchestrator.unpack()."""

    original_sha256: str
    final_bytes: bytes
    final_text_preview: str
    chain: Chain
    stop_reason: StopReason
    success: bool
    layers_peeled: int
    total_elapsed_ms: float
    bytes_processed: int
    final_language: str
    final_readability: float
    cross_language: bool
    alternatives_explored: int
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize result cleanly to JSON-compatible primitives (no raw bytes)."""
        return {
            "original_sha256": self.original_sha256,
            "final_text_preview": self.final_text_preview,
            "final_byte_length": len(self.final_bytes),
            "chain": self.chain.to_list(),
            "chain_names": self.chain.chain_names(),
            "stop_reason": self.stop_reason.value,
            "success": self.success,
            "layers_peeled": self.layers_peeled,
            "total_elapsed_ms": round(self.total_elapsed_ms, 3),
            "bytes_processed": self.bytes_processed,
            "final_language": self.final_language,
            "final_readability": round(self.final_readability, 2),
            "cross_language": self.cross_language,
            "alternatives_explored": self.alternatives_explored,
            "warnings": list(self.warnings),
        }
