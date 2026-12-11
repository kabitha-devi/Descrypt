"""Public entry point for Milestone 4 static script unpacking."""

from __future__ import annotations

from descrypt.orchestrator.engine import run_unpack_loop
from descrypt.orchestrator.models import (
    Chain,
    OrchestratorConfig,
    OrchestratorResult,
    StopReason,
)


def unpack(
    data: bytes,
    config: OrchestratorConfig | None = None,
) -> OrchestratorResult:
    """Statically unpack layered obfuscation without executing any script content.

    Guaranteed never to raise on untrusted or malformed inputs; errors and budget
    limits are surfaced via StopReason and warnings.
    """
    cfg = config or OrchestratorConfig()
    if not isinstance(data, (bytes, bytearray)):
        return OrchestratorResult(
            original_sha256="",
            final_bytes=b"",
            final_text_preview="",
            chain=Chain(),
            stop_reason=StopReason.INPUT_REJECTED,
            success=False,
            layers_peeled=0,
            total_elapsed_ms=0.0,
            bytes_processed=0,
            final_language="unknown",
            final_readability=0.0,
            cross_language=False,
            alternatives_explored=0,
            warnings=["Input must be bytes."],
        )

    try:
        return run_unpack_loop(bytes(data), config=cfg)
    except Exception as exc:  # Hard safety guardrail: unpack must never raise
        return OrchestratorResult(
            original_sha256="",
            final_bytes=b"",
            final_text_preview="",
            chain=Chain(),
            stop_reason=StopReason.INPUT_REJECTED,
            success=False,
            layers_peeled=0,
            total_elapsed_ms=0.0,
            bytes_processed=0,
            final_language="unknown",
            final_readability=0.0,
            cross_language=False,
            alternatives_explored=0,
            warnings=[f"Unexpected static analysis failure: {exc}"],
        )
