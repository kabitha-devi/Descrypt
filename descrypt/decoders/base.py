"""Decoder base interface, result model, safe byte helpers, and registry."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Callable

from descrypt.decoders.limits import MAX_CANDIDATES_PER_DECODER


def bytes_to_text_safe(data: bytes) -> str:
    """Decode bytes as UTF-8 replacing invalid byte sequences safely."""
    return data.decode("utf-8", errors="replace")


def looks_like_utf16le(data: bytes) -> bool:
    """Heuristically detect UTF-16LE encoded ASCII-range text (e.g. PowerShell)."""
    if len(data) >= 4 and data[:2] == b"\xff\xfe":
        return True
    if len(data) < 4 or len(data) % 2 != 0:
        return False

    odd_bytes = data[1::2]
    even_bytes = data[0::2]
    null_odd_ratio = sum(1 for b in odd_bytes if b == 0) / len(odd_bytes)
    printable_even_ratio = sum(
        1 for b in even_bytes if (32 <= b <= 126) or b in (9, 10, 13)
    ) / len(even_bytes)
    return null_odd_ratio >= 0.65 and printable_even_ratio >= 0.75


def decode_utf16le_safe(data: bytes) -> bytes | None:
    """Decode UTF-16LE bytes into UTF-8 bytes if valid, else return None."""
    payload = data[2:] if data.startswith(b"\xff\xfe") else data
    if len(payload) < 2 or len(payload) % 2 != 0:
        return None
    try:
        text = payload.decode("utf-16le", errors="strict")
    except UnicodeDecodeError:
        return None
    if not text.strip():
        return None
    return text.encode("utf-8")


@dataclass
class DecodeResult:
    """Single candidate decode produced by a decoder."""

    decoder_name: str
    output: bytes
    confidence: int
    params: dict[str, Any] = field(default_factory=dict)
    span: tuple[int, int] | None = None
    notes: list[str] = field(default_factory=list)


class Decoder(ABC):
    """Abstract base class for pure, deterministic static decoders."""

    name: str = ""
    supported_languages: tuple[str, ...] = ("javascript", "powershell", "unknown")

    @abstractmethod
    def find_candidates(self, data: bytes) -> list[DecodeResult]:
        """Return candidate decodes sorted best-first (capped by limits)."""


_DECODER_REGISTRY: list[Decoder] = []


def register_decoder(cls_or_obj: type[Decoder] | Decoder) -> Any:
    """Register a Decoder subclass or instance in the global decoder registry."""
    instance = cls_or_obj() if isinstance(cls_or_obj, type) else cls_or_obj
    if not instance.name:
        raise ValueError("Registered decoder must define a non-empty 'name'.")
    if any(existing.name == instance.name for existing in _DECODER_REGISTRY):
        return cls_or_obj
    _DECODER_REGISTRY.append(instance)
    return cls_or_obj


def get_all_decoders() -> tuple[Decoder, ...]:
    """Return all registered decoders in registration order."""
    return tuple(_DECODER_REGISTRY)


def top_candidates(
    candidates: list[DecodeResult],
    limit: int = MAX_CANDIDATES_PER_DECODER,
) -> list[DecodeResult]:
    """Sort candidates by confidence descending (deterministically) and cap count."""
    ordered = sorted(
        candidates,
        key=lambda item: (-item.confidence, -len(item.output), str(item.span)),
    )
    return ordered[:limit]
