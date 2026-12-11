"""DeScrypt Milestone 3 decoders package (auto-registers all core decoders)."""

from descrypt.decoders import (
    base64_dec,
    charcodes,
    compression,
    hex_url,
    strings,
    xor,
)
from descrypt.decoders.base import (
    DecodeResult,
    Decoder,
    bytes_to_text_safe,
    get_all_decoders,
    register_decoder,
)
from descrypt.decoders.readability import explain_readability, score_readability

__all__ = [
    "DecodeResult",
    "Decoder",
    "base64_dec",
    "bytes_to_text_safe",
    "charcodes",
    "compression",
    "explain_readability",
    "get_all_decoders",
    "hex_url",
    "register_decoder",
    "score_readability",
    "strings",
    "xor",
]
