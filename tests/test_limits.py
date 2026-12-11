"""Unit tests for safety limits and decompression-bomb guards."""

from __future__ import annotations

import gzip
import time
import zlib

from descrypt.decoders import get_all_decoders
from descrypt.decoders.compression import CompressionDecoder
from descrypt.decoders.limits import (
    MAX_INPUT_BYTES,
    MAX_OUTPUT_BYTES,
    check_input_size,
    safe_decompress,
)


def test_oversized_input_rejected_by_all_decoders() -> None:
    oversized = b"A" * (MAX_INPUT_BYTES + 1)
    ok, note = check_input_size(oversized)
    assert ok is False
    assert note is not None

    for decoder in get_all_decoders():
        assert decoder.find_candidates(oversized) == []


def test_gzip_bomb_50mb_zeros_stopped_quickly_without_oom() -> None:
    # Build a 50 MB stream of zeros compressed with gzip (~49 KB compressed)
    bomb_raw = b"\x00" * (50 * 1024 * 1024)
    bomb_gz = gzip.compress(bomb_raw, compresslevel=9, mtime=0)
    assert len(bomb_gz) < MAX_INPUT_BYTES

    t0 = time.monotonic()
    out, note = safe_decompress(bomb_gz, wbits=16 + zlib.MAX_WBITS)
    elapsed = time.monotonic() - t0

    assert out is None
    assert note is not None
    assert "limit" in note.lower() or "cap" in note.lower() or "stopped" in note.lower()
    assert elapsed < 2.0

    # Decoder must return [] cleanly on the bomb without raising
    t1 = time.monotonic()
    candidates = CompressionDecoder().find_candidates(bomb_gz)
    assert candidates == []
    assert (time.monotonic() - t1) < 2.0


def test_safe_decompress_honors_custom_output_cap() -> None:
    payload = b"example.com static check " * 500
    compressed = zlib.compress(payload)
    out, note = safe_decompress(
        compressed, wbits=zlib.MAX_WBITS, max_output_bytes=256, max_ratio=100
    )
    assert out is None
    assert note is not None
    assert MAX_OUTPUT_BYTES > 256
