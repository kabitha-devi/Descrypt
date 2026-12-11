"""Safety limits and streaming decompression guards for untrusted decoder inputs."""

from __future__ import annotations

import time
import zlib

MAX_INPUT_BYTES = 5 * 1024 * 1024  # 5 MB
MAX_OUTPUT_BYTES = 10 * 1024 * 1024  # 10 MB
MAX_EXPANSION_RATIO = 100
MAX_CANDIDATES_PER_DECODER = 5
DEFAULT_TIME_BUDGET_SEC = 2.0

_CHUNK_SIZE = 16 * 1024


class Deadline:
    """Cooperative elapsed-time tracker (no threads or OS signals)."""

    def __init__(self, budget_sec: float = DEFAULT_TIME_BUDGET_SEC) -> None:
        self.start = time.monotonic()
        self.budget_sec = float(budget_sec)

    def expired(self) -> bool:
        return (time.monotonic() - self.start) >= self.budget_sec

    def elapsed(self) -> float:
        return time.monotonic() - self.start


def check_input_size(data: bytes) -> tuple[bool, str | None]:
    """Verify input does not exceed MAX_INPUT_BYTES."""
    if len(data) > MAX_INPUT_BYTES:
        return (
            False,
            f"Input size {len(data)} bytes exceeds limit of {MAX_INPUT_BYTES} bytes.",
        )
    return True, None


def safe_decompress(
    data: bytes,
    wbits: int,
    max_output_bytes: int = MAX_OUTPUT_BYTES,
    max_ratio: int = MAX_EXPANSION_RATIO,
    deadline: Deadline | None = None,
) -> tuple[bytes | None, str | None]:
    """Streamingly decompress bytes with strict output-size, ratio, and time caps.

    Uses zlib.decompressobj with max_length so decompression bombs are stopped
    before expanding into memory. Never raises on malformed or oversized inputs.
    """
    ok, size_note = check_input_size(data)
    if not ok:
        return None, size_note
    if not data:
        return None, "Empty compressed input."

    ratio_cap = max(len(data), 64) * max_ratio
    effective_cap = min(max_output_bytes, ratio_cap)
    timer = deadline or Deadline()

    try:
        decomp = zlib.decompressobj(wbits)
        chunks: list[bytes] = []
        total_out = 0

        for offset in range(0, len(data), _CHUNK_SIZE):
            if timer.expired():
                return None, "Decompression exceeded cooperative time budget."

            block = data[offset : offset + _CHUNK_SIZE]
            remaining = effective_cap - total_out
            if remaining <= 0:
                return None, (
                    f"Decompression stopped at {effective_cap} byte limit "
                    f"(max {max_ratio}x ratio / {max_output_bytes} bytes)."
                )

            out_part = decomp.decompress(block, max_length=remaining)
            if out_part:
                chunks.append(out_part)
                total_out += len(out_part)

            if decomp.unconsumed_tail:
                return None, (
                    f"Decompression stopped: output exceeded {effective_cap} byte cap."
                )

        if timer.expired():
            return None, "Decompression exceeded cooperative time budget."

        remaining = effective_cap - total_out
        tail = decomp.flush(remaining if remaining > 0 else 1)
        if tail:
            if total_out + len(tail) > effective_cap:
                return None, (
                    f"Decompression stopped: flushed output exceeded {effective_cap} bytes."
                )
            chunks.append(tail)
            total_out += len(tail)

        if not decomp.eof and wbits != -zlib.MAX_WBITS:
            # Truncated gzip/zlib stream; reject incomplete wrapper.
            return None, "Incomplete compressed stream."

        if total_out == 0:
            return None, "Decompressed output was empty."

        return b"".join(chunks), None
    except (zlib.error, OverflowError, MemoryError, ValueError) as exc:
        return None, f"Decompression rejected: {exc}"
