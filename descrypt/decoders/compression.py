"""Gzip, zlib, and raw deflate decoders with decompression-bomb protection."""

from __future__ import annotations

import base64
import binascii
import re
import zlib

from descrypt.decoders.base import (
    DecodeResult,
    Decoder,
    bytes_to_text_safe,
    register_decoder,
    top_candidates,
)
from descrypt.decoders.blobs import find_base64_runs
from descrypt.decoders.limits import Deadline, check_input_size, safe_decompress
from descrypt.decoders.readability import score_readability

_B64_COMPACT_RE = re.compile(r"^[A-Za-z0-9+/_-]+={0,2}$")


def decompress_bytes(
    raw: bytes,
    deadline: Deadline | None = None,
) -> tuple[bytes, str, list[str]] | None:
    """Attempt gzip, zlib, or raw deflate decompression under strict limits.

    Returns (decompressed_bytes, container_name, notes) or None.
    """
    if not raw:
        return None

    # 1. gzip header (1f 8b)
    if len(raw) >= 3 and raw[:2] == b"\x1f\x8b":
        out, note = safe_decompress(raw, wbits=16 + zlib.MAX_WBITS, deadline=deadline)
        if out is not None:
            return out, "gzip", ["Detected gzip magic header (1f8b)."]
        return None

    # 2. zlib header check (CMF/FLG mod 31 == 0 and compression method == 8)
    if len(raw) >= 2 and (raw[0] & 0x0F) == 8 and (((raw[0] << 8) + raw[1]) % 31) == 0:
        out, note = safe_decompress(raw, wbits=zlib.MAX_WBITS, deadline=deadline)
        if out is not None:
            return out, "zlib", ["Detected valid zlib header."]
        # Fall through to raw deflate only if zlib failed cleanly without a bomb limit.
        if note and ("limit" in note or "exceeded" in note or "stopped" in note):
            return None

    # 3. Raw deflate (wbits=-15) — require plausible readable text output to avoid noise
    out, _ = safe_decompress(raw, wbits=-zlib.MAX_WBITS, deadline=deadline)
    if out is not None and score_readability(out) >= 35.0:
        return out, "deflate", ["Decompressed raw deflate stream (wbits=-15)."]

    return None


def _try_b64_decode_for_compressed(blob: str) -> bytes | None:
    if len(blob) < 16 or len(blob) % 4 == 1 or not _B64_COMPACT_RE.fullmatch(blob):
        return None
    padded = blob + ("=" * ((-len(blob)) % 4))
    try:
        if "-" in blob or "_" in blob:
            return base64.urlsafe_b64decode(padded.encode("ascii"))
        return base64.b64decode(padded.encode("ascii"), validate=True)
    except (binascii.Error, ValueError):
        return None


@register_decoder
class CompressionDecoder(Decoder):
    """Decodes gzip, zlib, and raw deflate streams (raw or Base64-wrapped)."""

    name = "compression"
    supported_languages = ("javascript", "powershell", "unknown")

    def find_candidates(self, data: bytes) -> list[DecodeResult]:
        ok, _ = check_input_size(data)
        if not ok or not data:
            return []

        deadline = Deadline()
        candidates: list[DecodeResult] = []
        seen: set[tuple[tuple[int, int] | None, str, bytes]] = set()

        # 1. Try raw bytes directly (handles raw .gz/.zlib streams and raw bombs)
        direct = decompress_bytes(data, deadline=deadline)
        if direct is not None:
            out, container, notes = direct
            readability = score_readability(out)
            confidence = max(45, min(100, int(round(readability))))
            seen.add((None, container, out))
            candidates.append(
                DecodeResult(
                    decoder_name=self.name,
                    output=out,
                    confidence=confidence,
                    params={"container": container, "inner_b64": False},
                    span=None,
                    notes=notes,
                )
            )

        if deadline.expired():
            return top_candidates(candidates)

        # 2. Try Base64-encoded compressed blobs inside text
        text = bytes_to_text_safe(data)
        probes: list[tuple[str, tuple[int, int] | None]] = []

        compact_whole = re.sub(r"\s+", "", text)
        if len(compact_whole) >= 16 and _B64_COMPACT_RE.fullmatch(compact_whole):
            probes.append((compact_whole, None))

        for blob in find_base64_runs(text, min_length=16):
            probes.append((blob.text, (blob.start, blob.end)))

        for b64_str, span in probes:
            if deadline.expired():
                break
            decoded_raw = _try_b64_decode_for_compressed(b64_str)
            if decoded_raw is None:
                continue

            res = decompress_bytes(decoded_raw, deadline=deadline)
            if res is None:
                continue

            out, container, notes = res
            readability = score_readability(out)
            if readability < 35.0:
                continue

            dedup_key = (span, container, out)
            if dedup_key in seen:
                continue
            seen.add(dedup_key)

            confidence = min(100, max(50, int(round(readability)) + 5))
            candidates.append(
                DecodeResult(
                    decoder_name=self.name,
                    output=out,
                    confidence=confidence,
                    params={"container": container, "inner_b64": True},
                    span=span,
                    notes=notes + ["Extracted Base64-wrapped compressed stream."],
                )
            )

        return top_candidates(candidates)
