"""Single-byte XOR brute-force and crib-assisted short repeating-key XOR decoder."""

from __future__ import annotations

import re

from descrypt.decoders.base import (
    DecodeResult,
    Decoder,
    bytes_to_text_safe,
    register_decoder,
    top_candidates,
)
from descrypt.decoders.blobs import find_hex_runs
from descrypt.decoders.limits import Deadline, check_input_size
from descrypt.decoders.readability import explain_readability, score_readability

_MAX_XOR_BRUTE_BYTES = 64 * 1024  # 64 KB cap for brute-force loops
_MAX_REPEATING_BYTES = 16 * 1024
_CRIBS: tuple[bytes, ...] = (
    b"http",
    b"function",
    b"Write-Host",
    b"Write-Output",
    b"console",
)
_XOR_TABLES: tuple[bytes, ...] = tuple(
    bytes(b ^ key for b in range(256)) for key in range(256)
)


_B64_TEXT_RE = re.compile(r"^[A-Za-z0-9+/_-]+={0,2}$")


def _is_compressed_header(buf: bytes) -> bool:
    if len(buf) >= 3 and buf[:2] == b"\x1f\x8b":
        return True
    if len(buf) >= 2 and (buf[0] & 0x0F) == 8 and (((buf[0] << 8) + buf[1]) % 31) == 0:
        return True
    return False


def _fast_printable_ratio(buf: bytes) -> float:
    if not buf:
        return 0.0
    printable = sum(1 for b in buf if (32 <= b <= 126) or b in (9, 10, 13))
    return printable / len(buf)


def _xor_repeating(buf: bytes, key: bytes) -> bytes:
    key_len = len(key)
    return bytes(b ^ key[idx % key_len] for idx, b in enumerate(buf))


def _derive_crib_keys(
    buf: bytes,
    key_len: int,
    deadline: Deadline,
) -> list[tuple[bytes, bytes]]:
    """Find candidate repeating keys of length key_len matching known cribs."""
    found: list[tuple[bytes, bytes]] = []
    seen_keys: set[bytes] = set()
    for crib in _CRIBS:
        if len(buf) < len(crib) or len(crib) < key_len:
            continue
        limit = len(buf) - len(crib) + 1
        for offset in range(limit):
            if deadline.expired():
                return found
            slots: list[int | None] = [None] * key_len
            consistent = True
            for i, p_byte in enumerate(crib):
                k_idx = (offset + i) % key_len
                k_val = buf[offset + i] ^ p_byte
                if slots[k_idx] is None:
                    slots[k_idx] = k_val
                elif slots[k_idx] != k_val:
                    consistent = False
                    break
            if not consistent or any(v is None for v in slots):
                continue
            key_bytes = bytes(v for v in slots if v is not None)
            # Ignore trivial all-zero or single-repeated-byte keys (already covered by single-byte XOR)
            if not any(key_bytes) or len(set(key_bytes)) == 1:
                continue
            if key_bytes not in seen_keys:
                seen_keys.add(key_bytes)
                found.append((key_bytes, crib))
    return found


@register_decoder
class XorDecoder(Decoder):
    """Brute-forces single-byte XOR (1-255) and crib-checked 2-4 byte XOR."""

    name = "xor"
    supported_languages = ("javascript", "powershell", "unknown")

    def find_candidates(self, data: bytes) -> list[DecodeResult]:
        ok, _ = check_input_size(data)
        if not ok or not data:
            return []

        deadline = Deadline()
        text = bytes_to_text_safe(data)
        candidates: list[DecodeResult] = []
        seen: set[tuple[tuple[int, int] | None, bytes]] = set()

        targets: list[tuple[bytes, tuple[int, int] | None, str]] = []

        # 1. Whole-input hex string
        stripped = text.strip()
        if (
            16 <= len(stripped) <= _MAX_XOR_BRUTE_BYTES * 2
            and len(stripped) % 2 == 0
            and re.fullmatch(r"[0-9a-fA-F]+", stripped)
        ):
            try:
                targets.append((bytes.fromhex(stripped), None, "hex"))
            except ValueError:
                pass

        # 2. Embedded hex runs (e.g. inside JS/PS XOR stubs)
        for hblob in find_hex_runs(text, min_length=16):
            if len(hblob.text) > _MAX_XOR_BRUTE_BYTES * 2:
                continue
            try:
                targets.append((bytes.fromhex(hblob.text), (hblob.start, hblob.end), "hex"))
            except ValueError:
                continue

        # 3. Raw binary or non-high-readability raw bytes (skip compressed headers & valid Base64 text)
        is_pure_b64 = len(stripped) >= 24 and bool(_B64_TEXT_RE.fullmatch(stripped))
        raw_baseline = score_readability(data) if len(data) <= _MAX_XOR_BRUTE_BYTES else 100.0
        if (
            len(data) <= _MAX_XOR_BRUTE_BYTES
            and not _is_compressed_header(data)
            and not is_pure_b64
            and (_fast_printable_ratio(data) < 0.78 or raw_baseline < 65.0)
        ):
            targets.append((data, None, "raw"))

        for buf, span, source in targets:
            if deadline.expired() or len(buf) < 8:
                break

            min_score = max(55.0, raw_baseline + 12.0) if source == "raw" else 55.0
            best_single_score = 0.0
            prefix = buf[:512]
            for key in range(1, 256):
                if deadline.expired():
                    break
                table = _XOR_TABLES[key]
                if _fast_printable_ratio(prefix.translate(table)) < 0.93:
                    continue
                decoded = buf.translate(table)
                if _fast_printable_ratio(decoded) < 0.96:
                    continue
                details = explain_readability(decoded)
                readability = details["overall"]
                if readability < min_score or details["token_score"] < 25.0:
                    continue
                best_single_score = max(best_single_score, readability)
                dedup_key = (span, decoded)
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)
                candidates.append(
                    DecodeResult(
                        decoder_name=self.name,
                        output=decoded,
                        confidence=min(100, int(round(readability))),
                        params={"xor_key": key, "key_length": 1, "source": source},
                        span=span,
                        notes=[f"Single-byte XOR key {key} (0x{key:02x})."],
                    )
                )

            # Repeating-key XOR (keys length 2..4) only via strict crib matching on binary/non-ASCII blobs
            if (
                best_single_score < 70.0
                and 16 <= len(buf) <= _MAX_REPEATING_BYTES
                and _fast_printable_ratio(buf) < 0.90
                and not deadline.expired()
            ):
                for key_len in (2, 3, 4):
                    if deadline.expired():
                        break
                    for key_bytes, crib in _derive_crib_keys(buf, key_len, deadline):
                        decoded = _xor_repeating(buf, key_bytes)
                        if _fast_printable_ratio(decoded) < 0.95:
                            continue
                        details = explain_readability(decoded)
                        if details["overall"] < 65.0 or details["token_score"] < 30.0:
                            continue
                        readability = details["overall"]
                        dedup_key = (span, decoded)
                        if dedup_key in seen:
                            continue
                        seen.add(dedup_key)
                        candidates.append(
                            DecodeResult(
                                decoder_name=self.name,
                                output=decoded,
                                confidence=min(100, int(round(readability))),
                                params={
                                    "xor_key": list(key_bytes),
                                    "key_length": key_len,
                                    "crib": crib.decode("ascii"),
                                    "source": source,
                                },
                                span=span,
                                notes=[
                                    f"Repeating {key_len}-byte XOR key {list(key_bytes)} matched crib '{crib.decode('ascii')}'."
                                ],
                            )
                        )

        return top_candidates(candidates)
