"""Base64 and PowerShell -EncodedCommand decoder."""

from __future__ import annotations

import base64
import binascii
import re

from descrypt.decoders.base import (
    DecodeResult,
    Decoder,
    bytes_to_text_safe,
    decode_utf16le_safe,
    looks_like_utf16le,
    register_decoder,
    top_candidates,
)
from descrypt.decoders.blobs import find_base64_runs, find_quoted_strings
from descrypt.decoders.limits import Deadline, check_input_size
from descrypt.decoders.readability import score_readability

_MIN_B64_CHARS = 24
_B64_CLEAN_RE = re.compile(r"^[A-Za-z0-9+/_-]+={0,2}$")
_ENC_FLAG_RE = re.compile(
    r"(?:^|[\s\"'])-(?:e|en|enc|enco|encod|encode|encoded|encodedc|encodedco|"
    r"encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+[\"']?$",
    re.IGNORECASE,
)


def _decode_b64_blob(cleaned: str) -> tuple[bytes, str] | None:
    """Decode standard or URL-safe Base64 string, tolerating missing padding."""
    if len(cleaned) < _MIN_B64_CHARS:
        return None
    if not _B64_CLEAN_RE.fullmatch(cleaned):
        return None

    # Ignore pure hex/decimal runs or non-encoded words if padding remainder is invalid (len % 4 == 1).
    if len(cleaned) % 4 == 1:
        return None

    variant = "urlsafe" if ("-" in cleaned or "_" in cleaned) else "standard"
    padded = cleaned + ("=" * ((-len(cleaned)) % 4))
    try:
        if variant == "urlsafe":
            raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        else:
            raw = base64.b64decode(padded.encode("ascii"), validate=True)
    except (binascii.Error, ValueError):
        return None

    if not raw:
        return None
    return raw, variant


@register_decoder
class Base64Decoder(Decoder):
    """Detects and decodes standard, URL-safe, and PowerShell UTF-16LE Base64 blobs."""

    name = "base64"
    supported_languages = ("javascript", "powershell", "unknown")

    def find_candidates(self, data: bytes) -> list[DecodeResult]:
        ok, _ = check_input_size(data)
        if not ok or not data:
            return []

        deadline = Deadline()
        text = bytes_to_text_safe(data)
        candidates: list[DecodeResult] = []
        seen_keys: set[tuple[tuple[int, int] | None, bytes]] = set()

        probe_items: list[tuple[str, tuple[int, int] | None]] = []

        # 1. Whole-input Base64 (tolerating whitespace/newlines)
        whole_compact = re.sub(r"\s+", "", text)
        if _B64_CLEAN_RE.fullmatch(whole_compact) and len(whole_compact) >= _MIN_B64_CHARS:
            probe_items.append((whole_compact, None))
        else:
            # 2. Embedded Base64 runs
            for blob in find_base64_runs(text, min_length=_MIN_B64_CHARS):
                probe_items.append((blob.text, (blob.start, blob.end)))

            # 3. Quoted strings containing line-wrapped Base64
            for qblob in find_quoted_strings(text, min_length=_MIN_B64_CHARS):
                compact = re.sub(r"\s+", "", qblob.text)
                if len(compact) >= _MIN_B64_CHARS and _B64_CLEAN_RE.fullmatch(compact):
                    probe_items.append((compact, (qblob.start, qblob.end)))

        for cleaned, span in probe_items:
            if deadline.expired():
                break

            decoded_pair = _decode_b64_blob(cleaned)
            if decoded_pair is None:
                continue
            raw, variant = decoded_pair

            notes: list[str] = []
            context_start = max(0, (span[0] if span else 0) - 48)
            prefix_ctx = text[context_start : (span[0] if span else 0)]
            has_ps_flag = bool(_ENC_FLAG_RE.search(prefix_ctx))
            if has_ps_flag:
                notes.append("Found PowerShell -EncodedCommand flag context.")

            output = raw
            if looks_like_utf16le(raw):
                utf8_bytes = decode_utf16le_safe(raw)
                if utf8_bytes is not None:
                    output = utf8_bytes
                    variant = "powershell_encoded"
                    notes.append("Decoded UTF-16LE PowerShell command bytes.")

            is_compressed_stream = (
                (len(output) >= 3 and output[:2] == b"\x1f\x8b")
                or (
                    len(output) >= 4
                    and (output[0] & 0x0F) == 8
                    and (((output[0] << 8) + output[1]) % 31) == 0
                )
            )
            if is_compressed_stream and variant != "powershell_encoded":
                notes.append("Decoded Base64 into compressed binary stream.")

            # Check if decoded ASCII itself looks like another Base64/hex encoded layer
            out_ascii_compact = ""
            is_nested_encoded = False
            if not is_compressed_stream and variant != "powershell_encoded":
                try:
                    out_ascii_compact = re.sub(r"\s+", "", output.decode("ascii"))
                    if (
                        len(out_ascii_compact) >= _MIN_B64_CHARS
                        and _B64_CLEAN_RE.fullmatch(out_ascii_compact)
                        and len(out_ascii_compact) % 4 != 1
                    ):
                        is_nested_encoded = True
                        notes.append("Decoded Base64 into nested Base64 layer.")
                except UnicodeDecodeError:
                    pass

            readability = score_readability(output)
            if (
                readability < 35.0
                and variant != "powershell_encoded"
                and not has_ps_flag
                and not is_compressed_stream
                and not is_nested_encoded
            ):
                continue

            confidence = int(round(readability))
            if variant == "powershell_encoded":
                confidence = min(100, max(confidence, 70) + (10 if has_ps_flag else 5))
            elif is_compressed_stream:
                confidence = max(confidence, 72)
            elif is_nested_encoded:
                confidence = max(confidence, 60)
            elif has_ps_flag:
                confidence = min(100, confidence + 10)

            dedup_span = None if (span is not None and text[: span[0]].strip() == "" and text[span[1] :].strip() == "") else span
            dedup_key = (dedup_span, output)
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)

            candidates.append(
                DecodeResult(
                    decoder_name=self.name,
                    output=output,
                    confidence=max(1, min(100, confidence)),
                    params={"variant": variant, "encoded_len": len(cleaned)},
                    span=dedup_span,
                    notes=notes,
                )
            )

        return top_candidates(candidates)
