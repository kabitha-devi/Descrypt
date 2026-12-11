"""Hexadecimal (plain, 0x.., \\x.., \\u....) and URL (%XX) decoders."""

from __future__ import annotations

import re
import urllib.parse

from descrypt.decoders.base import (
    DecodeResult,
    Decoder,
    bytes_to_text_safe,
    register_decoder,
    top_candidates,
)
from descrypt.decoders.blobs import find_hex_runs, find_percent_runs, find_quoted_strings
from descrypt.decoders.limits import Deadline, check_input_size
from descrypt.decoders.readability import score_readability

_HEX_ESCAPE_RUN_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}")
_UNICODE_ESCAPE_RUN_RE = re.compile(r"(?:\\u[0-9a-fA-F]{4}){4,}")
_ZERO_X_LIST_RE = re.compile(
    r"0x[0-9a-fA-F]{1,2}(?:\s*,\s*0x[0-9a-fA-F]{1,2}){3,}"
)
_PCT_SEQ_RE = re.compile(r"%[0-9a-fA-F]{2}")


@register_decoder
class HexUrlDecoder(Decoder):
    """Decodes hex-encoded blobs/escapes and dense %XX URL-encoded strings."""

    name = "hex_url"
    supported_languages = ("javascript", "powershell", "unknown")

    def find_candidates(self, data: bytes) -> list[DecodeResult]:
        ok, _ = check_input_size(data)
        if not ok or not data:
            return []

        deadline = Deadline()
        # Skip text regex scanning on predominantly raw binary payloads (e.g. gzip bombs)
        sample = data[:2048]
        binary_bytes = sum(
            1 for b in sample if (b < 32 and b not in (9, 10, 13)) or b > 126
        )
        if sample and (binary_bytes / len(sample)) > 0.15:
            return []

        text = bytes_to_text_safe(data)
        candidates: list[DecodeResult] = []
        seen: set[tuple[tuple[int, int] | None, str, bytes]] = set()

        def _maybe_add(
            out: bytes,
            encoding: str,
            style: str,
            span: tuple[int, int] | None,
            note: str,
        ) -> None:
            if not out:
                return
            readability = score_readability(out)
            if readability < 35.0:
                return
            key = (span, encoding, out)
            if key in seen:
                return
            seen.add(key)
            candidates.append(
                DecodeResult(
                    decoder_name=self.name,
                    output=out,
                    confidence=max(1, min(100, int(round(readability)))),
                    params={"encoding": encoding, "style": style},
                    span=span,
                    notes=[note],
                )
            )

        # 1. Plain hex runs (whole input or embedded)
        stripped = text.strip()
        if (
            len(stripped) >= 16
            and len(stripped) % 2 == 0
            and re.fullmatch(r"[0-9a-fA-F]+", stripped)
        ):
            try:
                _maybe_add(
                    bytes.fromhex(stripped),
                    "hex",
                    "plain",
                    None,
                    "Decoded whole-input hexadecimal string.",
                )
            except ValueError:
                pass

        for blob in find_hex_runs(text, min_length=16):
            if deadline.expired():
                break
            try:
                _maybe_add(
                    bytes.fromhex(blob.text),
                    "hex",
                    "plain",
                    (blob.start, blob.end),
                    "Decoded embedded hexadecimal run.",
                )
            except ValueError:
                continue

        # 2. 0x48, 0x65, ... byte lists
        if "0x" in text or "0X" in text:
            for match in _ZERO_X_LIST_RE.finditer(text):
                if deadline.expired():
                    break
                byte_strs = re.findall(r"0x([0-9a-fA-F]{1,2})", match.group(0))
                raw = bytes(int(b, 16) for b in byte_strs)
                _maybe_add(
                    raw,
                    "hex",
                    "0x_list",
                    (match.start(), match.end()),
                    f"Decoded {len(byte_strs)} comma-separated 0x bytes.",
                )

        # 3. \x48\x65... runs
        if "\\x" in text:
            for match in _HEX_ESCAPE_RUN_RE.finditer(text):
                if deadline.expired():
                    break
                hex_bytes = re.findall(r"\\x([0-9a-fA-F]{2})", match.group(0))
                raw = bytes(int(b, 16) for b in hex_bytes)
                _maybe_add(
                    raw,
                    "hex",
                    "backslash_x",
                    (match.start(), match.end()),
                    f"Decoded {len(hex_bytes)} \\xNN escape sequences.",
                )

        # 4. \u0048\u0065... runs
        if "\\u" in text:
            for match in _UNICODE_ESCAPE_RUN_RE.finditer(text):
                if deadline.expired():
                    break
                code_units = [int(h, 16) for h in re.findall(r"\\u([0-9a-fA-F]{4})", match.group(0))]
                chars: list[str] = []
                valid = True
                for cp in code_units:
                    if 0xD800 <= cp <= 0xDFFF:
                        valid = False
                        break
                    chars.append(chr(cp))
                if valid and chars:
                    _maybe_add(
                        "".join(chars).encode("utf-8"),
                        "hex",
                        "backslash_u",
                        (match.start(), match.end()),
                        f"Decoded {len(code_units)} \\uNNNN escape sequences.",
                    )

        # 5. URL %XX percent-decoding (meaningful fraction >= 20% of blob chars)
        if "%" in text:
            url_targets: list[tuple[str, tuple[int, int] | None]] = []

            quoted_spans: list[tuple[int, int]] = []
            for qblob in find_quoted_strings(text, min_length=12):
                cnt = len(_PCT_SEQ_RE.findall(qblob.text))
                frac = (cnt * 3) / max(len(qblob.text), 1)
                if cnt >= 8 or (cnt >= 4 and frac >= 0.20):
                    span = (qblob.start, qblob.end)
                    quoted_spans.append(span)
                    url_targets.append((qblob.text, span))

            for pblob in find_percent_runs(text, min_escapes=4):
                if any(qs <= pblob.start and pblob.end <= qe for qs, qe in quoted_spans):
                    continue
                cnt = len(_PCT_SEQ_RE.findall(pblob.text))
                frac = (cnt * 3) / max(len(pblob.text), 1)
                if cnt >= 8 or frac >= 0.20:
                    url_targets.append((pblob.text, (pblob.start, pblob.end)))

            if not url_targets:
                whole_pct_count = len(_PCT_SEQ_RE.findall(stripped))
                if (
                    whole_pct_count >= 4
                    and not any(ch.isspace() for ch in stripped)
                    and (whole_pct_count * 3) / max(len(stripped), 1) >= 0.20
                ):
                    url_targets.append((stripped, None))

            for pct_text, span in url_targets:
                if deadline.expired():
                    break
                decoded = urllib.parse.unquote_to_bytes(pct_text)
                if decoded == pct_text.encode("utf-8", errors="replace"):
                    continue
                _maybe_add(
                    decoded,
                    "url",
                    "percent",
                    span,
                    "Decoded percent-encoded (%XX) text.",
                )

        return top_candidates(candidates)
