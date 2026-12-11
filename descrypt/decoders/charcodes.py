"""Char-code array decoders for JavaScript and PowerShell (explicit tokenizer)."""

from __future__ import annotations

import re

from descrypt.decoders.base import (
    DecodeResult,
    Decoder,
    bytes_to_text_safe,
    register_decoder,
    top_candidates,
)
from descrypt.decoders.limits import Deadline, check_input_size
from descrypt.decoders.readability import score_readability

_SIMPLE_EXPR_RE = re.compile(
    r"^\s*\(?\s*(0x[0-9a-fA-F]+|\d+)\s*(?:([+-])\s*(0x[0-9a-fA-F]+|\d+)\s*)?\)?\s*$"
)
_JS_FROM_CHAR_CODE_RE = re.compile(
    r"String\.fromCharCode(?:\.apply\s*\(\s*null\s*,\s*\[\s*([^\]]+)\s*\]\s*\)|"
    r"\(\s*(?:\.\.\.\s*\[\s*([^\]]+)\s*\]|([^\)]+))\s*\))",
    re.DOTALL,
)
_JS_MAP_CHAR_CODE_RE = re.compile(
    r"\[\s*((?:0x[0-9a-fA-F]+|\d+)(?:\s*,\s*(?:0x[0-9a-fA-F]+|\d+)){3,})\s*\]"
    r"\.map\s*\(\s*\(?\s*([A-Za-z_$][\w$]*)\s*\)?\s*=>\s*String\.fromCharCode\s*\(\s*"
    r"\2(?:\s*([+-])\s*(0x[0-9a-fA-F]+|\d+))?\s*\)\s*\)\.join\s*\(\s*['\"]{2}\s*\)",
    re.DOTALL,
)
_PS_CHAR_CONCAT_RE = re.compile(
    r"(?:\[char\]\s*(?:0x[0-9a-fA-F]+|\d+))(?:\s*\+\s*\[char\]\s*(?:0x[0-9a-fA-F]+|\d+)){3,}",
    re.IGNORECASE | re.DOTALL,
)
_PS_CHAR_ARRAY_RE = re.compile(
    r"(?:-join\s*\(\s*\[char\[\]\]\s*@?\(\s*([^\)]+)\s*\)\s*\)|"
    r"\(\s*\[char\[\]\]\s*@?\(\s*([^\)]+)\s*\)\s*-join\s*['\"]{2}\s*\))",
    re.IGNORECASE | re.DOTALL,
)


def _parse_int_atom(atom: str) -> int | None:
    atom = atom.strip()
    try:
        return int(atom, 16) if atom.lower().startswith("0x") else int(atom, 10)
    except ValueError:
        return None


def _parse_number_expr(token: str) -> int | None:
    """Safely parse integer literal or trivial 'a + b' / 'a - b' expression."""
    match = _SIMPLE_EXPR_RE.fullmatch(token)
    if not match:
        return None
    left = _parse_int_atom(match.group(1))
    if left is None:
        return None
    op = match.group(2)
    right_raw = match.group(3)
    if op and right_raw:
        right = _parse_int_atom(right_raw)
        if right is None:
            return None
        return left + right if op == "+" else left - right
    return left


def _decode_codepoint_list(items: list[str], offset: int = 0) -> bytes | None:
    """Convert numeric tokens into UTF-8 bytes, rejecting invalid Unicode points."""
    if len(items) < 4:
        return None
    chars: list[str] = []
    for raw in items:
        val = _parse_number_expr(raw)
        if val is None:
            return None
        cp = val + offset
        if cp < 0 or cp > 0x10FFFF or (0xD800 <= cp <= 0xDFFF):
            return None
        chars.append(chr(cp))
    return "".join(chars).encode("utf-8")


@register_decoder
class CharCodesDecoder(Decoder):
    """Decodes JS String.fromCharCode and PowerShell [char] array constructions."""

    name = "charcodes"
    supported_languages = ("javascript", "powershell")

    def find_candidates(self, data: bytes) -> list[DecodeResult]:
        ok, _ = check_input_size(data)
        if not ok or not data:
            return []

        deadline = Deadline()
        text = bytes_to_text_safe(data)
        candidates: list[DecodeResult] = []
        seen: set[tuple[tuple[int, int], bytes]] = set()

        def _add_candidate(
            out: bytes | None,
            span: tuple[int, int],
            style: str,
            count: int,
        ) -> None:
            if out is None or not out:
                return
            key = (span, out)
            if key in seen:
                return
            seen.add(key)
            readability = score_readability(out)
            confidence = min(100, max(30, int(round(readability)) + 10))
            candidates.append(
                DecodeResult(
                    decoder_name=self.name,
                    output=out,
                    confidence=confidence,
                    params={"style": style, "char_count": count},
                    span=span,
                    notes=[f"Decoded {count} char codes via {style}."],
                )
            )

        # 1. JS String.fromCharCode(...) / .apply / spread
        for match in _JS_FROM_CHAR_CODE_RE.finditer(text):
            if deadline.expired():
                break
            body = next((g for g in match.groups() if g is not None), "")
            items = [part.strip() for part in body.split(",") if part.strip()]
            out = _decode_codepoint_list(items)
            _add_candidate(
                out,
                (match.start(), match.end()),
                "js_fromCharCode",
                len(items),
            )

        # 2. JS [n, ...].map(x => String.fromCharCode(x +- k)).join("")
        for match in _JS_MAP_CHAR_CODE_RE.finditer(text):
            if deadline.expired():
                break
            items = [part.strip() for part in match.group(1).split(",") if part.strip()]
            offset = 0
            if match.group(3) and match.group(4):
                delta = _parse_int_atom(match.group(4))
                if delta is None:
                    continue
                offset = delta if match.group(3) == "+" else -delta
            out = _decode_codepoint_list(items, offset=offset)
            _add_candidate(
                out,
                (match.start(), match.end()),
                "js_map_fromCharCode",
                len(items),
            )

        # 3. PowerShell [char]72 + [char]101 + ...
        for match in _PS_CHAR_CONCAT_RE.finditer(text):
            if deadline.expired():
                break
            items = re.findall(
                r"\[char\]\s*(0x[0-9a-fA-F]+|\d+)", match.group(0), re.IGNORECASE
            )
            out = _decode_codepoint_list(items)
            _add_candidate(
                out,
                (match.start(), match.end()),
                "ps_char_concat",
                len(items),
            )

        # 4. PowerShell -join ([char[]](...)) / ([char[]]@(...) -join '')
        for match in _PS_CHAR_ARRAY_RE.finditer(text):
            if deadline.expired():
                break
            body = next((g for g in match.groups() if g is not None), "")
            items = [part.strip() for part in body.split(",") if part.strip()]
            out = _decode_codepoint_list(items)
            _add_candidate(
                out,
                (match.start(), match.end()),
                "ps_char_array",
                len(items),
            )

        return top_candidates(candidates)
