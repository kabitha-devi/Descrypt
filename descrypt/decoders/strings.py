"""String concatenation, array join, and reversal decoders (explicit tokenizer)."""

from __future__ import annotations

import re

from descrypt.decoders.base import (
    DecodeResult,
    Decoder,
    bytes_to_text_safe,
    register_decoder,
    top_candidates,
)
from descrypt.decoders.blobs import find_quoted_strings
from descrypt.decoders.limits import Deadline, check_input_size
from descrypt.decoders.readability import score_readability

_PS_ESCAPE_LOOKUP = {
    "`": "`",
    '"': '"',
    "$": "$",
    "r": "\r",
    "n": "\n",
    "t": "\t",
    "0": "\0",
}
_JS_ESCAPE_LOOKUP = {
    "\\": "\\",
    '"': '"',
    "'": "'",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "b": "\b",
    "f": "\f",
    "0": "\0",
}

_JS_LIT_PATTERN = r"\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'"
_PS_LIT_PATTERN = r"\"(?:[^\"`]|`.)*\"|'(?:[^']|'')*'"

_JS_CONCAT_RE = re.compile(
    rf"(?:{_JS_LIT_PATTERN})(?:\s*\+\s*(?:{_JS_LIT_PATTERN})){{1,}}",
    re.DOTALL,
)
_PS_CONCAT_RE = re.compile(
    rf"(?:{_PS_LIT_PATTERN})(?:\s*\+\s*(?:{_PS_LIT_PATTERN})){{1,}}",
    re.DOTALL,
)
_JS_ARRAY_JOIN_RE = re.compile(
    rf"\[\s*((?:{_JS_LIT_PATTERN})(?:\s*,\s*(?:{_JS_LIT_PATTERN})){{1,}})\s*\]\s*\.join\s*\(\s*['\"]{{2}}\s*\)",
    re.DOTALL,
)
_PS_ARRAY_JOIN_RE = re.compile(
    rf"@?\(\s*((?:{_PS_LIT_PATTERN})(?:\s*,\s*(?:{_PS_LIT_PATTERN})){{1,}})\s*\)\s*-join\s*['\"]{{2}}",
    re.IGNORECASE | re.DOTALL,
)
_JS_REVERSE_LITERAL_RE = re.compile(
    rf"({_JS_LIT_PATTERN})\s*\.split\s*\(\s*['\"]{{2}}\s*\)\s*\.reverse\s*\(\s*\)\s*\.join\s*\(\s*['\"]{{2}}\s*\)",
    re.DOTALL,
)
_JS_REVERSE_VAR_RE = re.compile(
    rf"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*({_JS_LIT_PATTERN})\s*;"
    r"[\s\S]{0,120}?\1\.split\s*\(\s*['\"]{2}\s*\)\s*\.reverse\s*\(\s*\)\s*\.join\s*\(\s*['\"]{2}\s*\)",
)
_PS_REVERSE_VAR_RE = re.compile(
    rf"\$([A-Za-z_][A-Za-z0-9_]*)\s*=\s*({_PS_LIT_PATTERN})"
    r"[\s\S]{0,160}?\[array\]::Reverse\([^\)]*\)",
    re.IGNORECASE,
)


def _unescape_ps_literal(token: str) -> str:
    quote = token[0]
    inner = token[1:-1]
    if quote == "'":
        return inner.replace("''", "'")
    out: list[str] = []
    idx = 0
    while idx < len(inner):
        ch = inner[idx]
        if ch == "`" and idx + 1 < len(inner):
            nxt = inner[idx + 1]
            out.append(_PS_ESCAPE_LOOKUP.get(nxt, nxt))
            idx += 2
        else:
            out.append(ch)
            idx += 1
    return "".join(out)


def _unescape_js_literal(token: str) -> str:
    inner = token[1:-1]
    out: list[str] = []
    idx = 0
    while idx < len(inner):
        ch = inner[idx]
        if ch == "\\" and idx + 1 < len(inner):
            nxt = inner[idx + 1]
            if nxt == "x" and idx + 3 < len(inner):
                hex_part = inner[idx + 2 : idx + 4]
                if all(c in "0123456789abcdefABCDEF" for c in hex_part):
                    out.append(chr(int(hex_part, 16)))
                    idx += 4
                    continue
            if nxt == "u" and idx + 5 < len(inner):
                hex_part = inner[idx + 2 : idx + 6]
                if all(c in "0123456789abcdefABCDEF" for c in hex_part):
                    cp = int(hex_part, 16)
                    if not (0xD800 <= cp <= 0xDFFF):
                        out.append(chr(cp))
                        idx += 6
                        continue
            out.append(_JS_ESCAPE_LOOKUP.get(nxt, nxt))
            idx += 2
        else:
            out.append(ch)
            idx += 1
    return "".join(out)


def _decode_literal(token: str, is_powershell: bool) -> str:
    """Unescape a single- or double-quoted literal using explicit PS/JS rules."""
    if is_powershell:
        return _unescape_ps_literal(token)
    return _unescape_js_literal(token)


@register_decoder
class StringsDecoder(Decoder):
    """Decodes string concatenation, array joins, and string reversals."""

    name = "strings"
    supported_languages = ("javascript", "powershell")

    def find_candidates(self, data: bytes) -> list[DecodeResult]:
        ok, _ = check_input_size(data)
        if not ok or not data:
            return []

        deadline = Deadline()
        text = bytes_to_text_safe(data)
        candidates: list[DecodeResult] = []
        seen: set[tuple[tuple[int, int] | None, bytes]] = set()

        def _add(
            decoded_text: str,
            span: tuple[int, int] | None,
            transform: str,
            note: str,
            bonus: int = 0,
        ) -> None:
            if len(decoded_text) < 8:
                return
            out_bytes = decoded_text.encode("utf-8", errors="replace")
            key = (span, out_bytes)
            if key in seen:
                return
            seen.add(key)
            readability = score_readability(out_bytes)
            confidence = min(100, max(25, int(round(readability)) + bonus))
            candidates.append(
                DecodeResult(
                    decoder_name=self.name,
                    output=out_bytes,
                    confidence=confidence,
                    params={"transform": transform},
                    span=span,
                    notes=[note],
                )
            )

        has_quotes = ('"' in text) or ("'" in text)
        explicit_reverse_matched = False

        if has_quotes:
            # 1. Explicit concatenation chains ("ab" + "cd" + ...)
            for match in _JS_CONCAT_RE.finditer(text):
                if deadline.expired():
                    break
                ctx_prefix = text[max(0, match.start() - 80) : match.start()]
                if re.search(r"\$[A-Za-z_][A-Za-z0-9_]*\s*=\s*$", ctx_prefix):
                    continue
                chunk_tokens = re.findall(_JS_LIT_PATTERN, match.group(0), re.DOTALL)
                joined = "".join(_unescape_js_literal(tok) for tok in chunk_tokens)
                _add(
                    joined,
                    (match.start(), match.end()),
                    "concatenation",
                    f"Joined {len(chunk_tokens)} concatenated JS string literals.",
                    bonus=8,
                )

            for match in _PS_CONCAT_RE.finditer(text):
                if deadline.expired():
                    break
                ctx_prefix = text[max(0, match.start() - 80) : match.start()]
                if re.search(r"\b(?:const|let|var)\s+[A-Za-z_$][\w$]*\s*=\s*$", ctx_prefix):
                    continue
                chunk_tokens = re.findall(_PS_LIT_PATTERN, match.group(0), re.DOTALL)
                joined = "".join(_unescape_ps_literal(tok) for tok in chunk_tokens)
                _add(
                    joined,
                    (match.start(), match.end()),
                    "concatenation",
                    f"Joined {len(chunk_tokens)} concatenated PowerShell string literals.",
                    bonus=8,
                )

            # 2. JS ["a", "b"].join("")
            for match in _JS_ARRAY_JOIN_RE.finditer(text):
                if deadline.expired():
                    break
                chunk_tokens = re.findall(_JS_LIT_PATTERN, match.group(1), re.DOTALL)
                joined = "".join(_unescape_js_literal(tok) for tok in chunk_tokens)
                _add(
                    joined,
                    (match.start(), match.end()),
                    "js_array_join",
                    f"Joined {len(chunk_tokens)} JS array literal elements.",
                    bonus=10,
                )

            # 3. PS @("a", "b") -join ""
            for match in _PS_ARRAY_JOIN_RE.finditer(text):
                if deadline.expired():
                    break
                chunk_tokens = re.findall(_PS_LIT_PATTERN, match.group(1), re.DOTALL)
                joined = "".join(_unescape_ps_literal(tok) for tok in chunk_tokens)
                _add(
                    joined,
                    (match.start(), match.end()),
                    "ps_array_join",
                    f"Joined {len(chunk_tokens)} PowerShell array elements.",
                    bonus=10,
                )

            # 4. Explicit string reversals (JS literal, JS variable, PS variable)
            for match in _JS_REVERSE_LITERAL_RE.finditer(text):
                if deadline.expired():
                    break
                explicit_reverse_matched = True
                decoded = _unescape_js_literal(match.group(1))[::-1]
                _add(
                    decoded,
                    (match.start(), match.end()),
                    "js_reverse",
                    "Reversed JS .split('').reverse().join('') literal.",
                    bonus=12,
                )

            for match in _JS_REVERSE_VAR_RE.finditer(text):
                if deadline.expired():
                    break
                explicit_reverse_matched = True
                decoded = _unescape_js_literal(match.group(2))[::-1]
                _add(
                    decoded,
                    (match.start(), match.end()),
                    "js_reverse_var",
                    "Reversed JS variable string via .split('').reverse().join('').",
                    bonus=12,
                )

            for match in _PS_REVERSE_VAR_RE.finditer(text):
                if deadline.expired():
                    break
                explicit_reverse_matched = True
                decoded = _unescape_ps_literal(match.group(2))[::-1]
                _add(
                    decoded,
                    (match.start(), match.end()),
                    "ps_reverse",
                    "Reversed PowerShell string via [array]::Reverse pattern.",
                    bonus=12,
                )

        # 5. "Looks reversed" readability heuristic when explicit wrapper isn't already matched
        if not explicit_reverse_matched and not deadline.expired():
            if has_quotes:
                for qblob in find_quoted_strings(text, min_length=12):
                    if deadline.expired():
                        break
                    raw_inner = qblob.text
                    fwd_score = score_readability(raw_inner.encode("utf-8", errors="replace"))
                    rev_str = raw_inner[::-1]
                    rev_score = score_readability(rev_str.encode("utf-8", errors="replace"))
                    if rev_score >= 55.0 and (rev_score - fwd_score) >= 18.0:
                        _add(
                            rev_str,
                            (qblob.start, qblob.end),
                            "looks_reversed",
                            f"Reversed literal scored higher readability ({rev_score:.0f} vs {fwd_score:.0f}).",
                        )

            stripped = text.strip()
            if 12 <= len(stripped) <= 16384 and any(ch.isspace() for ch in stripped):
                fwd_score = score_readability(stripped.encode("utf-8", errors="replace"))
                rev_str = stripped[::-1]
                rev_score = score_readability(rev_str.encode("utf-8", errors="replace"))
                if rev_score >= 55.0 and (rev_score - fwd_score) >= 18.0:
                    _add(
                        rev_str,
                        None,
                        "looks_reversed",
                        f"Reversed whole text scored higher readability ({rev_score:.0f} vs {fwd_score:.0f}).",
                    )

        return top_candidates(candidates)
