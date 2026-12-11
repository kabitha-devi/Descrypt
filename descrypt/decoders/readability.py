"""Shared readability scoring for decoded candidate evaluation."""

from __future__ import annotations

import math
import re
from collections import Counter

_COMMON_TOKENS: frozenset[str] = frozenset(
    {
        # JavaScript keywords / APIs
        "function",
        "var",
        "let",
        "const",
        "return",
        "console",
        "log",
        "info",
        "warn",
        "error",
        "document",
        "window",
        "string",
        "fromcharcode",
        "atob",
        "btoa",
        "eval",
        "require",
        "length",
        "split",
        "join",
        "reverse",
        "map",
        "foreach",
        "true",
        "false",
        "null",
        "new",
        "for",
        "if",
        "else",
        # PowerShell keywords / cmdlets
        "param",
        "write-host",
        "write-output",
        "write-verbose",
        "get-date",
        "get-content",
        "get-process",
        "select-object",
        "foreach-object",
        "where-object",
        "new-object",
        "convertfrom-json",
        "encodedcommand",
        "system",
        "text",
        "encoding",
        "utf8",
        "frombase64string",
        "powershell",
        # URLs & common English prose words
        "http",
        "https",
        "example",
        "com",
        "org",
        "the",
        "and",
        "for",
        "from",
        "with",
        "this",
        "that",
        "hello",
        "world",
        "status",
        "update",
        "check",
        "host",
        "url",
        "node",
        "config",
        "static",
        "demo",
        "test",
        "message",
        "output",
        "data",
        "value",
        "is",
        "to",
        "in",
        "of",
        "on",
        "at",
    }
)

_TOKEN_RE = re.compile(r"[A-Za-z][A-Za-z0-9_-]{1,30}")
_UNBROKEN_B64_RE = re.compile(r"^[A-Za-z0-9+/=_-]{24,}$")
_BRACKET_PAIRS = {"(": ")", "[": "]", "{": "}"}
_CLOSING_TO_OPENING = {v: k for k, v in _BRACKET_PAIRS.items()}


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _bracket_quote_balance(text: str) -> float:
    """Return 0-100 score reflecting balanced delimiters and natural spacing."""
    if not text:
        return 0.0

    stripped = text.strip()
    if _UNBROKEN_B64_RE.fullmatch(stripped):
        return 10.0

    stack: list[str] = []
    delimiter_events = 0
    mismatches = 0
    for ch in text:
        if ch in _BRACKET_PAIRS:
            stack.append(ch)
            delimiter_events += 1
        elif ch in _CLOSING_TO_OPENING:
            delimiter_events += 1
            if stack and stack[-1] == _CLOSING_TO_OPENING[ch]:
                stack.pop()
            else:
                mismatches += 1

    mismatches += len(stack)
    if delimiter_events > 0:
        bracket_score = max(0.0, 100.0 * (1.0 - (mismatches / max(delimiter_events, 1))))
    else:
        bracket_score = 75.0

    double_quotes = text.count('"') - text.count('\\"') - text.count('`"')
    if double_quotes % 2 != 0:
        bracket_score -= 20.0

    space_ratio = sum(1 for ch in text if ch.isspace()) / max(len(text), 1)
    if len(text) >= 20 and space_ratio < 0.03:
        bracket_score *= 0.5

    return max(0.0, min(100.0, bracket_score))


def explain_readability(data: bytes) -> dict[str, float]:
    """Compute sub-scores and overall 0-100 readability for decoded byte data."""
    if not data:
        return {
            "printable_ratio": 0.0,
            "valid_encoding_ratio": 0.0,
            "token_score": 0.0,
            "entropy_score": 0.0,
            "balance_score": 0.0,
            "overall": 0.0,
        }

    # Check UTF-8 decoding quality
    try:
        text = data.decode("utf-8", errors="strict")
        valid_encoding_ratio = 100.0
    except UnicodeDecodeError:
        text = data.decode("utf-8", errors="replace")
        bad_chars = text.count("\ufffd")
        valid_encoding_ratio = max(
            0.0, 100.0 * (1.0 - bad_chars / max(len(text), 1))
        )

    printable_count = sum(
        1
        for ch in text
        if ch != "\ufffd" and (ch.isprintable() or ch in "\r\n\t")
    )
    printable_ratio = 100.0 * (printable_count / max(len(text), 1))

    # Token & keyword density
    words = _TOKEN_RE.findall(text)
    known_hits = 0
    if words:
        lowered = [w.lower() for w in words]
        known_hits = sum(1 for w in lowered if w in _COMMON_TOKENS)
        known_frac = known_hits / len(lowered)
        # Award token credit proportional to real-word/keyword density (known_frac)
        normal_len_frac = sum(1 for w in words if 2 <= len(w) <= 18) / len(words)
        if known_hits == 0 or known_frac < 0.04:
            token_score = known_frac * 150.0
        else:
            length_bonus = normal_len_frac * (
                35.0 if (known_frac >= 0.10 or (len(words) <= 12 and known_hits >= 2)) else 10.0
            )
            token_score = min(100.0, known_frac * 150.0 + length_bonus)
        if len(words) == 1 and len(words[0]) >= 24 and known_hits == 0:
            token_score = 0.0
    else:
        token_score = 0.0

    # Entropy band: real scripts/prose typically sit around 3.0 - 5.4 bits/byte
    entropy = _shannon_entropy(data)
    if 3.0 <= entropy <= 5.3:
        entropy_score = 100.0
    elif 1.8 <= entropy < 3.0:
        entropy_score = 60.0 + ((entropy - 1.8) / 1.2) * 40.0
    elif 5.3 < entropy <= 6.4:
        entropy_score = max(0.0, 100.0 * (1.0 - (entropy - 5.3) / 1.1))
    else:
        entropy_score = 0.0

    balance_score = _bracket_quote_balance(text)

    overall = (
        0.22 * printable_ratio
        + 0.18 * valid_encoding_ratio
        + 0.30 * token_score
        + 0.15 * entropy_score
        + 0.15 * balance_score
    )

    # Guardrails: binary/garbage, unbroken encoded runs, or tokenless dense gibberish cannot score high
    if printable_ratio < 75.0 or valid_encoding_ratio < 75.0:
        overall = min(overall, 32.0)
    if _UNBROKEN_B64_RE.fullmatch(text.strip()):
        overall = min(overall, 34.0)
    space_ratio = sum(1 for ch in text if ch.isspace()) / max(len(text), 1)
    if len(text) >= 20 and token_score < 15.0 and space_ratio < 0.03:
        overall = min(overall, 38.0)
    if len(text) >= 24 and (known_hits == 0 or (words and (known_hits / len(words)) < 0.04)):
        overall = min(overall, 49.0)

    overall = round(max(0.0, min(100.0, overall)), 2)
    return {
        "printable_ratio": round(printable_ratio, 2),
        "valid_encoding_ratio": round(valid_encoding_ratio, 2),
        "token_score": round(token_score, 2),
        "entropy_score": round(entropy_score, 2),
        "balance_score": round(balance_score, 2),
        "overall": overall,
    }


def score_readability(data: bytes) -> float:
    """Return a 0-100 readability score for decoded bytes."""
    return explain_readability(data)["overall"]
