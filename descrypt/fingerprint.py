"""Statistical obfuscation fingerprinting for static script analysis."""

from __future__ import annotations

import math
import re
from collections import Counter

from descrypt.models import FingerprintResult

_STRING_LITERAL_RE = re.compile(
    r"@(['\"])\r?\n([\s\S]*?)\r?\n\1@|"
    r"\"((?:[^\"\\`]|\\.|`.)*)\"|"
    r"'((?:[^'\\]|\\.|'')*)'|"
    r"`((?:[^`\\]|\\.)*)`"
)
_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
_ESCAPE_SEQUENCE_RE = re.compile(
    r"\\x[0-9a-fA-F]{2}|\\u\{[0-9a-fA-F]+\}|\\u[0-9a-fA-F]{4}|%[0-9a-fA-F]{2}"
)


def _shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (bits per character) over the raw text."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    return -sum(
        (count / length) * math.log2(count / length) for count in counts.values()
    )


def _non_alnum_ratio(text: str) -> float:
    """Compute the ratio of non-alphanumeric, non-whitespace characters to total length."""
    if not text:
        return 0.0
    symbol_count = sum(1 for ch in text if not ch.isalnum() and not ch.isspace())
    return symbol_count / len(text)


def _longest_string_literal_length(text: str) -> int:
    """Return the character length of the longest quoted literal or here-string."""
    longest = 0
    for match in _STRING_LITERAL_RE.finditer(text):
        # Groups: 2 (here-string), 3 (double), 4 (single), 5 (backtick)
        content = next(
            (group for group in match.groups()[1:] if group is not None), ""
        )
        if len(content) > longest:
            longest = len(content)
    return longest


def _is_plausible_base64(token: str) -> bool:
    """Filter out plain alphabetic identifiers so only Base64-like blobs are counted."""
    if len(token) < 24:
        return False
    has_upper = any("A" <= ch <= "Z" for ch in token)
    has_lower = any("a" <= ch <= "z" for ch in token)
    has_digit = any("0" <= ch <= "9" for ch in token)
    has_b64_punct = ("+" in token) or ("/" in token) or token.endswith("=")
    if has_b64_punct:
        return True
    # Without + / =, require digits alongside letters (typical encoded payload) or long mixed-case+digit.
    return has_digit and (has_upper or has_lower)


def _count_base64_blobs(text: str) -> int:
    """Count contiguous Base64-looking blobs of length >= 24."""
    return sum(
        1
        for match in _BASE64_CANDIDATE_RE.finditer(text)
        if _is_plausible_base64(match.group(0))
    )


def _count_escape_sequences(text: str) -> int:
    """Count \\xNN, \\uNNNN, \\u{...}, and %XX escape sequences."""
    return len(_ESCAPE_SEQUENCE_RE.findall(text))


def _average_line_length(text: str) -> float:
    """Compute average character count per line."""
    if not text:
        return 0.0
    lines = text.splitlines()
    if not lines:
        return float(len(text))
    return sum(len(line) for line in lines) / len(lines)


def compute_fingerprint(text: str) -> FingerprintResult:
    """Compute static obfuscation fingerprint metrics and a 0-100 likelihood score."""
    if not text or not text.strip():
        return FingerprintResult(
            entropy=0.0,
            non_alnum_ratio=0.0,
            longest_string_length=0,
            base64_blob_count=0,
            escape_sequence_count=0,
            avg_line_length=0.0,
            obfuscation_likelihood=0,
            explanation="Empty input; no obfuscation indicators detected.",
        )

    entropy = round(_shannon_entropy(text), 3)
    non_alnum_ratio = round(_non_alnum_ratio(text), 3)
    longest_string_length = _longest_string_literal_length(text)
    base64_blob_count = _count_base64_blobs(text)
    escape_sequence_count = _count_escape_sequences(text)
    avg_line_length = round(_average_line_length(text), 2)

    score = 0.0
    reasons: list[str] = []

    if entropy > 4.4:
        entropy_pts = min(25.0, (entropy - 4.4) / 1.2 * 25.0)
        score += entropy_pts
        reasons.append(f"elevated Shannon entropy ({entropy:.2f})")

    if non_alnum_ratio > 0.28:
        symbol_pts = min(20.0, (non_alnum_ratio - 0.28) / 0.30 * 20.0)
        score += symbol_pts
        reasons.append(f"high symbol/non-alphanumeric ratio ({non_alnum_ratio:.0%})")

    if longest_string_length > 60:
        str_pts = min(20.0, (longest_string_length - 60) / 240.0 * 20.0)
        score += str_pts
        reasons.append(f"long string literal ({longest_string_length} chars)")

    if base64_blob_count > 0:
        b64_pts = min(25.0, 18.0 + (base64_blob_count - 1) * 7.0)
        score += b64_pts
        blob_word = "blob" if base64_blob_count == 1 else "blobs"
        reasons.append(f"{base64_blob_count} long Base64-like {blob_word}")

    if escape_sequence_count >= 2:
        esc_pts = min(25.0, escape_sequence_count * 2.5)
        score += esc_pts
        reasons.append(f"{escape_sequence_count} encoded escape sequences")

    if avg_line_length > 120.0:
        line_pts = min(15.0, (avg_line_length - 120.0) / 200.0 * 15.0)
        score += line_pts
        reasons.append(f"long average line length ({avg_line_length:.1f} chars)")

    likelihood = max(0, min(100, int(round(score))))
    if reasons:
        explanation = "Raised by: " + ", ".join(reasons) + "."
    else:
        explanation = "Metrics fall within normal readable script ranges."

    return FingerprintResult(
        entropy=entropy,
        non_alnum_ratio=non_alnum_ratio,
        longest_string_length=longest_string_length,
        base64_blob_count=base64_blob_count,
        escape_sequence_count=escape_sequence_count,
        avg_line_length=avg_line_length,
        obfuscation_likelihood=likelihood,
        explanation=explanation,
    )
