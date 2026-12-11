"""Helpers for locating candidate encoded blobs inside larger script text."""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class BlobSpan:
    """Located candidate region inside text with its [start, end) character span."""

    text: str
    start: int
    end: int
    kind: str


_B64_RUN_RE = re.compile(
    r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{20,}={0,2}(?![A-Za-z0-9+/=_-])"
)
_HEX_RUN_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{16,}(?![0-9a-fA-F])")
_PERCENT_TOKEN_RE = re.compile(r"[A-Za-z0-9\-._~%]{12,}")
_PCT_PAIR_RE = re.compile(r"%[0-9a-fA-F]{2}")
_BRACKETED_NUMBERS_RE = re.compile(
    r"(?:@?\(|\[)\s*(?:0x[0-9a-fA-F]+|\d+)(?:\s*,\s*(?:0x[0-9a-fA-F]+|\d+)){3,}\s*(?:\)|\])"
)


def find_quoted_strings(text: str, min_length: int = 16) -> list[BlobSpan]:
    """Locate single-, double-, or backtick-quoted strings in strict O(N) linear time."""
    spans: list[BlobSpan] = []
    n = len(text)
    i = 0
    while i < n:
        q = text[i]
        if q not in ('"', "'", "`"):
            i += 1
            continue
        start = i
        i += 1
        while i < n:
            ch = text[i]
            if ch == "\\" or (q == '"' and ch == "`"):
                i += 2
                continue
            if ch == "'" and q == "'" and i + 1 < n and text[i + 1] == "'":
                i += 2
                continue
            if ch == q:
                inner = text[start + 1 : i]
                if len(inner) >= min_length:
                    spans.append(
                        BlobSpan(
                            text=inner,
                            start=start,
                            end=i + 1,
                            kind="quoted_string",
                        )
                    )
                i += 1
                break
            i += 1
    return spans


def find_base64_runs(text: str, min_length: int = 24) -> list[BlobSpan]:
    """Locate contiguous Base64-like substrings (standard or URL-safe)."""
    spans: list[BlobSpan] = []
    for match in _B64_RUN_RE.finditer(text):
        token = match.group(0)
        if len(token.rstrip("=")) >= min_length or len(token) >= min_length:
            spans.append(
                BlobSpan(
                    text=token,
                    start=match.start(),
                    end=match.end(),
                    kind="base64_run",
                )
            )
    return spans


def find_hex_runs(text: str, min_length: int = 16) -> list[BlobSpan]:
    """Locate contiguous hexadecimal character runs of even length."""
    spans: list[BlobSpan] = []
    for match in _HEX_RUN_RE.finditer(text):
        token = match.group(0)
        if len(token) >= min_length and len(token) % 2 == 0:
            spans.append(
                BlobSpan(
                    text=token,
                    start=match.start(),
                    end=match.end(),
                    kind="hex_run",
                )
            )
    return spans


def find_percent_runs(text: str, min_escapes: int = 4) -> list[BlobSpan]:
    """Locate %XX percent-encoded substrings in strict O(N) time."""
    if "%" not in text:
        return []
    spans: list[BlobSpan] = []
    for match in _PERCENT_TOKEN_RE.finditer(text):
        token = match.group(0)
        if len(_PCT_PAIR_RE.findall(token)) >= min_escapes:
            spans.append(
                BlobSpan(
                    text=token,
                    start=match.start(),
                    end=match.end(),
                    kind="percent_run",
                )
            )
    return spans


def find_number_lists(text: str, min_items: int = 4) -> list[BlobSpan]:
    """Locate bracketed or parenthesized lists of decimal/hex integers."""
    spans: list[BlobSpan] = []
    for match in _BRACKETED_NUMBERS_RE.finditer(text):
        token = match.group(0)
        items = re.findall(r"0x[0-9a-fA-F]+|\d+", token)
        if len(items) >= min_items:
            spans.append(
                BlobSpan(
                    text=token,
                    start=match.start(),
                    end=match.end(),
                    kind="number_list",
                )
            )
    return spans
