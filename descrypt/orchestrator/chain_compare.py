"""Mapping and order-aware comparison between M4 discovered chains and M2 ground truth."""

from __future__ import annotations

from typing import Any

# Canonical mapping from every M2 generator layer name to M3 canonical effective name.
# `junk_code` maps to None because it is a non-encoding structural noise layer (no M3 decoder).
M2_TO_M3_LAYER_MAP: dict[str, str | None] = {
    "base64": "base64",
    "ps_encoded_command": "powershell_encoded",
    "gzip_base64": "gzip",
    "deflate_base64": "deflate",
    "hex": "hex",
    "url": "url",
    "char_code": "charcodes",
    "string_split": "string_split",
    "string_reverse": "string_reverse",
    "xor_hex": "xor",
    "junk_code": None,
}

# Decoder-family equivalence classes (used when exact variant isn't distinguished).
_EQUIVALENT_GROUPS: dict[str, str] = {
    "base64": "base64_family",
    "powershell_encoded": "base64_family",
    "ps_encoded_command": "base64_family",
    "compression": "compression_family",
    "gzip": "compression_family",
    "zlib": "compression_family",
    "deflate": "compression_family",
    "hex_url": "hex_url_family",
    "hex": "hex_url_family",
    "url": "hex_url_family",
    "charcodes": "charcodes_family",
    "char_code": "charcodes_family",
    "strings": "strings_family",
    "string_split": "strings_family",
    "string_reverse": "strings_family",
    "xor": "xor_family",
    "xor_hex": "xor_family",
}


def normalize_truth_chain(truth_layers: list[str | dict[str, Any]]) -> list[str]:
    """Convert M2 inner-to-outer truth layers to outer-to-inner canonical M3 names.

    Noise/junk layers (junk_code) are ignored because they add dead comments/variables
    rather than an encoding transform handled by an M3 decoder.
    """
    raw_names: list[str] = [
        item["name"] if isinstance(item, dict) else str(item)
        for item in truth_layers
    ]
    # M2 records layers in application order (inner -> outer); M4 peels outer -> inner.
    reversed_names = list(reversed(raw_names))
    canonical: list[str] = []
    for name in reversed_names:
        if name in M2_TO_M3_LAYER_MAP:
            mapped = M2_TO_M3_LAYER_MAP[name]
            if mapped is not None:
                canonical.append(mapped)
        elif name != "junk_code":
            canonical.append(name)
    return canonical


def normalize_discovered_chain(discovered_names: list[str]) -> list[str]:
    """Normalize discovered layer names into canonical M3 identifiers."""
    aliases = {
        "base64_dec": "base64",
        "ps_encoded_command": "powershell_encoded",
        "gzip_base64": "gzip",
        "deflate_base64": "deflate",
        "char_code": "charcodes",
        "xor_hex": "xor",
    }
    return [aliases.get(name, name) for name in discovered_names]


def _levenshtein(seq_a: list[str], seq_b: list[str]) -> int:
    """Compute token-level Levenshtein edit distance."""
    m, n = len(seq_a), len(seq_b)
    dp = list(range(n + 1))
    for i in range(1, m + 1):
        prev = dp[0]
        dp[0] = i
        for j in range(1, n + 1):
            temp = dp[j]
            cost = 0 if seq_a[i - 1] == seq_b[j - 1] else 1
            dp[j] = min(dp[j] + 1, dp[j - 1] + 1, prev + cost)
            prev = temp
    return dp[n]


def _tokens_equivalent(a: str, b: str) -> bool:
    if a == b:
        return True
    return _EQUIVALENT_GROUPS.get(a, a) == _EQUIVALENT_GROUPS.get(b, b)


def compare_chain(
    discovered_names: list[str],
    truth_layer_names: list[str | dict[str, Any]],
) -> dict[str, Any]:
    """Compare discovered outer-to-inner chain against M2 inner-to-outer ground truth."""
    disc = normalize_discovered_chain(discovered_names)
    truth = normalize_truth_chain(truth_layer_names)

    exact_match = disc == truth
    edit_distance = _levenshtein(disc, truth)

    matched_prefix_length = 0
    for d_tok, t_tok in zip(disc, truth):
        if _tokens_equivalent(d_tok, t_tok):
            matched_prefix_length += 1
        else:
            break

    family_equal = len(disc) == len(truth) and all(
        _tokens_equivalent(d_tok, t_tok) for d_tok, t_tok in zip(disc, truth)
    )

    if exact_match:
        category = "exact"
    elif family_equal:
        category = "equivalent"
    elif matched_prefix_length > 0 or (
        len(truth) > 0
        and any(_tokens_equivalent(d_tok, t_tok) for d_tok in disc for t_tok in truth)
        and edit_distance < max(len(disc), len(truth))
    ):
        category = "partial"
    else:
        category = "wrong"

    return {
        "exact_match": exact_match,
        "edit_distance": edit_distance,
        "matched_prefix_length": matched_prefix_length,
        "category": category,
        "discovered_normalized": disc,
        "truth_normalized": truth,
    }
