"""Reversible obfuscation layer encoders and reference inverses for Milestone 2.

All generated stubs are strictly inert static text and are NEVER executed.
Reference inverses are used solely by the dataset builder for round-trip
self-verification prior to writing samples to disk.
"""

from __future__ import annotations

import base64
import gzip
import json
import random
import re
import urllib.parse
import zlib
from dataclasses import dataclass
from typing import Any

LAYER_NAMES: tuple[str, ...] = (
    "base64",
    "ps_encoded_command",
    "gzip_base64",
    "deflate_base64",
    "hex",
    "url",
    "char_code",
    "string_split",
    "string_reverse",
    "xor_hex",
    "junk_code",
)

# Layers that support both JavaScript and PowerShell stubs cleanly.
DUAL_LANGUAGE_LAYERS: tuple[str, ...] = (
    "base64",
    "gzip_base64",
    "deflate_base64",
    "hex",
    "url",
    "char_code",
    "string_split",
    "string_reverse",
    "xor_hex",
    "junk_code",
)


@dataclass(frozen=True)
class LayerSpec:
    """Serialized metadata for one applied obfuscation layer."""

    name: str
    language: str
    params: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "language": self.language,
            "params": self.params,
        }


# ---------------------------------------------------------------------------
# Safe string literal helpers (JS JSON & PowerShell backtick escaping)
# ---------------------------------------------------------------------------

_PS_ESCAPE_MAP = {
    "`": "``",
    '"': '`"',
    "$": "`$",
    "\r": "`r",
    "\n": "`n",
    "\t": "`t",
    "\0": "`0",
}
_PS_UNESCAPE_MAP = {
    "`": "`",
    '"': '"',
    "$": "$",
    "r": "\r",
    "n": "\n",
    "t": "\t",
    "0": "\0",
}


def _ps_quote(text: str) -> str:
    """Encode arbitrary text into a single-line PowerShell double-quoted literal."""
    escaped = "".join(_PS_ESCAPE_MAP.get(ch, ch) for ch in text)
    return f'"{escaped}"'


def _ps_unquote(literal: str) -> str:
    """Invert _ps_quote for a PowerShell double-quoted literal."""
    if len(literal) < 2 or literal[0] != '"' or literal[-1] != '"':
        raise ValueError(f"Expected PowerShell double-quoted literal, got: {literal!r}")
    inner = literal[1:-1]
    out: list[str] = []
    idx = 0
    while idx < len(inner):
        ch = inner[idx]
        if ch == "`" and idx + 1 < len(inner):
            nxt = inner[idx + 1]
            out.append(_PS_UNESCAPE_MAP.get(nxt, nxt))
            idx += 2
        else:
            out.append(ch)
            idx += 1
    return "".join(out)


def _pick_ident(
    rng: random.Random,
    language: str,
    default_name: str,
    rename_vars: bool,
    prefix: str = "v",
) -> str:
    """Return either a readable default identifier or a randomized obfuscated name."""
    if not rename_vars:
        return default_name
    suffix = "".join(rng.choices("0123456789abcdef", k=4))
    if language == "javascript":
        return f"_0x{suffix}"
    return f"{prefix}_{suffix}"


def _extract_assigned_double_quoted(text: str, var_name: str, language: str) -> str:
    """Extract the double-quoted literal assigned to var_name in JS or PS."""
    if language == "javascript":
        pattern = re.compile(
            rf"\b(?:const|let|var)\s+{re.escape(var_name)}\s*=\s*(\"(?:[^\"\\]|\\.)*\")"
        )
    else:
        pattern = re.compile(
            rf"\${re.escape(var_name)}\s*=\s*(\"(?:[^\"`]|`.)*\")"
        )
    match = pattern.search(text)
    if not match:
        raise ValueError(f"Could not locate assigned variable {var_name!r} in {language} stub.")
    return match.group(1)


# ---------------------------------------------------------------------------
# Individual Layer Encoders & Reference Inverses
# ---------------------------------------------------------------------------


def _encode_base64(
    text: str, language: str, rng: random.Random, rename_vars: bool
) -> tuple[str, dict[str, Any]]:
    b64 = base64.b64encode(text.encode("utf-8")).decode("ascii")
    var_in = _pick_ident(rng, language, "encodedPayload", rename_vars, "b64")
    var_out = _pick_ident(rng, language, "decodedText", rename_vars, "out")
    fn_name = _pick_ident(rng, language, "decodePayload", rename_vars, "Get-Decoded")

    if language == "javascript":
        stub = (
            f'const {var_in} = "{b64}";\n'
            f"function {fn_name}(blob) {{\n"
            f"    return atob(blob);\n"
            f"}}\n"
            f"const {var_out} = {fn_name}({var_in});"
        )
    else:
        stub = (
            f'${var_in} = "{b64}"\n'
            f"function {fn_name} {{\n"
            f"    param([string]$Data)\n"
            f"    return [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($Data))\n"
            f"}}\n"
            f"${var_out} = {fn_name} -Data ${var_in}"
        )
    return stub, {"var_name": var_in}


def _decode_base64(encoded: str, language: str, params: dict[str, Any]) -> str:
    literal = _extract_assigned_double_quoted(encoded, params["var_name"], language)
    b64_str = json.loads(literal) if language == "javascript" else _ps_unquote(literal)
    return base64.b64decode(b64_str.encode("ascii")).decode("utf-8")


def _encode_ps_encoded_command(
    text: str, language: str, rng: random.Random, rename_vars: bool
) -> tuple[str, dict[str, Any]]:
    # Always uses PowerShell UTF-16LE -EncodedCommand semantics.
    b64 = base64.b64encode(text.encode("utf-16le")).decode("ascii")
    var_cmd = _pick_ident(rng, "powershell", "psCommandLine", rename_vars, "cmd")
    stub = (
        "# Inert PowerShell EncodedCommand carrier\n"
        f'${var_cmd} = "powershell.exe -NoProfile -NonInteractive -EncodedCommand {b64}"\n'
        f"Write-Verbose ${var_cmd}"
    )
    return stub, {"var_name": var_cmd}


def _decode_ps_encoded_command(
    encoded: str, language: str, params: dict[str, Any]
) -> str:
    literal = _extract_assigned_double_quoted(encoded, params["var_name"], "powershell")
    cmd_str = _ps_unquote(literal)
    match = re.search(r"-EncodedCommand\s+([A-Za-z0-9+/=]+)", cmd_str)
    if not match:
        raise ValueError("Missing -EncodedCommand payload in PowerShell stub.")
    return base64.b64decode(match.group(1).encode("ascii")).decode("utf-16le")


def _encode_gzip_base64(
    text: str, language: str, rng: random.Random, rename_vars: bool
) -> tuple[str, dict[str, Any]]:
    # mtime=0 guarantees deterministic byte output across runs.
    compressed = gzip.compress(text.encode("utf-8"), compresslevel=9, mtime=0)
    b64 = base64.b64encode(compressed).decode("ascii")
    var_in = _pick_ident(rng, language, "gzipPayload", rename_vars, "gz")
    var_out = _pick_ident(rng, language, "expandedData", rename_vars, "raw")

    if language == "javascript":
        stub = (
            f'const {var_in} = "{b64}";\n'
            f"// Inert gzip stream descriptor (no execution)\n"
            f'const {var_out} = {{ format: "gzip+base64", length: {var_in}.length }};'
        )
    else:
        stub = (
            f'${var_in} = "{b64}"\n'
            f"# Inert System.IO.Compression.GzipStream descriptor\n"
            f'${var_out} = [pscustomobject]@{{ Format = "gzip+base64"; Bytes = [System.Convert]::FromBase64String(${var_in}).Length }}'
        )
    return stub, {"var_name": var_in}


def _decode_gzip_base64(encoded: str, language: str, params: dict[str, Any]) -> str:
    literal = _extract_assigned_double_quoted(encoded, params["var_name"], language)
    b64_str = json.loads(literal) if language == "javascript" else _ps_unquote(literal)
    raw = gzip.decompress(base64.b64decode(b64_str.encode("ascii")))
    return raw.decode("utf-8")


def _encode_deflate_base64(
    text: str, language: str, rng: random.Random, rename_vars: bool
) -> tuple[str, dict[str, Any]]:
    compressor = zlib.compressobj(level=9, wbits=-15)
    compressed = compressor.compress(text.encode("utf-8")) + compressor.flush()
    b64 = base64.b64encode(compressed).decode("ascii")
    var_in = _pick_ident(rng, language, "deflatePayload", rename_vars, "df")
    var_out = _pick_ident(rng, language, "inflatedInfo", rename_vars, "inf")

    if language == "javascript":
        stub = (
            f'const {var_in} = "{b64}";\n'
            f'const {var_out} = {{ encoding: "deflate-raw+base64", size: {var_in}.length }};'
        )
    else:
        stub = (
            f'${var_in} = "{b64}"\n'
            f'${var_out} = [System.IO.Compression.CompressionMode]::Decompress'
        )
    return stub, {"var_name": var_in}


def _decode_deflate_base64(encoded: str, language: str, params: dict[str, Any]) -> str:
    literal = _extract_assigned_double_quoted(encoded, params["var_name"], language)
    b64_str = json.loads(literal) if language == "javascript" else _ps_unquote(literal)
    raw = zlib.decompress(base64.b64decode(b64_str.encode("ascii")), wbits=-15)
    return raw.decode("utf-8")


def _encode_hex(
    text: str, language: str, rng: random.Random, rename_vars: bool
) -> tuple[str, dict[str, Any]]:
    hex_str = text.encode("utf-8").hex()
    var_in = _pick_ident(rng, language, "hexBuffer", rename_vars, "hx")
    fn_name = _pick_ident(rng, language, "hexToText", rename_vars, "ConvertFrom-Hex")

    if language == "javascript":
        stub = (
            f'const {var_in} = "{hex_str}";\n'
            f"function {fn_name}(hex) {{\n"
            f'    return hex.match(/.{{1,2}}/g).map((b) => String.fromCharCode(parseInt(b, 16))).join("");\n'
            f"}}\n"
            f"const _hexPreview = {fn_name}({var_in}).length;"
        )
    else:
        stub = (
            f'${var_in} = "{hex_str}"\n'
            f"function {fn_name} {{\n"
            f"    param([string]$Hex)\n"
            f"    $bytes = ($Hex -split '(.{{2}})' | Where-Object {{ $_ }}) | ForEach-Object {{ [Convert]::ToByte($_, 16) }}\n"
            f"    return [System.Text.Encoding]::UTF8.GetString($bytes)\n"
            f"}}\n"
            f"$null = {fn_name} -Hex ${var_in}"
        )
    return stub, {"var_name": var_in}


def _decode_hex(encoded: str, language: str, params: dict[str, Any]) -> str:
    literal = _extract_assigned_double_quoted(encoded, params["var_name"], language)
    hex_str = json.loads(literal) if language == "javascript" else _ps_unquote(literal)
    return bytes.fromhex(hex_str).decode("utf-8")


def _encode_url(
    text: str, language: str, rng: random.Random, rename_vars: bool
) -> tuple[str, dict[str, Any]]:
    pct = urllib.parse.quote(text, safe="")
    var_in = _pick_ident(rng, language, "urlEncoded", rename_vars, "url")
    var_out = _pick_ident(rng, language, "decodedUri", rename_vars, "uri")

    if language == "javascript":
        stub = (
            f'const {var_in} = "{pct}";\n'
            f"const {var_out} = decodeURIComponent({var_in});"
        )
    else:
        stub = (
            f'${var_in} = "{pct}"\n'
            f"${var_out} = [System.Uri]::UnescapeDataString(${var_in})"
        )
    return stub, {"var_name": var_in}


def _decode_url(encoded: str, language: str, params: dict[str, Any]) -> str:
    literal = _extract_assigned_double_quoted(encoded, params["var_name"], language)
    pct = json.loads(literal) if language == "javascript" else _ps_unquote(literal)
    return urllib.parse.unquote(pct)


def _encode_char_code(
    text: str, language: str, rng: random.Random, rename_vars: bool
) -> tuple[str, dict[str, Any]]:
    codes = ", ".join(str(ord(ch)) for ch in text)
    var_out = _pick_ident(rng, language, "rebuiltText", rename_vars, "chr")

    if language == "javascript":
        stub = f"const {var_out} = String.fromCharCode({codes});"
    else:
        stub = f"${var_out} = ([char[]]@({codes}) -join '')"
    return stub, {"var_name": var_out}


def _decode_char_code(encoded: str, language: str, params: dict[str, Any]) -> str:
    var_name = re.escape(params["var_name"])
    if language == "javascript":
        match = re.search(
            rf"\b(?:const|let|var)\s+{var_name}\s*=\s*String\.fromCharCode\(([\d,\s]+)\)",
            encoded,
        )
    else:
        match = re.search(
            rf"\${var_name}\s*=\s*\(\[char\[\]\]@\(([\d,\s]+)\)\s*-join\s*''\)",
            encoded,
        )
    if not match:
        raise ValueError(f"Could not extract char_code array for {params['var_name']!r}.")
    numbers = [int(part.strip()) for part in match.group(1).split(",") if part.strip()]
    return "".join(chr(n) for n in numbers)


def _encode_string_split(
    text: str, language: str, rng: random.Random, rename_vars: bool
) -> tuple[str, dict[str, Any]]:
    chunk_size = rng.randint(6, 14)
    chunks = [text[i : i + chunk_size] for i in range(0, len(text), chunk_size)] or [""]
    var_out = _pick_ident(rng, language, "assembledText", rename_vars, "seg")

    if language == "javascript":
        literals = [json.dumps(chunk) for chunk in chunks]
        joined = " +\n    ".join(literals)
        stub = f"const {var_out} =\n    {joined};"
    else:
        literals = [_ps_quote(chunk) for chunk in chunks]
        joined = " +\n    ".join(literals)
        stub = f"${var_out} =\n    {joined}"
    return stub, {"var_name": var_out, "chunk_size": chunk_size, "chunk_count": len(chunks)}


def _decode_string_split(encoded: str, language: str, params: dict[str, Any]) -> str:
    var_name = re.escape(params["var_name"])
    if language == "javascript":
        header = re.search(rf"\b(?:const|let|var)\s+{var_name}\s*=\s*", encoded)
        if not header:
            raise ValueError("Missing string_split JS variable.")
        expr = encoded[header.end() :].rstrip().rstrip(";")
        tokens = re.findall(r"\"(?:[^\"\\]|\\.)*\"", expr)
        pieces = [json.loads(tok) for tok in tokens]
    else:
        header = re.search(rf"\${var_name}\s*=\s*", encoded)
        if not header:
            raise ValueError("Missing string_split PS variable.")
        expr = encoded[header.end() :]
        tokens = re.findall(r"\"(?:[^\"`]|`.)*\"", expr)
        pieces = [_ps_unquote(tok) for tok in tokens]

    if len(pieces) != params["chunk_count"]:
        raise ValueError(
            f"Expected {params['chunk_count']} chunks, decoded {len(pieces)}."
        )
    return "".join(pieces)


def _encode_string_reverse(
    text: str, language: str, rng: random.Random, rename_vars: bool
) -> tuple[str, dict[str, Any]]:
    reversed_text = text[::-1]
    var_rev = _pick_ident(rng, language, "reversedPayload", rename_vars, "rev")
    var_out = _pick_ident(rng, language, "restoredPayload", rename_vars, "rst")

    if language == "javascript":
        lit = json.dumps(reversed_text)
        stub = (
            f"const {var_rev} = {lit};\n"
            f'const {var_out} = {var_rev}.split("").reverse().join("");'
        )
    else:
        lit = _ps_quote(reversed_text)
        stub = (
            f"${var_rev} = {lit}\n"
            f"$chars = ${var_rev}.ToCharArray(); [array]::Reverse($chars)\n"
            f"${var_out} = -join $chars"
        )
    return stub, {"var_name": var_rev}


def _decode_string_reverse(encoded: str, language: str, params: dict[str, Any]) -> str:
    literal = _extract_assigned_double_quoted(encoded, params["var_name"], language)
    reversed_text = (
        json.loads(literal) if language == "javascript" else _ps_unquote(literal)
    )
    return reversed_text[::-1]


def _encode_xor_hex(
    text: str, language: str, rng: random.Random, rename_vars: bool
) -> tuple[str, dict[str, Any]]:
    key = rng.randint(17, 250)
    xored_hex = bytes(b ^ key for b in text.encode("utf-8")).hex()
    var_in = _pick_ident(rng, language, "xorHexPayload", rename_vars, "xr")
    var_key = _pick_ident(rng, language, "xorKey", rename_vars, "xk")
    fn_name = _pick_ident(rng, language, "unxorHex", rename_vars, "Invoke-XorDecode")

    if language == "javascript":
        stub = (
            f'const {var_in} = "{xored_hex}";\n'
            f"const {var_key} = {key};\n"
            f"function {fn_name}(hex, k) {{\n"
            f'    return hex.match(/.{{1,2}}/g).map((b) => String.fromCharCode(parseInt(b, 16) ^ k)).join("");\n'
            f"}}\n"
            f"const _xorLen = {fn_name}({var_in}, {var_key}).length;"
        )
    else:
        stub = (
            f'${var_in} = "{xored_hex}"\n'
            f"${var_key} = {key}\n"
            f"function {fn_name} {{\n"
            f"    param([string]$Hex, [int]$Key)\n"
            f"    $bytes = ($Hex -split '(.{{2}})' | Where-Object {{ $_ }}) | ForEach-Object {{ [Convert]::ToByte($_, 16) -bxor $Key }}\n"
            f"    return [System.Text.Encoding]::UTF8.GetString([byte[]]$bytes)\n"
            f"}}\n"
            f"$null = {fn_name} -Hex ${var_in} -Key ${var_key}"
        )
    return stub, {"var_name": var_in, "key": key}


def _decode_xor_hex(encoded: str, language: str, params: dict[str, Any]) -> str:
    literal = _extract_assigned_double_quoted(encoded, params["var_name"], language)
    hex_str = json.loads(literal) if language == "javascript" else _ps_unquote(literal)
    key = int(params["key"])
    raw = bytes(b ^ key for b in bytes.fromhex(hex_str))
    return raw.decode("utf-8")


def _encode_junk_code(
    text: str, language: str, rng: random.Random, rename_vars: bool
) -> tuple[str, dict[str, Any]]:
    dead_a = _pick_ident(rng, language, "deadCacheTag", True, "junk")
    dead_b = _pick_ident(rng, language, "deadCounter", True, "pad")
    dead_num = rng.randint(100, 999)

    if language == "javascript":
        prefix = (
            f"// Telemetry metadata initialization\n"
            f'const {dead_a} = "example.com/noop-{dead_num}";\n'
            f"let {dead_b} = {dead_num};\n"
        )
        suffix = f"\n// End block ({dead_num})\n{dead_b} += 0;"
    else:
        prefix = (
            f"# Telemetry metadata initialization\n"
            f'${dead_a} = "example.com/noop-{dead_num}"\n'
            f"${dead_b} = {dead_num}\n"
        )
        suffix = f"\n# End block ({dead_num})\n$null = ${dead_b}"

    return f"{prefix}{text}{suffix}", {
        "prefix_len": len(prefix),
        "suffix_len": len(suffix),
    }


def _decode_junk_code(encoded: str, language: str, params: dict[str, Any]) -> str:
    prefix_len = int(params["prefix_len"])
    suffix_len = int(params["suffix_len"])
    if prefix_len + suffix_len > len(encoded):
        raise ValueError("Invalid junk_code slice offsets.")
    end = len(encoded) - suffix_len if suffix_len > 0 else len(encoded)
    return encoded[prefix_len:end]


_ENCODER_MAP = {
    "base64": _encode_base64,
    "ps_encoded_command": _encode_ps_encoded_command,
    "gzip_base64": _encode_gzip_base64,
    "deflate_base64": _encode_deflate_base64,
    "hex": _encode_hex,
    "url": _encode_url,
    "char_code": _encode_char_code,
    "string_split": _encode_string_split,
    "string_reverse": _encode_string_reverse,
    "xor_hex": _encode_xor_hex,
    "junk_code": _encode_junk_code,
}

_DECODER_MAP = {
    "base64": _decode_base64,
    "ps_encoded_command": _decode_ps_encoded_command,
    "gzip_base64": _decode_gzip_base64,
    "deflate_base64": _decode_deflate_base64,
    "hex": _decode_hex,
    "url": _decode_url,
    "char_code": _decode_char_code,
    "string_split": _decode_string_split,
    "string_reverse": _decode_string_reverse,
    "xor_hex": _decode_xor_hex,
    "junk_code": _decode_junk_code,
}


def encode_layer(
    layer_name: str,
    text: str,
    language: str,
    rng: random.Random,
    rename_vars: bool = False,
) -> tuple[str, LayerSpec]:
    """Apply a single reversible obfuscation layer and return (wrapped_text, LayerSpec)."""
    if layer_name not in _ENCODER_MAP:
        raise ValueError(f"Unknown layer name: {layer_name!r}")
    effective_language = "powershell" if layer_name == "ps_encoded_command" else language
    encoded_text, params = _ENCODER_MAP[layer_name](
        text, effective_language, rng, rename_vars
    )
    return encoded_text, LayerSpec(
        name=layer_name, language=effective_language, params=params
    )


def decode_layer(encoded_text: str, layer: LayerSpec | dict[str, Any]) -> str:
    """Apply the reference inverse for a single layer (for generator self-check only)."""
    if isinstance(layer, dict):
        name = layer["name"]
        language = layer["language"]
        params = layer["params"]
    else:
        name = layer.name
        language = layer.language
        params = layer.params

    if name not in _DECODER_MAP:
        raise ValueError(f"Unknown layer name: {name!r}")
    return _DECODER_MAP[name](encoded_text, language, params)


def decode_chain(
    encoded_text: str, layer_chain: list[LayerSpec | dict[str, Any]]
) -> str:
    """Invert an ordered (inner-to-outer) layer chain to recover the original payload."""
    current = encoded_text
    for layer in reversed(layer_chain):
        current = decode_layer(current, layer)
    return current
