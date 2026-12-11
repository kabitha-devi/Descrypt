"""Unit tests for hex and URL percent-decoding."""

from __future__ import annotations

import urllib.parse

from descrypt.decoders.hex_url import HexUrlDecoder


def test_hex_plain_embedded_and_escapes() -> None:
    dec = HexUrlDecoder()
    payload = b'console.log("http://example.com/update");'
    hex_str = payload.hex()
    stub = f'const rawHex = "{hex_str}";'

    res_embedded = dec.find_candidates(stub.encode("utf-8"))
    assert res_embedded
    assert res_embedded[0].output == payload
    assert res_embedded[0].span is not None
    assert stub[res_embedded[0].span[0] : res_embedded[0].span[1]] == hex_str

    x_escaped = "".join(f"\\x{b:02x}" for b in payload)
    res_esc = dec.find_candidates(f'const s = "{x_escaped}";'.encode("utf-8"))
    assert res_esc
    assert res_esc[0].output == payload
    assert res_esc[0].params["style"] == "backslash_x"


def test_url_percent_decoding_embedded() -> None:
    dec = HexUrlDecoder()
    payload = 'Write-Host "http://example.org/status?ok=1"'
    encoded = urllib.parse.quote(payload, safe="")
    stub = f'$u = "{encoded}"'

    results = dec.find_candidates(stub.encode("utf-8"))
    assert results
    assert results[0].output == payload.encode("utf-8")
    assert results[0].params["encoding"] == "url"
    assert results[0].span is not None


def test_hex_url_negative_and_malformed() -> None:
    dec = HexUrlDecoder()
    # Legitimate SHA-256 hex digest should not pass readability threshold
    sha256_stub = b'const digest = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";'
    assert dec.find_candidates(sha256_stub) == []
    assert dec.find_candidates(b"12345") == []
    assert dec.find_candidates(b"%ZZ%GG\xff\xfe") == []
