"""Unit tests for single-byte and crib-checked repeating-key XOR decoders."""

from __future__ import annotations

from descrypt.decoders.xor import XorDecoder


def test_xor_single_byte_embedded_hex_and_raw() -> None:
    dec = XorDecoder()
    plain = b'console.log("Static demo from http://example.com/check");'
    key = 73
    xored_hex = bytes(b ^ key for b in plain).hex()
    stub = f'const xorBlob = "{xored_hex}";'

    res_hex = dec.find_candidates(stub.encode("utf-8"))
    assert res_hex
    assert res_hex[0].output == plain
    assert res_hex[0].params["xor_key"] == key
    assert res_hex[0].span is not None
    assert stub[res_hex[0].span[0] : res_hex[0].span[1]] == xored_hex

    raw_xored = bytes(b ^ 0x5A for b in plain)
    res_raw = dec.find_candidates(raw_xored)
    assert res_raw
    assert res_raw[0].output == plain
    assert res_raw[0].params["xor_key"] == 0x5A


def test_xor_repeating_key_with_crib_check() -> None:
    dec = XorDecoder()
    plain = b'Write-Host "Checking http://example.org/status endpoint"'
    key = bytes([0x31, 0x7A, 0xC4])
    xored = bytes(b ^ key[i % len(key)] for i, b in enumerate(plain))

    results = dec.find_candidates(xored)
    assert results
    assert results[0].output == plain
    assert results[0].params["key_length"] == 3
    assert results[0].params["xor_key"] == [0x31, 0x7A, 0xC4]


def test_xor_negative_and_malformed() -> None:
    dec = XorDecoder()
    assert dec.find_candidates(b"Just ordinary readable English text on example.com.") == []
    assert dec.find_candidates(b"short") == []
    assert dec.find_candidates(b"\x00\xff\x01") == []
