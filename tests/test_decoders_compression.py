"""Unit tests for gzip, zlib, and raw deflate decoders."""

from __future__ import annotations

import base64
import gzip
import zlib

from descrypt.decoders.compression import CompressionDecoder


def test_compression_raw_gzip_and_zlib() -> None:
    dec = CompressionDecoder()
    payload = b'console.log("Static demo from https://example.com/check");'

    gz_bytes = gzip.compress(payload, mtime=0)
    res_gz = dec.find_candidates(gz_bytes)
    assert res_gz
    assert res_gz[0].output == payload
    assert res_gz[0].params == {"container": "gzip", "inner_b64": False}

    zl_bytes = zlib.compress(payload)
    res_zl = dec.find_candidates(zl_bytes)
    assert res_zl
    assert res_zl[0].output == payload
    assert res_zl[0].params == {"container": "zlib", "inner_b64": False}


def test_compression_embedded_base64_raw_deflate_span() -> None:
    dec = CompressionDecoder()
    payload = b'Write-Output "Checking http://example.org/health endpoint"'
    comp = zlib.compressobj(level=9, wbits=-15)
    raw_deflate = comp.compress(payload) + comp.flush()
    b64 = base64.b64encode(raw_deflate).decode("ascii")
    stub = f'$blob = "{b64}"\nWrite-Host "ready"'

    results = dec.find_candidates(stub.encode("utf-8"))
    assert results
    top = results[0]
    assert top.output == payload
    assert top.params["container"] == "deflate"
    assert top.params["inner_b64"] is True
    assert top.span is not None
    assert stub[top.span[0] : top.span[1]] == b64


def test_compression_negative_and_malformed() -> None:
    dec = CompressionDecoder()
    assert dec.find_candidates(b"Just normal English text about example.com.") == []
    assert dec.find_candidates(b"\x1f\x8b\x08\x00corrupt-gzip-stream") == []
    assert dec.find_candidates(b"\x78\x9c\xff\xff\x00") == []
