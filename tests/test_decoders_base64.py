"""Unit tests for Base64 and PowerShell -EncodedCommand decoder."""

from __future__ import annotations

import base64

from descrypt.decoders.base64_dec import Base64Decoder


def test_base64_clean_and_urlsafe_missing_padding() -> None:
    dec = Base64Decoder()
    # Bytes including '?' (0x3f -> '/' standard, '_' urlsafe) and '>' (0x3e -> '+'/'-')
    plain = b'console.log("http://example.com/a?b=1&c=2~>ok");'
    b64_no_pad = base64.urlsafe_b64encode(plain).decode("ascii").rstrip("=")
    assert ("-" in b64_no_pad or "_" in b64_no_pad)

    results = dec.find_candidates(b64_no_pad.encode("ascii"))
    assert results
    assert results[0].output == plain
    assert results[0].params["variant"] == "urlsafe"
    assert results[0].confidence >= 60


def test_base64_embedded_powershell_encoded_command_span() -> None:
    dec = Base64Decoder()
    ps_cmd = 'Write-Host "Static test at http://example.com/status"'
    b64 = base64.b64encode(ps_cmd.encode("utf-16le")).decode("ascii")
    stub = f'powershell.exe -NoProfile -EncodedCommand {b64} # tail'

    results = dec.find_candidates(stub.encode("utf-8"))
    assert results
    top = results[0]
    assert top.output == ps_cmd.encode("utf-8")
    assert top.params["variant"] == "powershell_encoded"
    assert top.span is not None
    assert stub[top.span[0] : top.span[1]] == b64
    assert top.confidence >= 80


def test_base64_negative_and_malformed_inputs() -> None:
    dec = Base64Decoder()
    english = b"This is a plain English sentence describing example.com without encoding."
    normal_code = b'const checkSomethingLongCamelCaseName = "hello world";\nconsole.log(checkSomethingLongCamelCaseName);'
    malformed = b"!!!not_base64@@@\xff\xfe\xfd"

    assert dec.find_candidates(english) == []
    assert dec.find_candidates(normal_code) == []
    assert dec.find_candidates(malformed) == []
