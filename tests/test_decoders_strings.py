"""Unit tests for string concatenation, join, and reversal decoders."""

from __future__ import annotations

from descrypt.decoders.strings import StringsDecoder


def test_strings_concatenation_and_array_join_with_spans() -> None:
    dec = StringsDecoder()
    js_stub = 'const x = 1;\nconst u = "http://" + "example.com" + "/update";\nconsole.log(u);'
    res_concat = dec.find_candidates(js_stub.encode("utf-8"))
    assert res_concat
    assert res_concat[0].output == b"http://example.com/update"
    assert res_concat[0].span is not None
    assert "example.com" in js_stub[res_concat[0].span[0] : res_concat[0].span[1]]

    ps_join = '$u = @("http://", "example.org", "/status") -join ""'
    res_ps = dec.find_candidates(ps_join.encode("utf-8"))
    assert res_ps
    assert res_ps[0].output == b"http://example.org/status"


def test_strings_explicit_reversal_and_looks_reversed_heuristic() -> None:
    dec = StringsDecoder()
    target = "console.log('http://example.com/demo');"
    rev = target[::-1]

    js_rev = f'const s = "{rev}".split("").reverse().join("");'
    res_js = dec.find_candidates(js_rev.encode("utf-8"))
    assert res_js
    assert res_js[0].output == target.encode("utf-8")

    # Plain reversed string without wrapper triggers looks_reversed heuristic
    plain_rev = 'Write-Host "Hello from example.com status check"'[::-1]
    res_heur = dec.find_candidates(plain_rev.encode("utf-8"))
    assert res_heur
    assert res_heur[0].params["transform"] == "looks_reversed"
    assert b"example.com" in res_heur[0].output


def test_strings_negative_and_malformed() -> None:
    dec = StringsDecoder()
    normal_english = b"Hello world, this normal English text should not reverse into code."
    assert dec.find_candidates(normal_english) == []
    assert dec.find_candidates(b'const broken = "unterminated + ') == []
