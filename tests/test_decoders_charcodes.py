"""Unit tests for JS and PowerShell char-code array decoders."""

from __future__ import annotations

from descrypt.decoders.charcodes import CharCodesDecoder


def test_charcodes_js_and_ps_variants_with_spans() -> None:
    dec = CharCodesDecoder()
    expected = b"http://example.com"
    codes = ", ".join(str(b) for b in expected)

    js_stub = f'const a = 1;\nconst url = String.fromCharCode({codes});\nconsole.log(url);'
    res_js = dec.find_candidates(js_stub.encode("utf-8"))
    assert res_js
    assert res_js[0].output == expected
    assert res_js[0].span is not None
    assert "String.fromCharCode" in js_stub[res_js[0].span[0] : res_js[0].span[1]]

    # JS .map with arithmetic offset (x - 3)
    shifted = ", ".join(str(b + 3) for b in expected)
    js_map = f'const u = [{shifted}].map(x => String.fromCharCode(x - 3)).join("");'
    res_map = dec.find_candidates(js_map.encode("utf-8"))
    assert res_map
    assert res_map[0].output == expected

    # PowerShell [char] concatenation and [char[]] array
    ps_concat = " + ".join(f"[char]{b}" for b in expected)
    res_ps_concat = dec.find_candidates(f"$u = {ps_concat}".encode("utf-8"))
    assert res_ps_concat
    assert res_ps_concat[0].output == expected

    ps_arr = f"$u = ([char[]]@({codes}) -join '')"
    res_ps_arr = dec.find_candidates(ps_arr.encode("utf-8"))
    assert res_ps_arr
    assert res_ps_arr[0].output == expected


def test_charcodes_rejects_out_of_range_and_malformed() -> None:
    dec = CharCodesDecoder()
    assert dec.find_candidates(b"String.fromCharCode(99999999, 72, 101, 108)") == []
    assert dec.find_candidates(b"String.fromCharCode(not_a_number, 1, 2, 3)") == []
    assert dec.find_candidates(b"Plain English text without char codes.") == []
