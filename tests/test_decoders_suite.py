"""Cross-decoder suite: readability, property tests, M2 round-trips, and coverage table."""

from __future__ import annotations

import base64
import gzip
import random

from descrypt.decoders import explain_readability, get_all_decoders, score_readability
from descrypt.generator.layers import LAYER_NAMES, encode_layer
from descrypt.generator.payloads import MALICIOUS_LIKE_BASE_PAYLOADS

# Coverage table mapping every M2 layer type to its M3 decoder (or structural note).
M2_TO_M3_COVERAGE: dict[str, str] = {
    "base64": "base64",
    "ps_encoded_command": "base64",
    "gzip_base64": "compression",
    "deflate_base64": "compression",
    "hex": "hex_url",
    "url": "hex_url",
    "char_code": "charcodes",
    "string_split": "strings",
    "string_reverse": "strings",
    "xor_hex": "xor",
    "junk_code": "structural_noise_only",
}


def test_readability_discriminates_code_vs_encoded_and_random() -> None:
    js_code = b'function check(url) {\n    console.log("Visiting", url);\n    return true;\n}'
    prose = b"This is a clear English summary explaining static script inspection for example.com."
    b64_blob = base64.b64encode(js_code)
    compressed = gzip.compress(js_code, mtime=0)
    rng = random.Random(123)
    random_bytes = bytes(rng.randrange(0, 256) for _ in range(120))

    assert score_readability(js_code) >= 70.0
    assert score_readability(prose) >= 65.0
    assert score_readability(b64_blob) < 40.0
    assert score_readability(compressed) < 35.0
    assert score_readability(random_bytes) < 35.0

    details = explain_readability(js_code)
    assert set(details.keys()) == {
        "printable_ratio",
        "valid_encoding_ratio",
        "token_score",
        "entropy_score",
        "balance_score",
        "overall",
    }


def test_random_bytes_never_raise_across_all_decoders() -> None:
    rng = random.Random(42)
    decoders = get_all_decoders()
    assert len(decoders) == 6

    for _ in range(40):
        size = rng.randint(0, 512)
        blob = bytes(rng.randrange(0, 256) for _ in range(size))
        for decoder in decoders:
            results = decoder.find_candidates(blob)
            assert isinstance(results, list)


def test_m2_single_layer_round_trip_and_coverage_table() -> None:
    # Ensure every M2 layer is explicitly accounted for in the coverage table.
    assert set(M2_TO_M3_COVERAGE.keys()) == set(LAYER_NAMES)

    decoders_by_name = {dec.name: dec for dec in get_all_decoders()}
    rng = random.Random(99)

    encoding_layers = [name for name in LAYER_NAMES if name != "junk_code"]
    for layer_name in encoding_layers:
        decoder_name = M2_TO_M3_COVERAGE[layer_name]
        decoder = decoders_by_name[decoder_name]

        for payload in MALICIOUS_LIKE_BASE_PAYLOADS:
            target_lang = (
                "powershell" if layer_name == "ps_encoded_command" else payload.language
            )
            wrapped_text, _ = encode_layer(
                layer_name=layer_name,
                text=payload.code,
                language=target_lang,
                rng=rng,
                rename_vars=False,
            )
            candidates = decoder.find_candidates(wrapped_text.encode("utf-8"))
            assert candidates, (
                f"Decoder '{decoder_name}' returned no candidates for "
                f"layer '{layer_name}' on payload '{payload.id}'."
            )
            assert any(
                c.output == payload.code.encode("utf-8") for c in candidates
            ), (
                f"Decoder '{decoder_name}' did not recover '{payload.id}' "
                f"for layer '{layer_name}'."
            )
