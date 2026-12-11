"""Basic, cross-language, beam-search, chain-compare, and determinism tests for M4."""

from __future__ import annotations

import base64
import gzip

from descrypt.decoders.base import DecodeResult, Decoder
from descrypt.generator.layers import LAYER_NAMES
from descrypt.orchestrator import (
    M2_TO_M3_LAYER_MAP,
    OrchestratorConfig,
    StopReason,
    compare_chain,
    unpack,
)
from descrypt.orchestrator.engine import run_unpack_loop


def _strip_timings(d: dict) -> dict:
    cleaned = dict(d)
    cleaned.pop("total_elapsed_ms", None)
    cleaned["chain"] = [
        {k: v for k, v in layer.items() if k != "elapsed_ms"}
        for layer in cleaned.get("chain", [])
    ]
    return cleaned


def test_unpack_1_2_and_3_layer_handbuilt_samples() -> None:
    payload = b'console.log("Static payload from http://example.com/status");'

    # 1-layer: charcodes inside a JS stub
    codes = ", ".join(str(b) for b in payload)
    char_stub = f"const msg = String.fromCharCode({codes});".encode("utf-8")
    res1 = unpack(char_stub)
    assert res1.stop_reason == StopReason.TERMINAL_PAYLOAD
    assert res1.success is True
    assert res1.final_bytes == payload
    assert res1.chain.chain_names() == ["charcodes"]

    # 2-layer: Base64(hex(payload)) -> unpacks outer base64 then inner hex
    hex_str = payload.hex().encode("ascii")
    b64_hex = base64.b64encode(hex_str)
    res2 = unpack(b64_hex)
    assert res2.stop_reason == StopReason.TERMINAL_PAYLOAD
    assert res2.success is True
    assert res2.final_bytes == payload
    assert res2.chain.chain_names() == ["base64", "hex"]

    # 3-layer: Base64(gzip(Base64(payload))) -> base64 -> gzip -> base64
    inner_b64 = base64.b64encode(payload)
    gz_inner = gzip.compress(inner_b64, mtime=0)
    outer_b64 = base64.b64encode(gz_inner)
    res3 = unpack(outer_b64)
    assert res3.stop_reason == StopReason.TERMINAL_PAYLOAD
    assert res3.success is True
    assert res3.final_bytes == payload
    assert res3.layers_peeled >= 2
    assert res3.chain.chain_names()[-1] == "base64"


def test_cross_language_js_carrying_powershell_encoded_command() -> None:
    ps_payload = 'Write-Host "Checking http://example.org/health endpoint"'
    ps_b64 = base64.b64encode(ps_payload.encode("utf-16le")).decode("ascii")
    js_wrapper = (
        f'const cmd = "powershell.exe -NoProfile -EncodedCommand {ps_b64}";\n'
        'console.log("Prepared:", cmd);'
    ).encode("utf-8")

    res = unpack(js_wrapper)
    assert res.stop_reason == StopReason.TERMINAL_PAYLOAD
    assert res.success is True
    assert res.final_bytes == ps_payload.encode("utf-8")
    assert res.final_language == "powershell"
    assert res.cross_language is True
    assert res.chain.chain_names() == ["powershell_encoded"]


def test_beam_search_recovers_when_top1_candidate_is_dead_end() -> None:
    class _StubDecoders(Decoder):
        name = "mock_branching"

        def find_candidates(self, data: bytes) -> list[DecodeResult]:
            if data == b"ROOT_BLOB":
                return [
                    DecodeResult(
                        decoder_name="mock_high_deadend",
                        output=b"DEAD_END_UNDECODABLE_XYZ_999",
                        confidence=95,
                        params={},
                        span=None,
                    ),
                    DecodeResult(
                        decoder_name="mock_second_viable",
                        output=b"STEP_TWO_GOOD_PATH",
                        confidence=75,
                        params={},
                        span=None,
                    ),
                ]
            if data == b"STEP_TWO_GOOD_PATH":
                return [
                    DecodeResult(
                        decoder_name="mock_final",
                        output=b'console.log("Recovered via beam search at http://example.com");',
                        confidence=90,
                        params={},
                        span=None,
                    )
                ]
            return []

    res = run_unpack_loop(
        b"ROOT_BLOB",
        config=OrchestratorConfig(beam_width=3),
        decoders=(_StubDecoders(),),
    )
    assert res.stop_reason == StopReason.TERMINAL_PAYLOAD
    assert res.success is True
    assert b"Recovered via beam search" in res.final_bytes
    assert res.alternatives_explored >= 3
    assert res.layers_peeled == 2


def test_chain_compare_reverse_order_equivalence_and_m2_mapping_completeness() -> None:
    # Every M2 layer must exist in M2_TO_M3_LAYER_MAP
    for m2_layer in LAYER_NAMES:
        assert m2_layer in M2_TO_M3_LAYER_MAP, f"Missing M2->M3 mapping for {m2_layer}"

    # Truth (inner -> outer): char_code -> gzip_base64 -> junk_code -> base64
    # Expected discovered (outer -> inner, junk ignored): ["base64", "gzip", "charcodes"]
    truth = ["char_code", "gzip_base64", "junk_code", "base64"]
    exact = compare_chain(["base64", "gzip", "charcodes"], truth)
    assert exact["exact_match"] is True
    assert exact["category"] == "exact"
    assert exact["edit_distance"] == 0

    equiv = compare_chain(["base64", "compression", "charcodes"], truth)
    assert equiv["category"] == "equivalent"

    partial = compare_chain(["base64", "gzip"], truth)
    assert partial["category"] == "partial"
    assert partial["matched_prefix_length"] == 2

    wrong = compare_chain(["xor"], truth)
    assert wrong["category"] == "wrong"


def test_determinism_identical_to_dict_excluding_timings() -> None:
    payload = b'Write-Output "Deterministic test http://example.com"'
    sample = base64.b64encode(gzip.compress(payload, mtime=0))

    r1 = unpack(sample)
    r2 = unpack(sample)

    assert _strip_timings(r1.to_dict()) == _strip_timings(r2.to_dict())
