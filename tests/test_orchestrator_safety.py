"""Safety, budget, loop-protection, and over-unpacking tests for M4."""

from __future__ import annotations

import base64
import gzip
import time

from descrypt.decoders.base import DecodeResult, Decoder
from descrypt.generator.payloads import BENIGN_DECOYS, BENIGN_PAYLOADS
from descrypt.orchestrator import OrchestratorConfig, StopReason, unpack
from descrypt.orchestrator.engine import run_unpack_loop


def test_safety_bombs_loops_budgets_and_bad_inputs() -> None:
    # 1. Empty and oversized inputs -> INPUT_REJECTED
    res_empty = unpack(b"")
    assert res_empty.stop_reason == StopReason.INPUT_REJECTED
    assert res_empty.success is False

    res_big = unpack(b"A" * (5 * 1024 * 1024 + 10))
    assert res_big.stop_reason == StopReason.INPUT_REJECTED
    assert res_big.success is False

    # 2. Gzip bomb (50 MB of zeros) -> rejected cleanly by M3 limits, no crash
    bomb = gzip.compress(b"\x00" * (50 * 1024 * 1024), compresslevel=9, mtime=0)
    t0 = time.monotonic()
    res_bomb = unpack(bomb)
    assert (time.monotonic() - t0) < 3.0
    assert res_bomb.success is False
    assert res_bomb.stop_reason == StopReason.NO_APPLICABLE_DECODER

    # 3. Depth bomb: 22 layers of Base64 (~30 KB, well under 5 MB input cap;
    #    note 50 raw Base64 layers would expand to ~85 MB) -> stops cleanly at DEPTH_LIMIT
    data = b'console.log("deep payload at http://example.com");'
    for _ in range(22):
        data = base64.b64encode(data)
    res_depth = unpack(data, config=OrchestratorConfig(max_depth=10))
    assert res_depth.stop_reason == StopReason.DEPTH_LIMIT
    assert res_depth.success is False
    assert res_depth.layers_peeled == 10

    # Also verify a 50-layer nested chain via a lightweight mock decoder -> DEPTH_LIMIT
    class _Peel50Decoder(Decoder):
        name = "peel50"

        def find_candidates(self, blob: bytes) -> list[DecodeResult]:
            if blob.startswith(b"L") and b":" in blob:
                n_str, rest = blob[1:].split(b":", 1)
                n = int(n_str)
                if n > 0:
                    return [
                        DecodeResult(
                            decoder_name="peel50",
                            output=f"L{n - 1}:".encode("ascii") + rest,
                            confidence=90,
                            params={},
                            span=None,
                            notes=["Decoded nested wrapper layer."],
                        )
                    ]
            return []

    res_50 = run_unpack_loop(
        b"L50:console.log('ok');",
        config=OrchestratorConfig(max_depth=10),
        decoders=(_Peel50Decoder(),),
    )
    assert res_50.stop_reason == StopReason.DEPTH_LIMIT
    assert res_50.layers_peeled == 10

    # 4. Self-referential loop -> LOOP_DETECTED
    class _LoopDecoder(Decoder):
        name = "loop_mock"

        def find_candidates(self, blob: bytes) -> list[DecodeResult]:
            return [
                DecodeResult(
                    decoder_name="loop_mock",
                    output=blob,
                    confidence=80,
                    params={},
                    span=None,
                )
            ]

    res_loop = run_unpack_loop(b"STATIC_LOOP_BLOB", decoders=(_LoopDecoder(),))
    assert res_loop.stop_reason == StopReason.LOOP_DETECTED
    assert res_loop.success is False

    # 5. Tiny time budget -> TIME_BUDGET
    res_time = unpack(data, config=OrchestratorConfig(max_time_sec=0.0))
    assert res_time.stop_reason == StopReason.TIME_BUDGET
    assert res_time.success is False

    # 6. Tiny byte budget -> BYTE_BUDGET
    res_bytes = unpack(data, config=OrchestratorConfig(max_total_bytes=16))
    assert res_bytes.stop_reason == StopReason.BYTE_BUDGET
    assert res_bytes.success is False


def test_no_over_unpacking_on_clean_code_english_and_benign_decoys() -> None:
    english = b"This is a plain English paragraph explaining example.com without obfuscation."
    res_eng = unpack(english)
    assert res_eng.success is False
    assert res_eng.layers_peeled == 0

    for clean in BENIGN_PAYLOADS[:4]:
        res_clean = unpack(clean.code.encode("utf-8"))
        assert res_clean.success is False, clean.id
        assert res_clean.layers_peeled == 0, clean.id

    wrongly_unpacked_decoys: list[str] = []
    for decoy in BENIGN_DECOYS:
        res_decoy = unpack(decoy.code.encode("utf-8"))
        if res_decoy.success:
            wrongly_unpacked_decoys.append(decoy.id)

    print(
        f"\nBenign decoys wrongly reported as unpacked: "
        f"{len(wrongly_unpacked_decoys)} / {len(BENIGN_DECOYS)} "
        f"({wrongly_unpacked_decoys})"
    )
    assert len(wrongly_unpacked_decoys) <= 2
