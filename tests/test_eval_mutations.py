"""Unit tests for semantics-preserving sample mutations."""

from __future__ import annotations

import base64
import random

from descrypt.evaluation.mutations import (
    mutate_crlf,
    mutate_extra_whitespace,
    mutate_insert_comments,
    mutate_ps_keyword_case,
    mutate_utf8_bom,
    mutate_wrap_base64_76,
)
from descrypt.orchestrator import StopReason, unpack


def test_mutations_preserve_unpacked_payload_meaning() -> None:
    payload = b'Write-Output "Static mutation check http://example.com/ok"'
    b64 = base64.b64encode(payload).decode("ascii")
    ps_script = f'$encodedPayload = "{b64}"\nWrite-Host "Ready"'
    rng = random.Random(7)

    for mut_fn in (
        mutate_extra_whitespace,
        mutate_crlf,
        mutate_wrap_base64_76,
        mutate_ps_keyword_case,
        mutate_insert_comments,
        mutate_utf8_bom,
    ):
        mutated = mut_fn(ps_script, "powershell", rng)
        res = unpack(mutated.encode("utf-8"))
        assert res.stop_reason == StopReason.TERMINAL_PAYLOAD, mut_fn.__name__
        assert res.final_bytes == payload, mut_fn.__name__
