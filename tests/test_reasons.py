"""Unit tests for deterministic evidence-backed plain-English reasons."""

from __future__ import annotations

from descrypt.analysis.models import BehaviorHit, Indicator, ScoreItem, TechniqueHit, Verdict
from descrypt.analysis.reasons import WHAT_TO_DO_BY_VERDICT, generate_headline_and_reasons


def test_reasons_deterministic_and_always_cite_evidence() -> None:
    kwargs = dict(
        verdict=Verdict.FLAGGED,
        score=82,
        score_items=[
            ScoreItem("obfuscation_depth", 24, "3 layers"),
            ScoreItem("fetch_exec_combo", 20, "combo"),
            ScoreItem("behavior:ps_remote_fetch", 18, "fetch"),
            ScoreItem("behavior:ps_dynamic_exec", 18, "exec"),
            ScoreItem("network_indicators", 6, "1 url"),
        ],
        chain_summary=[
            {"effective_name": "base64"},
            {"effective_name": "gzip"},
            {"effective_name": "hex"},
        ],
        cross_language=False,
        stop_reason="TERMINAL_PAYLOAD",
        indicators=[
            Indicator(
                "url",
                "http://example.com/update",
                "hxxp://example[.]com/update",
                3,
                "Invoke-WebRequest http://example.com/update",
                "reserved_or_documentation",
            )
        ],
        behaviors=[
            BehaviorHit(
                "ps_remote_fetch",
                "Fetches remote content.",
                "high",
                18,
                "powershell",
                "Invoke-WebRequest http://example.com/update",
                0,
                30,
                3,
                family="remote_fetch",
            ),
            BehaviorHit(
                "ps_dynamic_exec",
                "Dynamically executes commands.",
                "high",
                18,
                "powershell",
                "Invoke-Expression $payload",
                31,
                55,
                3,
                family="dynamic_exec",
            ),
        ],
        techniques=[
            TechniqueHit(
                "T1059.001",
                "PowerShell",
                "Execution",
                ["ps_remote_fetch"],
                ["Invoke-WebRequest http://example.com/update"],
            )
        ],
    )

    h1, r1, w1 = generate_headline_and_reasons(**kwargs)
    h2, r2, w2 = generate_headline_and_reasons(**kwargs)

    assert h1 == h2
    assert r1 == r2
    assert w1 == w2 == WHAT_TO_DO_BY_VERDICT[Verdict.FLAGGED]
    assert 1 <= len(r1) <= 5
    for reason in r1:
        assert len(reason.evidence_ids) >= 1


def test_safe_and_could_not_scan_wording() -> None:
    h_safe, r_safe, w_safe = generate_headline_and_reasons(
        verdict=Verdict.SAFE,
        score=0,
        score_items=[],
        chain_summary=[],
        cross_language=False,
        stop_reason="NO_APPLICABLE_DECODER",
        indicators=[],
        behaviors=[],
        techniques=[],
    )
    assert "No known malicious patterns found" in h_safe
    assert "this file is safe" not in h_safe.lower()
    assert "this file is safe" not in w_safe.lower()
    assert w_safe == WHAT_TO_DO_BY_VERDICT[Verdict.SAFE]
    assert all(len(r.evidence_ids) >= 1 for r in r_safe)

    _, _, w_cns = generate_headline_and_reasons(
        verdict=Verdict.COULD_NOT_SCAN,
        score=0,
        score_items=[ScoreItem("could_not_scan", 0, "Unsupported binary")],
        chain_summary=[],
        cross_language=False,
        stop_reason="INPUT_REJECTED",
        indicators=[],
        behaviors=[],
        techniques=[],
    )
    assert w_cns == WHAT_TO_DO_BY_VERDICT[Verdict.COULD_NOT_SCAN]
