"""Unit tests for explainable scoring, caps, combo bonus, decoy mitigation, and verdicts."""

from __future__ import annotations

from descrypt.analysis.config import AnalysisConfig
from descrypt.analysis.models import BehaviorHit, Indicator, Verdict
from descrypt.analysis.scoring import compute_score_and_verdict


def _make_hit(rule_id: str, family: str, severity: str = "high") -> BehaviorHit:
    return BehaviorHit(
        behavior_id=rule_id,
        description=f"Test {rule_id}",
        severity=severity,
        weight={"low": 4, "medium": 10, "high": 18}[severity],
        language="powershell",
        snippet=f"snippet {rule_id}",
        start=0,
        end=10,
        source_layer=1,
        family=family,
    )


def test_scoring_caps_combo_bonus_and_clamping() -> None:
    inds = [
        Indicator("url", f"http://public{i}.invalid/a", f"hxxp://public{i}[.]invalid/a", 1, "ctx", "public")
        for i in range(5)
    ]
    behaviors = [
        _make_hit("ps_remote_fetch", "remote_fetch", "high"),
        _make_hit("ps_dynamic_exec", "dynamic_exec", "high"),
        _make_hit("defense_evasion_defender", "defense_evasion", "high"),
    ]
    score, items, verdict = compute_score_and_verdict(
        layers_peeled=6,  # capped at 32
        cross_language=True,
        stop_reason="TERMINAL_PAYLOAD",
        final_readability=85.0,
        chain_summary=[{"effective_name": "base64"}] * 6,
        behaviors=behaviors,
        indicators=inds,
        initial_language="javascript",
        final_language="powershell",
        input_rejected=False,
        unsupported_type=False,
    )
    by_id = {it.id: it.points for it in items}
    assert by_id["obfuscation_depth"] == 32
    assert by_id["network_indicators"] == 18
    assert by_id["fetch_exec_combo"] == 20
    assert by_id["defense_evasion"] == 12
    assert score == 100
    assert verdict == Verdict.FLAGGED


def test_decoy_mitigation_and_lab_mode_reserved_indicators() -> None:
    reserved_ind = [
        Indicator(
            "url",
            "http://example.com/cfg",
            "hxxp://example[.]com/cfg",
            0,
            "ctx",
            "reserved_or_documentation",
        )
    ]
    # Single benign Base64 layer with NO behaviors and NO indicators -> <= 15 (SAFE)
    score_decoy, _, verdict_decoy = compute_score_and_verdict(
        layers_peeled=1,
        cross_language=False,
        stop_reason="TERMINAL_PAYLOAD",
        final_readability=85.0,
        chain_summary=[{"effective_name": "base64"}],
        behaviors=[],
        indicators=[],
        initial_language="javascript",
        final_language="javascript",
        input_rejected=False,
        unsupported_type=False,
    )
    assert score_decoy <= 15
    assert verdict_decoy == Verdict.SAFE

    # lab_mode=False ignores reserved indicators in scoring
    score_prod, items_prod, _ = compute_score_and_verdict(
        layers_peeled=0,
        cross_language=False,
        stop_reason="NO_APPLICABLE_DECODER",
        final_readability=85.0,
        chain_summary=[],
        behaviors=[],
        indicators=reserved_ind,
        initial_language="javascript",
        final_language="javascript",
        input_rejected=False,
        unsupported_type=False,
        config=AnalysisConfig(lab_mode=False),
    )
    assert score_prod == 0
    assert not any(it.id == "network_indicators" for it in items_prod)


def test_could_not_scan_never_reported_as_safe() -> None:
    score, _, verdict = compute_score_and_verdict(
        layers_peeled=0,
        cross_language=False,
        stop_reason="TIME_BUDGET",
        final_readability=20.0,
        chain_summary=[],
        behaviors=[],
        indicators=[],
        initial_language="unknown",
        final_language="unknown",
        input_rejected=False,
        unsupported_type=False,
    )
    assert verdict == Verdict.COULD_NOT_SCAN
    assert score >= 0
