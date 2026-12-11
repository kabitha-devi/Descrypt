"""Unit tests for behavior rules and ATT&CK mapping completeness."""

from __future__ import annotations

import pytest

from descrypt.analysis.attack_map import BEHAVIOR_ATTACK_MAP, map_attack_techniques
from descrypt.analysis.behaviors import get_all_behavior_rules, scan_behaviors

# Inert positive and negative text snippets per registered behavior ID
_BEHAVIOR_CASES: dict[str, tuple[str, str]] = {
    "ps_remote_fetch": (
        '# inert demo: Invoke-WebRequest -Uri "http://example.com/update"',
        'Write-Output "Static summary for example.com"',
    ),
    "js_remote_fetch": (
        '// inert demo: const r = new XMLHttpRequest();',
        'console.log("Static local list", [1, 2, 3]);',
    ),
    "ps_dynamic_exec": (
        '# inert demo: Invoke-Expression $cmdText',
        'Write-Host "Hello from example.com"',
    ),
    "js_dynamic_exec": (
        '// inert demo: eval("console.log(1)");',
        'const sum = (a, b) => a + b;',
    ),
    "ps_process_launch": (
        '# inert demo: Start-Process notepad.exe',
        'Get-Date | Select-Object Year',
    ),
    "js_process_launch": (
        '// inert demo: const sh = new ActiveXObject("WScript.Shell");',
        'const doc = document.getElementById("title");',
    ),
    "persistence_registry_run": (
        '# inert demo: HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
        'Write-Output "No registry keys here"',
    ),
    "persistence_scheduled_task": (
        '# inert demo: schtasks /query /tn DemoTask',
        'Write-Host "One-time static check"',
    ),
    "defense_evasion_defender": (
        '# inert demo: Set-MpPreference -ExclusionPath C:\\Demo',
        'Write-Output "Standard log line"',
    ),
    "defense_evasion_ps_flags": (
        '# inert demo: powershell.exe -ExecutionPolicy Bypass -WindowStyle Hidden',
        'powershell.exe -NoProfile -Command Write-Host ok',
    ),
    "credential_access_ps": (
        '# inert demo: $cred = Get-Credential',
        '$user = "demo_user"',
    ),
    "credential_access_browser_clipboard": (
        '// inert demo: navigator.clipboard.readText()',
        'console.log(navigator.userAgent);',
    ),
    "leftover_obfuscation_markers": (
        'const _0x1a2b = String.fromCharCode(72, 101, 108, 108, 111);',
        'const greeting = "Hello world";',
    ),
}


def test_every_registered_behavior_has_mapping_and_cases() -> None:
    rules = get_all_behavior_rules()
    rule_ids = {r.id for r in rules}
    assert rule_ids.issubset(set(BEHAVIOR_ATTACK_MAP.keys()))
    assert rule_ids == set(_BEHAVIOR_CASES.keys())


@pytest.mark.parametrize("rule_id", sorted(_BEHAVIOR_CASES.keys()))
def test_behavior_positive_and_negative_snippets(rule_id: str) -> None:
    pos_text, neg_text = _BEHAVIOR_CASES[rule_id]
    pos_hits = [h for h in scan_behaviors(pos_text) if h.behavior_id == rule_id]
    neg_hits = [h for h in scan_behaviors(neg_text) if h.behavior_id == rule_id]

    assert len(pos_hits) >= 1, f"Positive case did not trigger {rule_id}"
    assert len(neg_hits) == 0, f"Negative case falsely triggered {rule_id}"

    techs = map_attack_techniques(pos_hits, chain_summary=[])
    if BEHAVIOR_ATTACK_MAP[rule_id] is not None:
        assert len(techs) >= 1
        for tech in techs:
            assert tech.evidence_snippets, f"{tech.technique_id} missing evidence"


def test_chain_derived_attack_techniques_have_evidence() -> None:
    chain = [
        {"index": 1, "effective_name": "powershell_encoded", "decoder_name": "base64", "params": {"variant": "powershell_encoded"}, "confidence": 92}
    ]
    techs = map_attack_techniques(behaviors=[], chain_summary=chain)
    ids = {t.technique_id for t in techs}
    assert {"T1027", "T1140", "T1027.010", "T1059.001"}.issubset(ids)
    for tech in techs:
        assert len(tech.evidence_snippets) >= 1
