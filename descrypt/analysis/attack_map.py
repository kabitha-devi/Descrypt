"""Evidence-backed MITRE ATT&CK technique mapping for Milestone 5."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from descrypt.analysis.models import BehaviorHit, TechniqueHit


@dataclass(frozen=True)
class AttackEntry:
    technique_id: str
    name: str
    tactic: str


# Central mapping covering every registered behavior rule ID.
# Rules with no applicable technique can map to None ("NO_TECHNIQUE").
BEHAVIOR_ATTACK_MAP: dict[str, tuple[AttackEntry, ...] | None] = {
    "ps_remote_fetch": (
        AttackEntry("T1105", "Ingress Tool Transfer", "Command and Control"),
        AttackEntry("T1071.001", "Application Layer Protocol: Web Protocols", "Command and Control"),
        AttackEntry("T1059.001", "Command and Scripting Interpreter: PowerShell", "Execution"),
    ),
    "js_remote_fetch": (
        AttackEntry("T1105", "Ingress Tool Transfer", "Command and Control"),
        AttackEntry("T1071.001", "Application Layer Protocol: Web Protocols", "Command and Control"),
        AttackEntry("T1059.007", "Command and Scripting Interpreter: JavaScript", "Execution"),
    ),
    "ps_dynamic_exec": (
        AttackEntry("T1059.001", "Command and Scripting Interpreter: PowerShell", "Execution"),
        AttackEntry("T1027", "Obfuscated Files or Information", "Defense Evasion"),
    ),
    "js_dynamic_exec": (
        AttackEntry("T1059.007", "Command and Scripting Interpreter: JavaScript", "Execution"),
        AttackEntry("T1027", "Obfuscated Files or Information", "Defense Evasion"),
    ),
    "ps_process_launch": (
        AttackEntry("T1059.001", "Command and Scripting Interpreter: PowerShell", "Execution"),
        AttackEntry("T1218", "System Binary Proxy Execution", "Defense Evasion"),
        AttackEntry("T1204", "User Execution", "Execution"),
    ),
    "js_process_launch": (
        AttackEntry("T1059.005", "Command and Scripting Interpreter: Visual Basic / WScript", "Execution"),
        AttackEntry("T1059.007", "Command and Scripting Interpreter: JavaScript", "Execution"),
        AttackEntry("T1204", "User Execution", "Execution"),
    ),
    "persistence_registry_run": (
        AttackEntry("T1547.001", "Boot or Logon Autostart Execution: Registry Run Keys", "Persistence"),
    ),
    "persistence_scheduled_task": (
        AttackEntry("T1053.005", "Scheduled Task/Job: Scheduled Task", "Persistence"),
    ),
    "defense_evasion_defender": (
        AttackEntry("T1562.001", "Impair Defenses: Disable or Modify Tools", "Defense Evasion"),
    ),
    "defense_evasion_ps_flags": (
        AttackEntry("T1562.001", "Impair Defenses: Disable or Modify Tools", "Defense Evasion"),
        AttackEntry("T1027.010", "Obfuscated Files or Information: Command Obfuscation", "Defense Evasion"),
    ),
    "credential_access_ps": (
        AttackEntry("T1003", "OS Credential Dumping", "Credential Access"),
    ),
    "credential_access_browser_clipboard": (
        AttackEntry("T1555", "Credentials from Password Stores", "Credential Access"),
    ),
    "leftover_obfuscation_markers": (
        AttackEntry("T1027", "Obfuscated Files or Information", "Defense Evasion"),
    ),
}


def map_attack_techniques(
    behaviors: list[BehaviorHit],
    chain_summary: list[dict[str, Any]],
) -> list[TechniqueHit]:
    """Map behavior hits and unpacking chain layers to evidence-backed ATT&CK hits.

    Guarantees every returned TechniqueHit has at least one concrete evidence snippet.
    """
    grouped: dict[str, dict[str, Any]] = {}

    def _add(entry: AttackEntry, source_id: str, snippet: str) -> None:
        if not snippet:
            return
        bucket = grouped.setdefault(
            entry.technique_id,
            {
                "entry": entry,
                "behavior_ids": [],
                "evidence_snippets": [],
            },
        )
        if source_id not in bucket["behavior_ids"]:
            bucket["behavior_ids"].append(source_id)
        if snippet not in bucket["evidence_snippets"] and len(bucket["evidence_snippets"]) < 5:
            bucket["evidence_snippets"].append(snippet)

    # 1. Behavior-derived techniques
    for hit in behaviors:
        mapped = BEHAVIOR_ATTACK_MAP.get(hit.behavior_id)
        if not mapped:
            continue
        for entry in mapped:
            _add(entry, hit.behavior_id, hit.snippet)

    # 2. Chain-derived techniques (only when 1+ layers were unpacked)
    if chain_summary:
        names = [str(layer.get("effective_name", layer.get("decoder_name", ""))) for layer in chain_summary]
        chain_evidence = "Unpacked layer chain: " + " -> ".join(names)
        _add(
            AttackEntry("T1027", "Obfuscated Files or Information", "Defense Evasion"),
            "unpack_chain",
            chain_evidence,
        )
        _add(
            AttackEntry("T1140", "Deobfuscate/Decode Files or Information", "Defense Evasion"),
            "unpack_chain",
            chain_evidence,
        )

        for layer in chain_summary:
            eff = str(layer.get("effective_name", ""))
            variant = str(layer.get("params", {}).get("variant", ""))
            if eff == "powershell_encoded" or variant == "powershell_encoded":
                ps_evidence = (
                    f"Layer {layer.get('index', '?')} decoded PowerShell -EncodedCommand "
                    f"(confidence {layer.get('confidence', '?')}%)"
                )
                _add(
                    AttackEntry("T1027.010", "Obfuscated Files or Information: Command Obfuscation", "Defense Evasion"),
                    "chain_ps_encoded",
                    ps_evidence,
                )
                _add(
                    AttackEntry("T1059.001", "Command and Scripting Interpreter: PowerShell", "Execution"),
                    "chain_ps_encoded",
                    ps_evidence,
                )

    return [
        TechniqueHit(
            technique_id=item["entry"].technique_id,
            name=item["entry"].name,
            tactic=item["entry"].tactic,
            behavior_ids=item["behavior_ids"],
            evidence_snippets=item["evidence_snippets"],
        )
        for item in sorted(grouped.values(), key=lambda g: g["entry"].technique_id)
    ]
