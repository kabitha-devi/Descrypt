"""Deterministic, evidence-backed plain-English reason generator."""

from __future__ import annotations

from typing import Any

from descrypt.analysis.models import (
    BehaviorHit,
    Indicator,
    ReasonItem,
    ScoreItem,
    TechniqueHit,
    Verdict,
)

WHAT_TO_DO_BY_VERDICT: dict[Verdict, str] = {
    Verdict.FLAGGED: "Do not open this file. Keep it in the sandbox or delete it.",
    Verdict.SUSPICIOUS: "Review before opening.",
    Verdict.SAFE: "No known malicious patterns found. Static scanning cannot guarantee safety.",
    Verdict.COULD_NOT_SCAN: "This file could not be fully analyzed. Treat it as untrusted.",
}


def generate_headline_and_reasons(
    *,
    verdict: Verdict,
    score: int,
    score_items: list[ScoreItem],
    chain_summary: list[dict[str, Any]],
    cross_language: bool,
    stop_reason: str,
    indicators: list[Indicator],
    behaviors: list[BehaviorHit],
    techniques: list[TechniqueHit],
) -> tuple[str, list[ReasonItem], str]:
    """Generate a deterministic headline, up to 5 ordered ReasonItems, and action text."""
    layers_peeled = len(chain_summary)
    what_to_do = WHAT_TO_DO_BY_VERDICT[verdict]

    if verdict == Verdict.COULD_NOT_SCAN:
        reason_label = score_items[0].label if score_items else f"Scan stopped ({stop_reason})."
        headline = f"Could not scan: {reason_label}."
        reasons = [
            ReasonItem(
                text=f"Static analysis could not complete: {reason_label} (stop reason: {stop_reason}).",
                evidence_ids=[score_items[0].id if score_items else stop_reason],
                evidence_snippets=[stop_reason],
            )
        ]
        return headline, reasons, what_to_do

    if verdict == Verdict.FLAGGED:
        if layers_peeled > 0:
            headline = f"Flagged: hidden code found under {layers_peeled} layer(s) of encoding (risk {score}/100)."
        else:
            headline = f"Flagged: high-risk script behavior detected (risk {score}/100)."
    elif verdict == Verdict.SUSPICIOUS:
        if layers_peeled > 0:
            headline = f"Suspicious: code was wrapped in {layers_peeled} encoding layer(s) (risk {score}/100)."
        else:
            headline = f"Suspicious: unusual indicators or script patterns detected (risk {score}/100)."
    else:
        headline = f"No known malicious patterns found (risk {score}/100)."

    candidates: list[tuple[int, ReasonItem]] = []
    item_ids = {item.id for item in score_items}

    # 1. Fetch + exec combo (highest priority)
    if "fetch_exec_combo" in item_ids:
        fetch_hits = [b for b in behaviors if b.family == "remote_fetch"]
        exec_hits = [b for b in behaviors if b.family == "dynamic_exec"]
        net_inds = [i for i in indicators if i.type in {"url", "domain", "ipv4"}]
        target_str = net_inds[0].defanged if net_inds else "a remote location"
        candidates.append(
            (
                100,
                ReasonItem(
                    text=(
                        f"The script contacts {target_str} and dynamically runs what it receives. "
                        f"This 'download and run' pattern is common in malware."
                    ),
                    evidence_ids=[
                        "fetch_exec_combo",
                        fetch_hits[0].behavior_id,
                        exec_hits[0].behavior_id,
                    ],
                    evidence_snippets=[fetch_hits[0].snippet, exec_hits[0].snippet],
                ),
            )
        )

    # 2. High/medium behavior hits
    if "defense_evasion" in item_ids:
        ev_hits = [b for b in behaviors if b.family == "defense_evasion"]
        candidates.append(
            (
                90,
                ReasonItem(
                    text=(
                        "It includes defense-evasion commands intended to bypass execution policies "
                        "or hide activity from security tools."
                    ),
                    evidence_ids=["defense_evasion", ev_hits[0].behavior_id],
                    evidence_snippets=[ev_hits[0].snippet],
                ),
            )
        )

    for hit in sorted(
        behaviors,
        key=lambda b: ({"high": 0, "medium": 1, "low": 2}.get(b.severity, 3), b.behavior_id),
    ):
        if hit.family in {"remote_fetch", "dynamic_exec"} and "fetch_exec_combo" in item_ids:
            continue
        if hit.family == "defense_evasion" and "defense_evasion" in item_ids:
            continue
        prio = 85 if hit.severity == "high" else (70 if hit.severity == "medium" else 40)
        candidates.append(
            (
                prio,
                ReasonItem(
                    text=hit.description,
                    evidence_ids=[f"behavior:{hit.behavior_id}"],
                    evidence_snippets=[hit.snippet],
                ),
            )
        )

    # 3. Obfuscation layer chain
    if layers_peeled > 0:
        layer_names = [
            str(l.get("effective_name", l.get("decoder_name", "")))
            for l in chain_summary
        ]
        chain_str = ", ".join(layer_names)
        xlang_note = " across both JavaScript and PowerShell" if cross_language else ""
        ev_ids = ["obfuscation_depth"] + (["cross_language"] if cross_language else [])
        candidates.append(
            (
                80 if layers_peeled >= 3 else 65,
                ReasonItem(
                    text=(
                        f"The script was wrapped in {layers_peeled} layer(s) ({chain_str}){xlang_note} "
                        f"to conceal its contents."
                    ),
                    evidence_ids=ev_ids,
                    evidence_snippets=[f"Layer chain: {' -> '.join(layer_names)}"],
                ),
            )
        )

    # 4. Partial / early stop warning
    if "partial_or_unsupported" in item_ids:
        candidates.append(
            (
                75,
                ReasonItem(
                    text=(
                        f"Unpacking stopped early ({stop_reason}), leaving text that could not be "
                        f"fully decoded."
                    ),
                    evidence_ids=["partial_or_unsupported"],
                    evidence_snippets=[f"Stop reason: {stop_reason}"],
                ),
            )
        )

    # 5. Network indicators
    net_inds = [i for i in indicators if i.type in {"url", "ipv4", "ipv6", "domain"}]
    if net_inds:
        shown = ", ".join(ind.defanged for ind in net_inds[:3])
        candidates.append(
            (
                60,
                ReasonItem(
                    text=f"Extracted {len(net_inds)} network/domain indicator(s): {shown}.",
                    evidence_ids=[f"indicator:{ind.type}" for ind in net_inds[:3]],
                    evidence_snippets=[ind.snippet for ind in net_inds[:3]],
                ),
            )
        )

    # 6. ATT&CK techniques summary
    if techniques:
        top_techs = techniques[:3]
        tech_desc = ", ".join(f"{t.technique_id} ({t.name})" for t in top_techs)
        candidates.append(
            (
                55,
                ReasonItem(
                    text=f"Matched MITRE ATT&CK patterns: {tech_desc}.",
                    evidence_ids=[t.technique_id for t in top_techs],
                    evidence_snippets=[t.evidence_snippets[0] for t in top_techs],
                ),
            )
        )

    # Sort descending by priority and deduplicate text, keeping max 5
    ordered_reasons: list[ReasonItem] = []
    seen_texts: set[str] = set()
    for _, reason in sorted(candidates, key=lambda pair: (-pair[0], pair[1].text)):
        if reason.text in seen_texts:
            continue
        seen_texts.add(reason.text)
        ordered_reasons.append(reason)
        if len(ordered_reasons) >= 5:
            break

    if not ordered_reasons:
        ordered_reasons.append(
            ReasonItem(
                text="No obfuscation layers, risky behaviors, or network indicators were found.",
                evidence_ids=["score:0"],
                evidence_snippets=[f"Final score: {score}/100"],
            )
        )

    return headline, ordered_reasons, what_to_do
