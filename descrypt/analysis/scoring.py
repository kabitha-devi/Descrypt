"""Explainable 0-100 risk scoring and four-state verdict assignment."""

from __future__ import annotations

import math
from collections import defaultdict
from typing import Any

from descrypt.analysis.config import AnalysisConfig
from descrypt.analysis.models import BehaviorHit, Indicator, ScoreItem, Verdict

_NETWORK_INDICATOR_TYPES = frozenset({"url", "ipv4", "ipv6", "domain"})


def compute_score_and_verdict(
    *,
    layers_peeled: int,
    cross_language: bool,
    stop_reason: str,
    final_readability: float,
    chain_summary: list[dict[str, Any]],
    behaviors: list[BehaviorHit],
    indicators: list[Indicator],
    initial_language: str,
    final_language: str,
    input_rejected: bool,
    unsupported_type: bool,
    config: AnalysisConfig | None = None,
) -> tuple[int, list[ScoreItem], Verdict]:
    """Compute named ScoreItems, clamped 0-100 risk score, and Verdict."""
    cfg = config or AnalysisConfig()
    items: list[ScoreItem] = []

    if input_rejected or unsupported_type:
        reason_label = (
            "Input was empty or exceeded maximum allowed size"
            if input_rejected
            else "Unsupported or binary file type could not be statically analyzed"
        )
        items.append(ScoreItem(id="could_not_scan", points=0, label=reason_label))
        return 0, items, Verdict.COULD_NOT_SCAN

    # Budget/time exhaustion while readability remains low -> COULD_NOT_SCAN
    if (
        stop_reason in {"TIME_BUDGET", "BYTE_BUDGET"}
        and final_readability < 65.0
    ):
        items.append(
            ScoreItem(
                id="budget_exhausted",
                points=cfg.partial_low_readability_bonus,
                label=f"Analysis stopped at {stop_reason} before reaching readable code",
            )
        )
        return cfg.partial_low_readability_bonus, items, Verdict.COULD_NOT_SCAN

    # 1. Obfuscation depth
    if layers_peeled > 0:
        depth_pts = min(cfg.depth_points_cap, layers_peeled * cfg.depth_points_per_layer)
        plural = "layer" if layers_peeled == 1 else "layers"
        items.append(
            ScoreItem(
                id="obfuscation_depth",
                points=depth_pts,
                label=f"{layers_peeled} {plural} of obfuscation/encoding",
            )
        )

    # 2. Cross-language chain
    if cross_language:
        items.append(
            ScoreItem(
                id="cross_language",
                points=cfg.cross_language_bonus,
                label="Cross-language chain (JavaScript <-> PowerShell)",
            )
        )

    # 3. Partial or unsupported state with low readability
    if stop_reason != "TERMINAL_PAYLOAD" and (
        final_readability < 65.0
        or (layers_peeled > 0 and stop_reason in {"DEPTH_LIMIT", "NO_IMPROVEMENT", "LOOP_DETECTED"})
    ):
        items.append(
            ScoreItem(
                id="partial_or_unsupported",
                points=cfg.partial_low_readability_bonus,
                label=f"Unpacking stopped early ({stop_reason}; possible unsupported encoding)",
            )
        )

    # 4. Behavior hits with diminishing returns per rule
    by_rule: dict[str, list[BehaviorHit]] = defaultdict(list)
    for hit in behaviors:
        by_rule[hit.behavior_id].append(hit)

    for rule_id, rule_hits in sorted(by_rule.items()):
        base_w = cfg.severity_weights.get(rule_hits[0].severity, rule_hits[0].weight)
        total_rule_pts = 0.0
        for idx in range(len(rule_hits)):
            total_rule_pts += base_w * (cfg.repeat_hit_decay ** idx)
        pts = int(round(total_rule_pts))
        if pts > 0:
            suffix = f" (x{len(rule_hits)})" if len(rule_hits) > 1 else ""
            items.append(
                ScoreItem(
                    id=f"behavior:{rule_id}",
                    points=pts,
                    label=f"{rule_hits[0].description}{suffix}",
                )
            )

    # 5. Network indicators (filtered by lab_mode for reserved/documentation)
    scorable_indicators = [
        ind
        for ind in indicators
        if ind.type in _NETWORK_INDICATOR_TYPES
        and (cfg.lab_mode or ind.category == "public")
    ]
    if scorable_indicators:
        ind_pts = min(
            cfg.indicator_points_cap,
            len(scorable_indicators) * cfg.indicator_points,
        )
        items.append(
            ScoreItem(
                id="network_indicators",
                points=ind_pts,
                label=f"{len(scorable_indicators)} network/domain indicator(s) extracted",
            )
        )

    # 6. Remote-fetch + dynamic execution combo bonus
    families = {hit.family for hit in behaviors}
    if "remote_fetch" in families and "dynamic_exec" in families:
        items.append(
            ScoreItem(
                id="fetch_exec_combo",
                points=cfg.fetch_exec_combo_bonus,
                label="Download-and-execute pattern (remote fetch + dynamic execution)",
            )
        )

    # 7. Defense evasion bonus
    if "defense_evasion" in families:
        items.append(
            ScoreItem(
                id="defense_evasion",
                points=cfg.defense_evasion_bonus,
                label="Defense evasion or security bypass technique detected",
            )
        )

    raw_total = sum(item.points for item in items)

    # 8. Benign-decoy mitigation: single Base64/hex layer with no behaviors,
    #    no scorable indicators, and readable final text must score <= decoy_max_score.
    is_single_benign_layer = (
        layers_peeled == 1
        and len(chain_summary) == 1
        and chain_summary[0].get("effective_name") in {"base64", "hex"}
        and not behaviors
        and not scorable_indicators
        and final_readability >= 65.0
    )
    if is_single_benign_layer and raw_total > cfg.decoy_max_score:
        reduction = cfg.decoy_max_score - raw_total
        items.append(
            ScoreItem(
                id="decoy_mitigation",
                points=reduction,
                label="Single readable Base64/hex layer without risky indicators or behaviors",
            )
        )
        raw_total = cfg.decoy_max_score

    final_score = max(0, min(100, raw_total))

    # Partial unpacking with low readability never reports as SAFE
    if final_score <= cfg.safe_max_score and final_readability < 50.0 and layers_peeled > 0:
        verdict = Verdict.SUSPICIOUS
    elif final_score <= cfg.safe_max_score:
        verdict = Verdict.SAFE
    elif final_score <= cfg.suspicious_max_score:
        verdict = Verdict.SUSPICIOUS
    else:
        verdict = Verdict.FLAGGED

    return final_score, items, verdict
