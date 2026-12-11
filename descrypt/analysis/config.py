"""Configuration weights and verdict thresholds for Milestone 5 analysis."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class AnalysisConfig:
    """Tunable parameters for indicator scoring, risk weights, and verdicts.

    lab_mode:
        When True (default), URLs/IPs/domains in reserved or documentation
        ranges (example.com/.org/.net, RFC 5737 192.0.2.0/24, 198.51.100.0/24,
        203.0.113.0/24, and RFC 1918 private ranges) count toward the risk score
        because the Milestone 2 synthetic dataset uses only safe placeholders.
        When False (production mode), reserved indicators are extracted and
        displayed defanged but contribute 0 points to the risk score.
    """

    lab_mode: bool = True

    # Score contributions (starting values per M5 spec)
    depth_points_per_layer: int = 8
    depth_points_cap: int = 32
    cross_language_bonus: int = 10
    partial_low_readability_bonus: int = 15

    severity_weights: dict[str, int] = field(
        default_factory=lambda: {"low": 4, "medium": 10, "high": 18}
    )
    repeat_hit_decay: float = 0.5

    indicator_points: int = 6
    indicator_points_cap: int = 18

    fetch_exec_combo_bonus: int = 20
    defense_evasion_bonus: int = 12

    # Decoy mitigation: single Base64/hex layer with no behaviors, no indicators,
    # and readable benign output is capped at decoy_max_score.
    decoy_max_score: int = 15

    # Verdict thresholds (0-100)
    safe_max_score: int = 24
    suspicious_max_score: int = 54
