"""DeScrypt Milestone 5 analysis, ATT&CK mapping, scoring, and verdict package."""

from descrypt.analysis.attack_map import BEHAVIOR_ATTACK_MAP, map_attack_techniques
from descrypt.analysis.behaviors import (
    get_all_behavior_rules,
    register_behavior,
    scan_behaviors,
)
from descrypt.analysis.config import AnalysisConfig
from descrypt.analysis.indicators import defang_value, extract_indicators_from_layers
from descrypt.analysis.models import (
    BehaviorHit,
    Indicator,
    ReasonItem,
    Report,
    ScoreItem,
    TechniqueHit,
    Verdict,
)
from descrypt.analysis.report import analyze

__all__ = [
    "BEHAVIOR_ATTACK_MAP",
    "AnalysisConfig",
    "BehaviorHit",
    "Indicator",
    "ReasonItem",
    "Report",
    "ScoreItem",
    "TechniqueHit",
    "Verdict",
    "analyze",
    "defang_value",
    "extract_indicators_from_layers",
    "get_all_behavior_rules",
    "map_attack_techniques",
    "register_behavior",
    "scan_behaviors",
]
