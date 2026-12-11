"""Data models for Milestone 5 indicators, behaviors, ATT&CK hits, and reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Verdict(str, Enum):
    """Four-state final verdict for analyzed files."""

    SAFE = "SAFE"
    SUSPICIOUS = "SUSPICIOUS"
    FLAGGED = "FLAGGED"
    COULD_NOT_SCAN = "COULD_NOT_SCAN"


@dataclass(frozen=True)
class Indicator:
    """Validated and defanged indicator extracted from an analysis layer."""

    type: str
    value: str
    defanged: str
    source_layer: int
    snippet: str
    category: str  # "reserved_or_documentation" or "public"

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": self.type,
            "defanged": self.defanged,
            "raw_do_not_render": self.value,
            "do_not_render": True,
            "source_layer": self.source_layer,
            "snippet": self.snippet,
            "category": self.category,
        }


@dataclass(frozen=True)
class BehaviorHit:
    """Evidence-backed suspicious behavior match."""

    behavior_id: str
    description: str
    severity: str
    weight: int
    language: str
    snippet: str
    start: int
    end: int
    source_layer: int
    family: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "behavior_id": self.behavior_id,
            "description": self.description,
            "severity": self.severity,
            "weight": self.weight,
            "language": self.language,
            "snippet": self.snippet,
            "start": self.start,
            "end": self.end,
            "source_layer": self.source_layer,
            "family": self.family,
        }


@dataclass(frozen=True)
class TechniqueHit:
    """MITRE ATT&CK technique supported by concrete behaviors or layer chain."""

    technique_id: str
    name: str
    tactic: str
    behavior_ids: list[str]
    evidence_snippets: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "technique_id": self.technique_id,
            "name": self.name,
            "tactic": self.tactic,
            "behavior_ids": list(self.behavior_ids),
            "evidence_snippets": list(self.evidence_snippets),
        }


@dataclass(frozen=True)
class ScoreItem:
    """Single named contribution to the explainable 0-100 risk score."""

    id: str
    points: int
    label: str

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "points": self.points, "label": self.label}


@dataclass(frozen=True)
class ReasonItem:
    """Plain-English reason explicitly linked to supporting evidence IDs."""

    text: str
    evidence_ids: list[str]
    evidence_snippets: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "text": self.text,
            "evidence_ids": list(self.evidence_ids),
            "evidence_snippets": list(self.evidence_snippets),
        }


@dataclass
class Report:
    """Complete Milestone 5 verdict and explanation report."""

    verdict: Verdict
    score: int
    score_items: list[ScoreItem]
    headline: str
    reasons: list[ReasonItem]
    what_to_do: str
    indicators: list[Indicator]
    behaviors: list[BehaviorHit]
    techniques: list[TechniqueHit]
    chain_summary: list[dict[str, Any]]
    stop_reason: str
    languages: list[str]
    metadata: dict[str, Any]
    final_text_preview: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict.value,
            "score": self.score,
            "score_items": [item.to_dict() for item in self.score_items],
            "headline": self.headline,
            "reasons": [r.to_dict() for r in self.reasons],
            "what_to_do": self.what_to_do,
            "indicators": [ind.to_dict() for ind in self.indicators],
            "behaviors": [b.to_dict() for b in self.behaviors],
            "techniques": [t.to_dict() for t in self.techniques],
            "chain_summary": list(self.chain_summary),
            "stop_reason": self.stop_reason,
            "languages": list(self.languages),
            "metadata": dict(self.metadata),
            "final_text_preview": self.final_text_preview,
        }
