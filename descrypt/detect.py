"""Static weighted-signal language detector for JavaScript and PowerShell."""

from __future__ import annotations

import re

from descrypt.models import DetectionResult, MixedLayerInfo, SignalEvidence
from descrypt.signals import evaluate_signals

MIN_DETECTION_SCORE = 2.5
MIXED_LANGUAGE_THRESHOLD = 3.0

_PS_HERE_STRING_BODY_RE = re.compile(r"@(['\"])\r?\n([\s\S]*?)\r?\n\1@")
_QUOTED_STRING_BODY_RE = re.compile(
    r"\"((?:[^\"\\`]|\\.|`.)*)\"|'([^']*)'|`((?:[^`\\]|\\.)*)`"
)


def _score_embedded_contents(bodies: list[str], target_language: str) -> float:
    """Evaluate signals inside extracted string/here-string bodies for a target language."""
    if not bodies:
        return 0.0
    combined = "\n".join(bodies)
    embedded_evidence = evaluate_signals(combined)
    return sum(
        item.weight for item in embedded_evidence if item.language == target_language
    )


def _infer_mixed_layers(
    text: str, evidence: list[SignalEvidence]
) -> MixedLayerInfo:
    """Determine which language wraps the other when both JS and PS are present."""
    here_bodies = [m.group(2) for m in _PS_HERE_STRING_BODY_RE.finditer(text)]
    js_in_here = _score_embedded_contents(here_bodies, "javascript")
    if js_in_here >= MIN_DETECTION_SCORE:
        return MixedLayerInfo(
            outer_language="powershell",
            embedded_language="javascript",
            reason="JavaScript code detected inside a PowerShell here-string.",
        )

    quoted_bodies = [
        next(group for group in m.groups() if group is not None)
        for m in _QUOTED_STRING_BODY_RE.finditer(text)
    ]
    ps_in_strings = _score_embedded_contents(quoted_bodies, "powershell")
    js_in_strings = _score_embedded_contents(quoted_bodies, "javascript")

    if ps_in_strings > js_in_strings and ps_in_strings >= MIN_DETECTION_SCORE:
        return MixedLayerInfo(
            outer_language="javascript",
            embedded_language="powershell",
            reason="PowerShell syntax detected inside JavaScript string literal(s).",
        )

    if js_in_strings > ps_in_strings and js_in_strings >= MIN_DETECTION_SCORE:
        return MixedLayerInfo(
            outer_language="powershell",
            embedded_language="javascript",
            reason="JavaScript syntax detected inside PowerShell string literal(s).",
        )

    # Fallback: compare earliest signal offset (outer wrapper typically opens first).
    js_positions = [ev.start for ev in evidence if ev.language == "javascript"]
    ps_positions = [ev.start for ev in evidence if ev.language == "powershell"]
    if js_positions and ps_positions and min(js_positions) <= min(ps_positions):
        return MixedLayerInfo(
            outer_language="javascript",
            embedded_language="powershell",
            reason="JavaScript structure appears at the outer scope ahead of PowerShell.",
        )

    return MixedLayerInfo(
        outer_language="powershell",
        embedded_language="javascript",
        reason="PowerShell structure appears at the outer scope ahead of JavaScript.",
    )


def _compute_confidence(
    label: str,
    scores: dict[str, float],
    evidence: list[SignalEvidence],
) -> int:
    """Convert raw language scores into a bounded 0-100 confidence value."""
    js_score = scores.get("javascript", 0.0)
    ps_score = scores.get("powershell", 0.0)

    if label == "unknown":
        if not evidence:
            return 0
        return min(30, int(round(max(js_score, ps_score) * 10)))

    if label == "mixed":
        weaker = min(js_score, ps_score)
        stronger = max(js_score, ps_score)
        strength = min(weaker, 10.0) / 10.0 * 30.0 + min(stronger, 12.0) / 12.0 * 14.0
        return max(55, min(99, int(round(55.0 + strength))))

    top_score = scores.get(label, 0.0)
    other_score = ps_score if label == "javascript" else js_score
    margin_ratio = (top_score - other_score) / max(top_score, 1.0)
    raw_confidence = 50.0 + min(top_score, 12.0) / 12.0 * 35.0 + margin_ratio * 15.0
    return max(50, min(100, int(round(raw_confidence))))


def detect_language(text: str) -> DetectionResult:
    """Statically detect whether text is JavaScript, PowerShell, mixed, or unknown.

    Never executes or evaluates the analyzed text.
    """
    base_scores: dict[str, float] = {"javascript": 0.0, "powershell": 0.0}
    if not text or not text.strip():
        return DetectionResult(
            label="unknown",
            confidence=0,
            scores=base_scores,
            evidence=[],
            mixed_layers=None,
        )

    evidence = evaluate_signals(text)
    scores = dict(base_scores)
    for item in evidence:
        scores[item.language] = round(scores.get(item.language, 0.0) + item.weight, 2)

    js_score = scores.get("javascript", 0.0)
    ps_score = scores.get("powershell", 0.0)

    mixed_layers: MixedLayerInfo | None = None
    if js_score >= MIXED_LANGUAGE_THRESHOLD and ps_score >= MIXED_LANGUAGE_THRESHOLD:
        label = "mixed"
        mixed_layers = _infer_mixed_layers(text, evidence)
    else:
        best_lang, best_score = max(scores.items(), key=lambda pair: pair[1])
        label = best_lang if best_score >= MIN_DETECTION_SCORE else "unknown"

    confidence = _compute_confidence(label, scores, evidence)
    return DetectionResult(
        label=label,
        confidence=confidence,
        scores=scores,
        evidence=evidence,
        mixed_layers=mixed_layers,
    )
