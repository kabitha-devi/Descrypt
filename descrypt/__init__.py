"""DeScrypt — Static analysis for detecting and unpacking obfuscated JS and PowerShell."""

from descrypt.detect import detect_language
from descrypt.fingerprint import compute_fingerprint
from descrypt.models import (
    DetectionResult,
    FingerprintResult,
    MixedLayerInfo,
    SignalEvidence,
)
from descrypt.signals import get_registered_signals, register_signal

__all__ = [
    "DetectionResult",
    "FingerprintResult",
    "MixedLayerInfo",
    "SignalEvidence",
    "compute_fingerprint",
    "detect_language",
    "get_registered_signals",
    "register_signal",
]
