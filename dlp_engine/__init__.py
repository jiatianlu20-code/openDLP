"""Upgraded DLP Detection & Policy Evaluation Engine v2.

Designed for Python 3.12+ with zero heavy ML runtime dependencies so the exact
same engine runs both inside the modular-monolith server and offline inside
lightweight endpoint agents (<50ms detection latency).
"""

from dlp_engine.models import (
    DetectionMatch,
    DetectionResult,
    PolicyEvalResult,
    SensitiveRuleSpec,
)
from dlp_engine.detector import DLPDetector
from dlp_engine.policy_evaluator import PolicyEvaluator
from dlp_engine.extractor import extract_text_from_bytes, extract_text_from_file
from dlp_engine.builtin_rules import get_builtin_rules

__all__ = [
    "DetectionMatch",
    "DetectionResult",
    "PolicyEvalResult",
    "SensitiveRuleSpec",
    "DLPDetector",
    "PolicyEvaluator",
    "extract_text_from_bytes",
    "extract_text_from_file",
    "get_builtin_rules",
]
