from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class SensitiveRuleSpec:
    """Declarative specification for a single sensitive entity type."""

    code: str
    name: str
    category: str  # PIPL | FINANCE | SECRET | DEV | CUSTOM
    level: str  # L1 | L2 | L3 | L4
    patterns: List[str] = field(default_factory=list)
    keywords: List[str] = field(default_factory=list)
    validator: Optional[str] = None
    context_positive: List[str] = field(default_factory=list)
    context_negative: List[str] = field(default_factory=list)
    base_confidence: float = 0.85
    mask_keep_head: int = 3
    mask_keep_tail: int = 4
    description: str = ""
    compliance_refs: List[str] = field(default_factory=list)
    is_builtin: bool = True
    enabled: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "code": self.code,
            "name": self.name,
            "category": self.category,
            "level": self.level,
            "patterns": self.patterns,
            "keywords": self.keywords,
            "validator": self.validator,
            "context_positive": self.context_positive,
            "context_negative": self.context_negative,
            "base_confidence": self.base_confidence,
            "mask_keep_head": self.mask_keep_head,
            "mask_keep_tail": self.mask_keep_tail,
            "description": self.description,
            "compliance_refs": self.compliance_refs,
            "is_builtin": self.is_builtin,
            "enabled": self.enabled,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SensitiveRuleSpec":
        return cls(
            code=data["code"],
            name=data.get("name", data["code"]),
            category=data.get("category", "CUSTOM"),
            level=data.get("level", "L2"),
            patterns=list(data.get("patterns") or []),
            keywords=list(data.get("keywords") or []),
            validator=data.get("validator"),
            context_positive=list(data.get("context_positive") or []),
            context_negative=list(data.get("context_negative") or []),
            base_confidence=float(data.get("base_confidence", 0.85)),
            mask_keep_head=int(data.get("mask_keep_head", 3)),
            mask_keep_tail=int(data.get("mask_keep_tail", 4)),
            description=data.get("description", ""),
            compliance_refs=list(data.get("compliance_refs") or []),
            is_builtin=bool(data.get("is_builtin", False)),
            enabled=bool(data.get("enabled", True)),
        )


@dataclass
class DetectionMatch:
    """Single span-level sensitive entity hit inside unstructured text."""

    entity_code: str
    entity_name: str
    category: str
    level: str
    start: int
    end: int
    raw_value: str
    masked_value: str
    confidence: float
    validator_passed: bool
    context_snippet: str = ""

    def to_safe_dict(self) -> Dict[str, Any]:
        """Serialize without exposing raw sensitive plaintext."""
        return {
            "entity_code": self.entity_code,
            "entity_name": self.entity_name,
            "category": self.category,
            "level": self.level,
            "start": self.start,
            "end": self.end,
            "masked_value": self.masked_value,
            "confidence": round(self.confidence, 3),
            "validator_passed": self.validator_passed,
            "context_snippet": self.context_snippet,
        }


@dataclass
class DetectionResult:
    """Full detection output for a piece of text or extracted document."""

    matches: List[DetectionMatch]
    entity_counts: Dict[str, int]
    unique_entity_counts: Dict[str, int]
    highest_level: str
    masked_text: str
    elapsed_ms: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_matches": len(self.matches),
            "entity_counts": self.entity_counts,
            "unique_entity_counts": self.unique_entity_counts,
            "highest_level": self.highest_level,
            "masked_text": self.masked_text,
            "elapsed_ms": round(self.elapsed_ms, 2),
            "matches": [m.to_safe_dict() for m in self.matches],
        }


@dataclass
class PolicyEvalResult:
    """Outcome of evaluating a DetectionResult against a compiled PolicyBundle."""

    matched: bool
    action: str  # ALLOW | AUDIT | WARN | MASK | BLOCK | QUARANTINE
    severity: str  # LOW | MEDIUM | HIGH | CRITICAL
    policy_id: Optional[int] = None
    policy_name: Optional[str] = None
    policy_version: int = 0
    compliance_template: Optional[str] = None
    matched_rules: List[Dict[str, Any]] = field(default_factory=list)
    masked_evidence: str = ""
    masked_content: Optional[str] = None
    reason: str = ""
    detection: Optional[DetectionResult] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "matched": self.matched,
            "action": self.action,
            "severity": self.severity,
            "policy_id": self.policy_id,
            "policy_name": self.policy_name,
            "policy_version": self.policy_version,
            "compliance_template": self.compliance_template,
            "matched_rules": self.matched_rules,
            "masked_evidence": self.masked_evidence,
            "masked_content": self.masked_content,
            "reason": self.reason,
            "detection": self.detection.to_dict() if self.detection else None,
        }
