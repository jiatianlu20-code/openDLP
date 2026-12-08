"""High-speed span-level multi-entity DLP detector with masking & context scoring."""

from __future__ import annotations

import re
import time
from collections import Counter, defaultdict
from typing import Dict, List, Optional, Sequence, Tuple

from dlp_engine.builtin_rules import get_builtin_rules
from dlp_engine.models import DetectionMatch, DetectionResult, SensitiveRuleSpec
from dlp_engine.validators import run_validator

LEVEL_ORDER = {"L0": 0, "L1": 1, "L2": 2, "L3": 3, "L4": 4}


def mask_value(value: str, keep_head: int = 3, keep_tail: int = 4) -> str:
    """Safely mask a sensitive value while keeping minimal recognizable prefix/suffix."""
    length = len(value)
    if length <= 2:
        return "*" * length
    if length <= keep_head + keep_tail:
        head = max(1, length // 4)
        tail = max(1, length // 4)
        return value[:head] + ("*" * max(2, length - head - tail)) + value[length - tail:]
    masked_len = min(8, max(3, length - keep_head - keep_tail))
    tail_part = value[length - keep_tail:] if keep_tail > 0 else ""
    return value[:keep_head] + ("*" * masked_len) + tail_part


class _CompiledRule:
    def __init__(self, spec: SensitiveRuleSpec) -> None:
        self.spec = spec
        self.regexes: List[re.Pattern[str]] = []
        for pattern in spec.patterns:
            try:
                self.regexes.append(re.compile(pattern))
            except re.error:
                continue
        self.keyword_regex: Optional[re.Pattern[str]] = None
        if spec.keywords:
            escaped = [re.escape(k) for k in spec.keywords if k.strip()]
            if escaped:
                self.keyword_regex = re.compile("|".join(escaped), re.IGNORECASE)
        self.pos_kw = [k.lower() for k in spec.context_positive if k.strip()]
        self.neg_kw = [k.lower() for k in spec.context_negative if k.strip()]


class DLPDetector:
    """Thread-safe, compiled multi-entity sensitive data detector."""

    def __init__(self, rules: Optional[Sequence[SensitiveRuleSpec]] = None) -> None:
        rule_list = list(rules) if rules is not None else get_builtin_rules()
        self.rules: List[SensitiveRuleSpec] = [r for r in rule_list if r.enabled]
        self._compiled: List[_CompiledRule] = [_CompiledRule(r) for r in self.rules]

    @classmethod
    def from_rule_dicts(cls, rule_dicts: Sequence[Dict]) -> "DLPDetector":
        specs = [SensitiveRuleSpec.from_dict(d) for d in rule_dicts]
        return cls(rules=specs)

    def _score_context(
        self,
        text_lower: str,
        start: int,
        end: int,
        compiled: _CompiledRule,
    ) -> float:
        score = compiled.spec.base_confidence
        window_start = max(0, start - 32)
        window_end = min(len(text_lower), end + 32)
        window = text_lower[window_start:window_end]

        if any(kw in window for kw in compiled.pos_kw):
            score = min(0.99, score + 0.12)
        if any(kw in window for kw in compiled.neg_kw):
            score = max(0.25, score - 0.30)
        return score

    def _build_snippet(self, text: str, start: int, end: int, masked: str) -> str:
        s = max(0, start - 24)
        e = min(len(text), end + 24)
        prefix = ("..." if s > 0 else "") + text[s:start]
        suffix = text[end:e] + ("..." if e < len(text) else "")
        snippet = f"{prefix}[{masked}]{suffix}"
        return snippet.replace("\r", " ").replace("\n", " ")

    def detect(
        self,
        text: str,
        target_codes: Optional[Sequence[str]] = None,
        min_confidence: float = 0.5,
    ) -> DetectionResult:
        t0 = time.perf_counter()
        if not text:
            return DetectionResult(
                matches=[],
                entity_counts={},
                unique_entity_counts={},
                highest_level="L0",
                masked_text="",
                elapsed_ms=0.0,
            )

        allowed = set(target_codes) if target_codes else None
        text_lower = text.lower()
        raw_hits: List[DetectionMatch] = []

        for compiled in self._compiled:
            spec = compiled.spec
            if allowed is not None and spec.code not in allowed:
                continue

            # 1. Regex patterns
            for rx in compiled.regexes:
                for m in rx.finditer(text):
                    # If pattern has a capturing group and is a prefix-anchored rule like POSTCODE
                    if m.lastindex and spec.code == "POSTCODE":
                        val = m.group(1)
                        span_start, span_end = m.start(1), m.end(1)
                    else:
                        val = m.group(0)
                        span_start, span_end = m.start(), m.end()

                    if not val.strip():
                        continue
                    valid = run_validator(spec.validator, val)
                    if spec.validator and not valid:
                        continue
                    conf = self._score_context(text_lower, span_start, span_end, compiled)
                    if conf < min_confidence:
                        continue
                    masked = mask_value(val, spec.mask_keep_head, spec.mask_keep_tail)
                    raw_hits.append(
                        DetectionMatch(
                            entity_code=spec.code,
                            entity_name=spec.name,
                            category=spec.category,
                            level=spec.level,
                            start=span_start,
                            end=span_end,
                            raw_value=val,
                            masked_value=masked,
                            confidence=conf,
                            validator_passed=valid,
                            context_snippet=self._build_snippet(text, span_start, span_end, masked),
                        )
                    )

            # 2. Keyword matching
            if compiled.keyword_regex is not None:
                for m in compiled.keyword_regex.finditer(text):
                    val = m.group(0)
                    span_start, span_end = m.start(), m.end()
                    conf = self._score_context(text_lower, span_start, span_end, compiled)
                    if conf < min_confidence:
                        continue
                    masked = mask_value(val, spec.mask_keep_head, spec.mask_keep_tail)
                    raw_hits.append(
                        DetectionMatch(
                            entity_code=spec.code,
                            entity_name=spec.name,
                            category=spec.category,
                            level=spec.level,
                            start=span_start,
                            end=span_end,
                            raw_value=val,
                            masked_value=masked,
                            confidence=conf,
                            validator_passed=True,
                            context_snippet=self._build_snippet(text, span_start, span_end, masked),
                        )
                    )

        # Resolve overlapping spans: prefer higher sensitivity level, then higher confidence, then longer match
        raw_hits.sort(
            key=lambda h: (
                -LEVEL_ORDER.get(h.level, 0),
                -h.confidence,
                -(h.end - h.start),
                h.start,
            )
        )
        selected: List[DetectionMatch] = []
        occupied: List[Tuple[int, int]] = []
        for hit in raw_hits:
            if any(not (hit.end <= o_start or hit.start >= o_end) for o_start, o_end in occupied):
                continue
            selected.append(hit)
            occupied.append((hit.start, hit.end))

        selected.sort(key=lambda h: h.start)

        # Build masked full text safely and record mapped spans so adjacent entities never leak in snippets
        parts: List[str] = []
        mapped_spans: List[Tuple[int, int]] = []
        cursor = 0
        masked_len = 0
        for hit in selected:
            gap = text[cursor:hit.start]
            parts.append(gap)
            masked_len += len(gap)
            m_start = masked_len
            parts.append(hit.masked_value)
            masked_len += len(hit.masked_value)
            m_end = masked_len
            mapped_spans.append((m_start, m_end))
            cursor = hit.end
        parts.append(text[cursor:])
        masked_text = "".join(parts)

        for hit, (m_start, m_end) in zip(selected, mapped_spans):
            hit.context_snippet = self._build_snippet(masked_text, m_start, m_end, hit.masked_value)

        counts: Counter[str] = Counter()
        uniques: Dict[str, set] = defaultdict(set)
        highest_level = "L0"
        for hit in selected:
            counts[hit.entity_code] += 1
            uniques[hit.entity_code].add(hit.raw_value)
            if LEVEL_ORDER.get(hit.level, 0) > LEVEL_ORDER.get(highest_level, 0):
                highest_level = hit.level

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return DetectionResult(
            matches=selected,
            entity_counts=dict(counts),
            unique_entity_counts={k: len(v) for k, v in uniques.items()},
            highest_level=highest_level,
            masked_text=masked_text,
            elapsed_ms=elapsed_ms,
        )
