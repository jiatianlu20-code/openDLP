"""Shared PolicyBundle evaluator used identically by Control Plane & Endpoint Agents."""

from __future__ import annotations

import fnmatch
import re
from typing import Any, Dict, List, Optional

from dlp_engine.detector import DLPDetector, LEVEL_ORDER
from dlp_engine.models import DetectionResult, PolicyEvalResult

ACTION_PRIORITY = {
    "ALLOW": 0,
    "AUDIT": 1,
    "WARN": 2,
    "MASK": 3,
    "BLOCK": 4,
    "QUARANTINE": 5,
}

ACTION_TO_SEVERITY = {
    "ALLOW": "LOW",
    "AUDIT": "LOW",
    "WARN": "MEDIUM",
    "MASK": "HIGH",
    "BLOCK": "CRITICAL",
    "QUARANTINE": "CRITICAL",
}


class PolicyEvaluator:
    """Compiles a signed PolicyBundle dict in memory and evaluates endpoint events."""

    def __init__(self, bundle: Dict[str, Any]) -> None:
        self.bundle = bundle
        self.version: int = int(bundle.get("version", 0))
        self.rules_map: Dict[str, Dict[str, Any]] = {
            r["code"]: r for r in bundle.get("sensitive_types", []) if r.get("enabled", True)
        }
        self.detector = DLPDetector.from_rule_dicts(list(self.rules_map.values()))
        # Sort policies by priority ascending (smaller number = higher priority)
        self.policies: List[Dict[str, Any]] = sorted(
            [p for p in bundle.get("policies", []) if p.get("enabled", True)],
            key=lambda p: (int(p.get("priority", 100)), int(p.get("id", 0))),
        )

    def _is_exempt(
        self,
        policy: Dict[str, Any],
        *,
        process_name: str = "",
        file_path: str = "",
        text: str = "",
    ) -> bool:
        exceptions = policy.get("exceptions") or {}
        trusted_procs = [p.lower() for p in exceptions.get("trusted_processes", []) if p]
        if process_name and process_name.lower() in trusted_procs:
            return True

        trusted_paths = [p for p in exceptions.get("trusted_paths", []) if p]
        if file_path:
            for pattern in trusted_paths:
                if fnmatch.fnmatch(file_path, pattern) or pattern in file_path:
                    return True

        ignore_keywords = [k for k in exceptions.get("ignore_keywords", []) if k]
        if text and any(kw in text for kw in ignore_keywords):
            return True

        ignore_regexes = [r for r in exceptions.get("ignore_regexes", []) if r]
        for rx in ignore_regexes:
            try:
                if re.search(rx, text):
                    return True
            except re.error:
                continue
        return False

    def _evaluate_policy(
        self,
        policy: Dict[str, Any],
        detection: DetectionResult,
    ) -> Optional[List[Dict[str, Any]]]:
        conditions = policy.get("conditions") or []
        if not conditions:
            return None

        logic = str(policy.get("condition_logic", "OR")).upper()
        matched_items: List[Dict[str, Any]] = []
        all_passed = True

        for cond in conditions:
            code = cond.get("entity_code")
            min_count = int(cond.get("min_count", 1))
            min_conf = float(cond.get("min_confidence", 0.5))

            qualifying = [
                m for m in detection.matches
                if m.entity_code == code and m.confidence >= min_conf
            ]
            unique_vals = {m.raw_value for m in qualifying}
            count = len(unique_vals)
            if count >= min_count:
                matched_items.append(
                    {
                        "entity_code": code,
                        "entity_name": qualifying[0].entity_name,
                        "level": qualifying[0].level,
                        "count": count,
                        "total_occurrences": len(qualifying),
                        "samples": [m.masked_value for m in qualifying[:5]],
                    }
                )
            else:
                all_passed = False

        if logic == "AND":
            return matched_items if (all_passed and matched_items) else None
        return matched_items if matched_items else None

    def evaluate(
        self,
        text: str,
        channel: str = "CLIPBOARD",
        *,
        process_name: str = "",
        file_path: str = "",
    ) -> PolicyEvalResult:
        """Detect sensitive entities and match against all active policies for channel."""
        detection = self.detector.detect(text)
        channel_upper = channel.upper()

        best_hit: Optional[PolicyEvalResult] = None

        for policy in self.policies:
            channels = [c.upper() for c in (policy.get("channels") or [])]
            if channels and "ALL" not in channels and channel_upper not in channels:
                continue
            if self._is_exempt(policy, process_name=process_name, file_path=file_path, text=text):
                continue

            matched_rules = self._evaluate_policy(policy, detection)
            if not matched_rules:
                continue

            action = str(policy.get("action", "AUDIT")).upper()
            severity = self._compute_severity(action, matched_rules)

            # Collect top masked context snippets for forensic evidence
            matched_codes = {r["entity_code"] for r in matched_rules}
            snippets = [
                f"[{m.entity_name}] {m.context_snippet}"
                for m in detection.matches
                if m.entity_code in matched_codes
            ][:5]
            evidence = " | ".join(snippets)

            summary_parts = [f"{r['entity_name']}x{r['count']}" for r in matched_rules]
            reason = f"命中策略「{policy['name']}」（通道: {channel_upper}，检出: {', '.join(summary_parts)}），执行动作: {action}"

            candidate = PolicyEvalResult(
                matched=True,
                action=action,
                severity=severity,
                policy_id=policy.get("id"),
                policy_name=policy.get("name"),
                policy_version=self.version,
                compliance_template=policy.get("compliance_template"),
                matched_rules=matched_rules,
                masked_evidence=evidence,
                masked_content=detection.masked_text if action == "MASK" else None,
                reason=reason,
                detection=detection,
            )

            if best_hit is None:
                best_hit = candidate
            else:
                # Choose stricter action if same or higher priority conflict
                if ACTION_PRIORITY.get(candidate.action, 0) > ACTION_PRIORITY.get(best_hit.action, 0):
                    best_hit = candidate

        if best_hit is not None:
            return best_hit

        return PolicyEvalResult(
            matched=False,
            action="ALLOW",
            severity="LOW",
            policy_version=self.version,
            reason="未命中生效中的拦截策略，操作放行",
            detection=detection,
        )

    @staticmethod
    def _compute_severity(action: str, matched_rules: List[Dict[str, Any]]) -> str:
        max_lvl = max((LEVEL_ORDER.get(r.get("level", "L1"), 1) for r in matched_rules), default=1)
        if action in ("BLOCK", "QUARANTINE") and max_lvl >= 4:
            return "CRITICAL"
        if action in ("BLOCK", "QUARANTINE", "MASK") or max_lvl >= 3:
            return "HIGH"
        if action == "WARN" or max_lvl >= 2:
            return "MEDIUM"
        return ACTION_TO_SEVERITY.get(action, "LOW")
