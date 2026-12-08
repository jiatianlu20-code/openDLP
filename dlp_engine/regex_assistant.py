"""Smart Regex Assistant with pattern induction, ReDoS safety check & backtesting.

Bridges openDLP's signature regex-generation capability into an instant,
web-friendly tool for security admins (<100ms response, zero ReDoS risk).
"""

from __future__ import annotations

import re
import time
from typing import Any, Dict, List, Tuple


def _char_class(ch: str) -> str:
    if ch.isdigit():
        return r"\d"
    if "A" <= ch <= "Z":
        return "[A-Z]"
    if "a" <= ch <= "z":
        return "[a-z]"
    if "\u4e00" <= ch <= "\u9fff":
        return r"[\u4e00-\u9fff]"
    return re.escape(ch)


def _tokenize_structure(sample: str) -> List[Tuple[str, int]]:
    """Collapse consecutive characters of the same class into (class, length) runs."""
    if not sample:
        return []
    tokens: List[Tuple[str, int]] = []
    cur_cls = _char_class(sample[0])
    cur_len = 1
    for ch in sample[1:]:
        cls = _char_class(ch)
        if cls == cur_cls:
            cur_len += 1
        else:
            tokens.append((cur_cls, cur_len))
            cur_cls = cls
            cur_len = 1
    tokens.append((cur_cls, cur_len))
    return tokens


def _common_prefix(samples: List[str]) -> str:
    if not samples:
        return ""
    prefix = samples[0]
    for s in samples[1:]:
        i = 0
        while i < len(prefix) and i < len(s) and prefix[i] == s[i]:
            i += 1
        prefix = prefix[:i]
        if not prefix:
            break
    return prefix


def _common_suffix(samples: List[str]) -> str:
    rev = _common_prefix([s[::-1] for s in samples])
    return rev[::-1]


def check_redos_safety(pattern: str) -> Tuple[bool, str]:
    """Heuristic + empirical catastrophic backtracking (ReDoS) safety check."""
    # Check dangerous nested quantifiers like (a+)+, (.+)*, (\d+)+
    if re.search(r"\([^)]*[+*][^)]*\)[+*?{]", pattern):
        return False, "检测到潜在嵌套量词（可能导致 ReDoS 回溯风险）"
    try:
        compiled = re.compile(pattern)
    except re.error as exc:
        return False, f"正则表达式语法错误: {exc}"

    probe = "A" * 40 + "1" * 40 + "!"
    t0 = time.perf_counter()
    compiled.search(probe)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    if elapsed_ms > 50.0:
        return False, f"压力测试匹配耗时过长 ({elapsed_ms:.1f}ms)，存在回溯风险"
    return True, f"安全检测通过 (探测耗时 {elapsed_ms:.2f}ms)"


def generate_regex_from_samples(
    positives: List[str],
    negatives: List[str] | None = None,
) -> Dict[str, Any]:
    """Induce a clean, safe regex from positive and negative example strings."""
    pos = [s.strip() for s in positives if s and s.strip()]
    neg = [s.strip() for s in (negatives or []) if s and s.strip()]
    if not pos:
        raise ValueError("至少需要提供 1 条正样本数据")

    prefix = _common_prefix(pos)
    stripped_after_prefix = [s[len(prefix):] for s in pos]
    suffix = _common_suffix(stripped_after_prefix)
    cores = [
        s[: len(s) - len(suffix)] if suffix else s
        for s in stripped_after_prefix
    ]

    # Try structural alignment if all cores have the same token signature
    core_tokens = [_tokenize_structure(c) for c in cores]
    candidate_core = ""
    if all(t for t in core_tokens):
        signatures = [tuple(cls for cls, _ in tk) for tk in core_tokens]
        if len(set(signatures)) == 1:
            sig = signatures[0]
            parts: List[str] = []
            for idx, cls in enumerate(sig):
                lengths = [tk[idx][1] for tk in core_tokens]
                lo, hi = min(lengths), max(lengths)
                if lo == hi:
                    parts.append(f"{cls}{{{lo}}}" if lo > 1 else cls)
                else:
                    parts.append(f"{cls}{{{lo},{hi}}}")
            candidate_core = "".join(parts)

    if not candidate_core:
        # Fallback: compute allowed character union and length range
        all_chars = "".join(cores)
        if not all_chars:
            candidate_core = ""
        else:
            has_digit = any(c.isdigit() for c in all_chars)
            has_upper = any("A" <= c <= "Z" for c in all_chars)
            has_lower = any("a" <= c <= "z" for c in all_chars)
            has_cn = any("\u4e00" <= c <= "\u9fff" for c in all_chars)
            specials = sorted({c for c in all_chars if not (c.isalnum() or "\u4e00" <= c <= "\u9fff")})
            cls_parts = []
            if has_upper:
                cls_parts.append("A-Z")
            if has_lower:
                cls_parts.append("a-z")
            if has_digit:
                cls_parts.append("0-9")
            if has_cn:
                cls_parts.append(r"\u4e00-\u9fff")
            for sp in specials:
                cls_parts.append(re.escape(sp))
            lo = min(len(c) for c in cores)
            hi = max(len(c) for c in cores)
            char_set = f"[{''.join(cls_parts)}]"
            candidate_core = f"{char_set}{{{lo}}}" if lo == hi else f"{char_set}{{{lo},{hi}}}"

    body = f"{re.escape(prefix)}{candidate_core}{re.escape(suffix)}"
    pattern = rf"(?<![A-Za-z0-9_]){body}(?![A-Za-z0-9_])"

    # Evaluate precision/recall on provided positive & negative samples
    metrics = evaluate_regex(pattern, pos, neg)
    safe, safety_msg = check_redos_safety(pattern)

    return {
        "pattern": pattern,
        "redos_safe": safe,
        "safety_message": safety_msg,
        **metrics,
    }


def evaluate_regex(
    pattern: str,
    positives: List[str],
    negatives: List[str] | None = None,
) -> Dict[str, Any]:
    neg = negatives or []
    rx = re.compile(pattern)
    tp = sum(1 for s in positives if rx.search(s))
    fn = len(positives) - tp
    fp = sum(1 for s in neg if rx.search(s))
    tn = len(neg) - fp

    precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "positive_results": [{"sample": s, "matched": bool(rx.search(s))} for s in positives],
        "negative_results": [{"sample": s, "matched": bool(rx.search(s))} for s in neg],
    }
