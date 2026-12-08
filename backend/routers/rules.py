from __future__ import annotations

import re
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.models import SensitiveType, User
from backend.schemas import (
    RegexGenerateRequest,
    RegexTestRequest,
    SensitiveTypeCreate,
    SensitiveTypeUpdate,
)
from backend.security import get_current_user, record_audit, require_roles
from backend.seed import COMPLIANCE_TEMPLATE_PRESETS
from dlp_engine.regex_assistant import (
    check_redos_safety,
    evaluate_regex,
    generate_regex_from_samples,
)
from dlp_engine.validators import VALIDATOR_REGISTRY

router = APIRouter(prefix="/api/v1/rules", tags=["敏感规则与合规库"])


def _rule_to_dict(r: SensitiveType) -> dict:
    return {
        "id": r.id,
        "code": r.code,
        "name": r.name,
        "category": r.category,
        "level": r.level,
        "patterns": r.patterns or [],
        "keywords": r.keywords or [],
        "validator": r.validator,
        "context_positive": r.context_positive or [],
        "context_negative": r.context_negative or [],
        "base_confidence": r.base_confidence,
        "mask_keep_head": r.mask_keep_head,
        "mask_keep_tail": r.mask_keep_tail,
        "description": r.description,
        "compliance_refs": r.compliance_refs or [],
        "is_builtin": r.is_builtin,
        "enabled": r.enabled,
        "created_at": r.created_at.isoformat() if r.created_at else None,
    }


@router.get("")
def list_rules(
    category: Optional[str] = None,
    search: Optional[str] = None,
    _user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(SensitiveType)
    if category and category != "ALL":
        q = q.filter(SensitiveType.category == category)
    rows = q.order_by(SensitiveType.is_builtin.desc(), SensitiveType.level.desc(), SensitiveType.id.asc()).all()
    if search:
        kw = search.lower()
        rows = [
            r for r in rows
            if kw in r.code.lower() or kw in r.name.lower() or kw in (r.description or "").lower()
        ]
    return [_rule_to_dict(r) for r in rows]


@router.get("/validators")
def list_validators(_user: User = Depends(get_current_user)):
    return {"validators": list(VALIDATOR_REGISTRY.keys())}


@router.get("/compliance-templates")
def list_compliance_templates(_user: User = Depends(get_current_user)):
    return COMPLIANCE_TEMPLATE_PRESETS


@router.post("")
def create_rule(
    payload: SensitiveTypeCreate,
    user: User = Depends(require_roles("ADMIN", "POLICY_OP")),
    db: Session = Depends(get_db),
):
    code = payload.code.strip().upper().replace(" ", "_")
    if db.query(SensitiveType).filter(SensitiveType.code == code).first():
        raise HTTPException(status_code=400, detail=f"敏感类型编码 {code} 已存在")

    for pat in payload.patterns:
        safe, msg = check_redos_safety(pat)
        if not safe:
            raise HTTPException(status_code=400, detail=f"正则安全校验未通过: {msg}")

    rule = SensitiveType(
        code=code,
        name=payload.name,
        category=payload.category,
        level=payload.level,
        patterns=payload.patterns,
        keywords=payload.keywords,
        validator=payload.validator or None,
        context_positive=payload.context_positive,
        context_negative=payload.context_negative,
        base_confidence=payload.base_confidence,
        mask_keep_head=payload.mask_keep_head,
        mask_keep_tail=payload.mask_keep_tail,
        description=payload.description,
        compliance_refs=payload.compliance_refs,
        is_builtin=False,
        enabled=payload.enabled,
    )
    db.add(rule)
    db.flush()
    record_audit(db, user.username, "CREATE_RULE", "SENSITIVE_TYPE", code, {"name": rule.name})
    db.commit()
    db.refresh(rule)
    return _rule_to_dict(rule)


@router.put("/{rule_id}")
def update_rule(
    rule_id: int,
    payload: SensitiveTypeUpdate,
    user: User = Depends(require_roles("ADMIN", "POLICY_OP")),
    db: Session = Depends(get_db),
):
    rule = db.query(SensitiveType).filter(SensitiveType.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="敏感规则不存在")

    data = payload.model_dump(exclude_unset=True)
    if "patterns" in data and data["patterns"]:
        for pat in data["patterns"]:
            safe, msg = check_redos_safety(pat)
            if not safe:
                raise HTTPException(status_code=400, detail=f"正则安全校验未通过: {msg}")

    for k, v in data.items():
        setattr(rule, k, v)

    record_audit(db, user.username, "UPDATE_RULE", "SENSITIVE_TYPE", rule.code, data)
    db.commit()
    db.refresh(rule)
    return _rule_to_dict(rule)


@router.delete("/{rule_id}")
def delete_rule(
    rule_id: int,
    user: User = Depends(require_roles("ADMIN", "POLICY_OP")),
    db: Session = Depends(get_db),
):
    rule = db.query(SensitiveType).filter(SensitiveType.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="敏感规则不存在")
    if rule.is_builtin:
        raise HTTPException(status_code=400, detail="内置合规模板规则不允许删除，您可以选择停用")
    code = rule.code
    db.delete(rule)
    record_audit(db, user.username, "DELETE_RULE", "SENSITIVE_TYPE", code)
    db.commit()
    return {"deleted": True, "code": code}


@router.post("/regex-generate")
def generate_regex(
    payload: RegexGenerateRequest,
    _user: User = Depends(get_current_user),
):
    try:
        return generate_regex_from_samples(payload.positives, payload.negatives)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/regex-test")
def test_regex(
    payload: RegexTestRequest,
    _user: User = Depends(get_current_user),
):
    safe, msg = check_redos_safety(payload.pattern)
    if not safe:
        return {"redos_safe": False, "safety_message": msg}
    try:
        re.compile(payload.pattern)
        metrics = evaluate_regex(payload.pattern, payload.positives, payload.negatives)
        return {"redos_safe": True, "safety_message": msg, **metrics}
    except re.error as exc:
        raise HTTPException(status_code=400, detail=f"正则语法错误: {exc}")
