"""Policy Bundle compiler, versioner, signer, and per-agent scoping service."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from backend.models import Agent, Policy, PolicyRelease, SensitiveType
from backend.security import compute_bundle_digest_and_signature


def _serialize_sensitive_type(st: SensitiveType) -> Dict[str, Any]:
    return {
        "code": st.code,
        "name": st.name,
        "category": st.category,
        "level": st.level,
        "patterns": list(st.patterns or []),
        "keywords": list(st.keywords or []),
        "validator": st.validator,
        "context_positive": list(st.context_positive or []),
        "context_negative": list(st.context_negative or []),
        "base_confidence": float(st.base_confidence),
        "mask_keep_head": int(st.mask_keep_head),
        "mask_keep_tail": int(st.mask_keep_tail),
        "description": st.description,
        "compliance_refs": list(st.compliance_refs or []),
        "is_builtin": bool(st.is_builtin),
        "enabled": bool(st.enabled),
    }


def _serialize_policy(p: Policy) -> Dict[str, Any]:
    return {
        "id": p.id,
        "name": p.name,
        "description": p.description,
        "compliance_template": p.compliance_template,
        "priority": p.priority,
        "enabled": bool(p.enabled),
        "scope_type": p.scope_type,
        "scope_targets": list(p.scope_targets or []),
        "channels": list(p.channels or []),
        "condition_logic": p.condition_logic,
        "conditions": list(p.conditions or []),
        "action": p.action,
        "exceptions": dict(p.exceptions or {}),
    }


def compile_and_publish_release(
    db: Session,
    published_by: str,
    changelog: str = "发布最新策略包",
) -> PolicyRelease:
    """Compile all enabled policies and sensitive types into an immutable signed release."""
    policies = (
        db.query(Policy)
        .filter(Policy.enabled.is_(True))
        .order_by(Policy.priority.asc(), Policy.id.asc())
        .all()
    )
    rules = (
        db.query(SensitiveType)
        .filter(SensitiveType.enabled.is_(True))
        .order_by(SensitiveType.id.asc())
        .all()
    )

    last_release = db.query(PolicyRelease).order_by(PolicyRelease.version.desc()).first()
    next_version = (last_release.version + 1) if last_release else 1

    bundle_payload = {
        "version": next_version,
        "policies": [_serialize_policy(p) for p in policies],
        "sensitive_types": [_serialize_sensitive_type(r) for r in rules],
    }
    sha256, hmac_sig = compute_bundle_digest_and_signature(bundle_payload)

    release = PolicyRelease(
        version=next_version,
        bundle_sha256=sha256,
        hmac_signature=hmac_sig,
        compiled_bundle=bundle_payload,
        policy_count=len(policies),
        rule_count=len(rules),
        changelog=changelog,
        published_by=published_by,
    )
    db.add(release)
    db.flush()

    # Mark all existing agents as expecting this target version
    agents = db.query(Agent).all()
    for ag in agents:
        ag.target_policy_version = release.version
        if ag.current_policy_version < release.version:
            ag.sync_status = "PENDING"

    db.commit()
    db.refresh(release)
    return release


def get_latest_release(db: Session) -> Optional[PolicyRelease]:
    return db.query(PolicyRelease).order_by(PolicyRelease.version.desc()).first()


def build_scoped_signed_bundle_for_agent(
    release: PolicyRelease,
    agent: Agent,
) -> Dict[str, Any]:
    """Filter release policies according to the agent's group/id scope and sign payload."""
    full_bundle = release.compiled_bundle or {}
    scoped_policies: List[Dict[str, Any]] = []
    for p in full_bundle.get("policies", []):
        scope_type = str(p.get("scope_type", "ALL")).upper()
        targets = p.get("scope_targets") or []
        if scope_type == "ALL":
            scoped_policies.append(p)
        elif scope_type == "GROUP" and agent.group_id is not None:
            if agent.group_id in targets or str(agent.group_id) in [str(t) for t in targets]:
                scoped_policies.append(p)
        elif scope_type == "AGENT":
            if agent.id in targets or agent.hostname in targets:
                scoped_policies.append(p)

    scoped_payload = {
        "version": release.version,
        "agent_id": agent.id,
        "policies": scoped_policies,
        "sensitive_types": full_bundle.get("sensitive_types", []),
    }
    sha256, hmac_sig = compute_bundle_digest_and_signature(scoped_payload)
    return {
        "version": release.version,
        "sha256": sha256,
        "hmac_signature": hmac_sig,
        "published_at": release.published_at.isoformat() if release.published_at else None,
        "bundle": scoped_payload,
    }


def rollback_to_release(
    db: Session,
    target_version: int,
    published_by: str,
) -> PolicyRelease:
    """Create a new monotonically increasing release carrying a historical bundle snapshot."""
    historical = db.query(PolicyRelease).filter(PolicyRelease.version == target_version).first()
    if not historical:
        raise ValueError(f"历史策略版本 v{target_version} 不存在")

    last_release = db.query(PolicyRelease).order_by(PolicyRelease.version.desc()).first()
    next_version = (last_release.version + 1) if last_release else 1

    restored_bundle = dict(historical.compiled_bundle or {})
    restored_bundle["version"] = next_version
    sha256, hmac_sig = compute_bundle_digest_and_signature(restored_bundle)

    release = PolicyRelease(
        version=next_version,
        bundle_sha256=sha256,
        hmac_signature=hmac_sig,
        compiled_bundle=restored_bundle,
        policy_count=len(restored_bundle.get("policies", [])),
        rule_count=len(restored_bundle.get("sensitive_types", [])),
        changelog=f"回滚至历史版本 v{target_version}（原说明：{historical.changelog}）",
        published_by=published_by,
    )
    db.add(release)
    db.flush()

    for ag in db.query(Agent).all():
        ag.target_policy_version = release.version
        ag.sync_status = "PENDING"

    db.commit()
    db.refresh(release)
    return release
