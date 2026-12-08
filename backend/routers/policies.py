from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.event_bus import hub
from backend.models import Policy, PolicyRelease, User
from backend.schemas import PolicyCreate, PolicyPublishRequest, PolicyUpdate
from backend.security import get_current_user, record_audit, require_roles
from backend.seed import COMPLIANCE_TEMPLATE_PRESETS
from backend.services.policy_compiler import (
    compile_and_publish_release,
    get_latest_release,
    rollback_to_release,
)

router = APIRouter(prefix="/api/v1/policies", tags=["策略编排与版本发布"])


def _policy_to_dict(p: Policy) -> dict:
    return {
        "id": p.id,
        "name": p.name,
        "description": p.description,
        "compliance_template": p.compliance_template,
        "priority": p.priority,
        "enabled": p.enabled,
        "scope_type": p.scope_type,
        "scope_targets": p.scope_targets or [],
        "channels": p.channels or [],
        "condition_logic": p.condition_logic,
        "conditions": p.conditions or [],
        "action": p.action,
        "exceptions": p.exceptions or {},
        "created_by": p.created_by,
        "created_at": p.created_at.isoformat() if p.created_at else None,
        "updated_at": p.updated_at.isoformat() if p.updated_at else None,
    }


def _release_to_dict(r: PolicyRelease, include_bundle: bool = False) -> dict:
    out = {
        "version": r.version,
        "bundle_sha256": r.bundle_sha256,
        "hmac_signature": r.hmac_signature,
        "policy_count": r.policy_count,
        "rule_count": r.rule_count,
        "changelog": r.changelog,
        "published_by": r.published_by,
        "published_at": r.published_at.isoformat() if r.published_at else None,
    }
    if include_bundle:
        out["compiled_bundle"] = r.compiled_bundle
    return out


@router.get("")
def list_policies(
    _user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    rows = db.query(Policy).order_by(Policy.priority.asc(), Policy.id.asc()).all()
    latest = get_latest_release(db)
    # Check whether policies were updated after latest release
    has_unpublished_changes = False
    if latest and latest.published_at:
        for p in rows:
            if p.updated_at and p.updated_at > latest.published_at:
                has_unpublished_changes = True
                break
    return {
        "latest_version": latest.version if latest else 0,
        "has_unpublished_changes": has_unpublished_changes,
        "items": [_policy_to_dict(p) for p in rows],
    }


@router.post("")
def create_policy(
    payload: PolicyCreate,
    user: User = Depends(require_roles("ADMIN", "POLICY_OP")),
    db: Session = Depends(get_db),
):
    policy = Policy(
        name=payload.name,
        description=payload.description,
        compliance_template=payload.compliance_template,
        priority=payload.priority,
        enabled=payload.enabled,
        scope_type=payload.scope_type.upper(),
        scope_targets=payload.scope_targets,
        channels=[c.upper() for c in payload.channels],
        condition_logic=payload.condition_logic.upper(),
        conditions=[c.model_dump() for c in payload.conditions],
        action=payload.action.upper(),
        exceptions=payload.exceptions,
        created_by=user.username,
    )
    db.add(policy)
    db.flush()
    record_audit(db, user.username, "CREATE_POLICY", "POLICY", str(policy.id), {"name": policy.name})
    db.commit()
    db.refresh(policy)
    return _policy_to_dict(policy)


@router.put("/{policy_id}")
def update_policy(
    policy_id: int,
    payload: PolicyUpdate,
    user: User = Depends(require_roles("ADMIN", "POLICY_OP")),
    db: Session = Depends(get_db),
):
    policy = db.query(Policy).filter(Policy.id == policy_id).first()
    if not policy:
        raise HTTPException(status_code=404, detail="策略不存在")

    data = payload.model_dump(exclude_unset=True)
    if "conditions" in data and data["conditions"] is not None:
        data["conditions"] = [
            c.model_dump() if hasattr(c, "model_dump") else c for c in data["conditions"]
        ]
    if "channels" in data and data["channels"] is not None:
        data["channels"] = [c.upper() for c in data["channels"]]
    if "action" in data and data["action"]:
        data["action"] = data["action"].upper()
    if "scope_type" in data and data["scope_type"]:
        data["scope_type"] = data["scope_type"].upper()
    if "condition_logic" in data and data["condition_logic"]:
        data["condition_logic"] = data["condition_logic"].upper()

    for k, v in data.items():
        setattr(policy, k, v)

    record_audit(db, user.username, "UPDATE_POLICY", "POLICY", str(policy.id), {"name": policy.name})
    db.commit()
    db.refresh(policy)
    return _policy_to_dict(policy)


@router.delete("/{policy_id}")
def delete_policy(
    policy_id: int,
    user: User = Depends(require_roles("ADMIN", "POLICY_OP")),
    db: Session = Depends(get_db),
):
    policy = db.query(Policy).filter(Policy.id == policy_id).first()
    if not policy:
        raise HTTPException(status_code=404, detail="策略不存在")
    name = policy.name
    db.delete(policy)
    record_audit(db, user.username, "DELETE_POLICY", "POLICY", str(policy_id), {"name": name})
    db.commit()
    return {"deleted": True, "id": policy_id}


@router.post("/apply-template/{template_key}")
def apply_compliance_template(
    template_key: str,
    user: User = Depends(require_roles("ADMIN", "POLICY_OP")),
    db: Session = Depends(get_db),
):
    preset = next((t for t in COMPLIANCE_TEMPLATE_PRESETS if t["key"] == template_key.upper()), None)
    if not preset:
        raise HTTPException(status_code=404, detail=f"合规模板 {template_key} 不存在")

    created = []
    for pdata in preset["policies"]:
        existing = db.query(Policy).filter(Policy.name == pdata["name"]).first()
        if existing:
            existing.enabled = True
            created.append(existing)
        else:
            p = Policy(**pdata, created_by=user.username)
            db.add(p)
            db.flush()
            created.append(p)
    record_audit(
        db,
        user.username,
        "APPLY_COMPLIANCE_TEMPLATE",
        "TEMPLATE",
        preset["key"],
        {"count": len(created)},
    )
    db.commit()
    return {"template": preset["key"], "applied_count": len(created)}


@router.post("/publish")
async def publish_policies(
    payload: PolicyPublishRequest,
    user: User = Depends(require_roles("ADMIN", "POLICY_OP")),
    db: Session = Depends(get_db),
):
    release = compile_and_publish_release(
        db,
        published_by=user.username,
        changelog=payload.changelog,
    )
    record_audit(
        db,
        user.username,
        "PUBLISH_POLICY_BUNDLE",
        "POLICY_RELEASE",
        f"v{release.version}",
        {"policy_count": release.policy_count, "sha256": release.bundle_sha256},
    )
    db.commit()

    # Push instantly to all connected endpoint agents via WebSocket Hub
    pushed_count = await hub.push_policy_update(release.version, release.bundle_sha256)
    return {
        "release": _release_to_dict(release),
        "pushed_online_agents": pushed_count,
    }


@router.get("/releases")
def list_releases(
    _user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    releases = db.query(PolicyRelease).order_by(PolicyRelease.version.desc()).limit(30).all()
    return [_release_to_dict(r) for r in releases]


@router.post("/releases/{version}/rollback")
async def rollback_release(
    version: int,
    user: User = Depends(require_roles("ADMIN", "POLICY_OP")),
    db: Session = Depends(get_db),
):
    try:
        release = rollback_to_release(db, target_version=version, published_by=user.username)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    record_audit(
        db,
        user.username,
        "ROLLBACK_POLICY_BUNDLE",
        "POLICY_RELEASE",
        f"v{release.version}",
        {"rolled_back_to": version},
    )
    db.commit()
    pushed_count = await hub.push_policy_update(release.version, release.bundle_sha256)
    return {
        "release": _release_to_dict(release),
        "pushed_online_agents": pushed_count,
    }
