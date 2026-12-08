from __future__ import annotations

import hmac
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, WebSocket, WebSocketDisconnect
from sqlalchemy.orm import Session

from backend.config import settings
from backend.database import SessionLocal, get_db
from backend.event_bus import hub
from backend.models import Agent, AgentGroup, EnrollmentToken, PolicyRelease, User
from backend.schemas import (
    AgentGroupAssignRequest,
    AgentGroupCreate,
    AgentHeartbeatRequest,
    AgentRegisterRequest,
    EnrollmentTokenCreate,
)
from backend.security import (
    authenticate_agent,
    generate_secure_token,
    get_current_user,
    hash_token,
    record_audit,
    require_roles,
)
from backend.services.policy_compiler import (
    build_scoped_signed_bundle_for_agent,
    get_latest_release,
)

router = APIRouter(tags=["终端接入与策略下发"])


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _agent_to_dict(ag: Agent, latest_version: int) -> dict:
    now = _utcnow()
    ws_connected = ag.id in hub.connected_agent_ids()
    online_cutoff = now - timedelta(seconds=settings.AGENT_OFFLINE_SECONDS)
    is_online = ws_connected or (ag.last_heartbeat_at is not None and ag.last_heartbeat_at >= online_cutoff)
    computed_status = "ONLINE" if is_online else "OFFLINE"

    if ag.sync_status == "ERROR":
        sync_status = "ERROR"
    elif latest_version == 0 or ag.current_policy_version >= latest_version:
        sync_status = "SYNCED"
    elif is_online:
        sync_status = "PENDING"
    else:
        sync_status = "OUTDATED"

    return {
        "id": ag.id,
        "hostname": ag.hostname,
        "os_type": ag.os_type,
        "os_version": ag.os_version,
        "ip_address": ag.ip_address,
        "agent_version": ag.agent_version,
        "user_account": ag.user_account,
        "group_id": ag.group_id,
        "group_name": ag.group.name if ag.group else "未分组",
        "department": ag.group.department if ag.group else "未分组",
        "status": computed_status,
        "ws_connected": ws_connected,
        "current_policy_version": ag.current_policy_version,
        "target_policy_version": latest_version,
        "sync_status": sync_status,
        "sync_error": ag.sync_error,
        "channels_status": ag.channels_status or {},
        "metrics": ag.metrics or {},
        "last_heartbeat_at": ag.last_heartbeat_at.isoformat() if ag.last_heartbeat_at else None,
        "registered_at": ag.registered_at.isoformat() if ag.registered_at else None,
    }


# ---------------- Agent Groups ----------------
@router.get("/api/v1/agents/groups")
def list_groups(_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    groups = db.query(AgentGroup).order_by(AgentGroup.id.asc()).all()
    return [
        {
            "id": g.id,
            "name": g.name,
            "department": g.department,
            "description": g.description,
            "agent_count": len(g.agents),
            "created_at": g.created_at.isoformat() if g.created_at else None,
        }
        for g in groups
    ]


@router.post("/api/v1/agents/groups")
def create_group(
    payload: AgentGroupCreate,
    user: User = Depends(require_roles("ADMIN", "POLICY_OP")),
    db: Session = Depends(get_db),
):
    if db.query(AgentGroup).filter(AgentGroup.name == payload.name).first():
        raise HTTPException(status_code=400, detail="终端分组名称已存在")
    grp = AgentGroup(name=payload.name, department=payload.department, description=payload.description)
    db.add(grp)
    db.flush()
    record_audit(db, user.username, "CREATE_AGENT_GROUP", "AGENT_GROUP", str(grp.id), {"name": grp.name})
    db.commit()
    db.refresh(grp)
    return {"id": grp.id, "name": grp.name, "department": grp.department, "description": grp.description}


# ---------------- Enrollment Tokens ----------------
@router.get("/api/v1/agents/tokens")
def list_tokens(_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    tokens = db.query(EnrollmentToken).order_by(EnrollmentToken.id.desc()).all()
    groups = {g.id: g.name for g in db.query(AgentGroup).all()}
    return [
        {
            "id": t.id,
            "token": t.token,
            "label": t.label,
            "group_id": t.group_id,
            "group_name": groups.get(t.group_id, "默认终端组"),
            "is_active": t.is_active,
            "usage_count": t.usage_count,
            "expires_at": t.expires_at.isoformat() if t.expires_at else None,
            "created_at": t.created_at.isoformat() if t.created_at else None,
        }
        for t in tokens
    ]


@router.post("/api/v1/agents/tokens")
def create_token(
    payload: EnrollmentTokenCreate,
    user: User = Depends(require_roles("ADMIN", "POLICY_OP")),
    db: Session = Depends(get_db),
):
    expires = (_utcnow() + timedelta(days=payload.expires_days)) if payload.expires_days else None
    tok = EnrollmentToken(
        token=generate_secure_token("enroll"),
        label=payload.label,
        group_id=payload.group_id,
        is_active=True,
        expires_at=expires,
    )
    db.add(tok)
    db.flush()
    record_audit(db, user.username, "CREATE_ENROLL_TOKEN", "TOKEN", str(tok.id), {"label": tok.label})
    db.commit()
    db.refresh(tok)
    return {
        "id": tok.id,
        "token": tok.token,
        "label": tok.label,
        "group_id": tok.group_id,
        "expires_at": tok.expires_at.isoformat() if tok.expires_at else None,
    }


# ---------------- Agent-facing Registration / Heartbeat / Bundle Pull ----------------
@router.post("/api/v1/agents/register")
async def register_agent(payload: AgentRegisterRequest, db: Session = Depends(get_db)):
    tok = (
        db.query(EnrollmentToken)
        .filter(EnrollmentToken.token == payload.enrollment_token, EnrollmentToken.is_active.is_(True))
        .first()
    )
    if not tok:
        raise HTTPException(status_code=401, detail="无效或已停用的终端接入令牌")
    if tok.expires_at and tok.expires_at < _utcnow():
        raise HTTPException(status_code=401, detail="终端接入令牌已过期")

    raw_agent_token = generate_secure_token("agt")
    latest = get_latest_release(db)
    target_ver = latest.version if latest else 0

    agent = None
    if payload.agent_id:
        agent = db.query(Agent).filter(Agent.id == payload.agent_id).first()

    if agent is None:
        agent_id = payload.agent_id or f"agt-{uuid.uuid4().hex[:12]}"
        agent = Agent(
            id=agent_id,
            hostname=payload.hostname,
            os_type=payload.os_type,
            os_version=payload.os_version,
            ip_address=payload.ip_address,
            agent_version=payload.agent_version,
            user_account=payload.user_account,
            group_id=tok.group_id,
            agent_token_hash=hash_token(raw_agent_token),
            status="ONLINE",
            current_policy_version=0,
            target_policy_version=target_ver,
            sync_status="PENDING",
            last_heartbeat_at=_utcnow(),
        )
        db.add(agent)
    else:
        agent.hostname = payload.hostname
        agent.os_type = payload.os_type
        agent.os_version = payload.os_version
        agent.ip_address = payload.ip_address
        agent.agent_version = payload.agent_version
        agent.user_account = payload.user_account
        agent.agent_token_hash = hash_token(raw_agent_token)
        agent.status = "ONLINE"
        agent.target_policy_version = target_ver
        agent.last_heartbeat_at = _utcnow()

    tok.usage_count += 1
    db.commit()
    db.refresh(agent)

    signed_bundle = build_scoped_signed_bundle_for_agent(latest, agent) if latest else None
    await hub.broadcast_console(
        {"type": "AGENT_REGISTERED", "agent_id": agent.id, "hostname": agent.hostname}
    )
    return {
        "agent_id": agent.id,
        "agent_token": raw_agent_token,
        "bundle_verify_key": settings.BUNDLE_HMAC_SECRET,
        "latest_policy": signed_bundle,
    }


@router.post("/api/v1/agents/heartbeat")
def agent_heartbeat(
    payload: AgentHeartbeatRequest,
    agent: Agent = Depends(authenticate_agent),
    db: Session = Depends(get_db),
):
    latest = get_latest_release(db)
    latest_ver = latest.version if latest else 0

    agent.last_heartbeat_at = _utcnow()
    agent.status = "ONLINE"
    agent.current_policy_version = payload.current_policy_version
    agent.target_policy_version = latest_ver
    agent.sync_error = payload.sync_error
    if payload.ip_address:
        agent.ip_address = payload.ip_address
    if payload.user_account:
        agent.user_account = payload.user_account
    if payload.channels_status:
        agent.channels_status = payload.channels_status
    if payload.metrics:
        agent.metrics = payload.metrics

    if payload.sync_status == "ERROR":
        agent.sync_status = "ERROR"
    elif latest_ver == 0 or agent.current_policy_version >= latest_ver:
        agent.sync_status = "SYNCED"
    else:
        agent.sync_status = "PENDING"

    db.commit()
    return {
        "ok": True,
        "server_time": _utcnow().isoformat(),
        "target_policy_version": latest_ver,
        "need_update": latest_ver > agent.current_policy_version,
    }


@router.get("/api/v1/agents/policy/bundle")
def pull_policy_bundle(
    version: Optional[int] = None,
    agent: Agent = Depends(authenticate_agent),
    db: Session = Depends(get_db),
):
    if version:
        release = db.query(PolicyRelease).filter(PolicyRelease.version == version).first()
    else:
        release = get_latest_release(db)
    if not release:
        raise HTTPException(status_code=404, detail="当前无可用策略发布版本")
    return build_scoped_signed_bundle_for_agent(release, agent)


# ---------------- Agent WebSocket (Instant Policy Push & ACK) ----------------
@router.websocket("/ws/agent/{agent_id}")
async def agent_ws_endpoint(
    websocket: WebSocket,
    agent_id: str,
    token: str = Query(...),
):
    db = SessionLocal()
    try:
        agent = db.query(Agent).filter(Agent.id == agent_id).first()
        if not agent or not hmac.compare_digest(agent.agent_token_hash, hash_token(token)):
            await websocket.close(code=4401)
            return
        agent.status = "ONLINE"
        agent.last_heartbeat_at = _utcnow()
        latest = get_latest_release(db)
        latest_ver = latest.version if latest else 0
        db.commit()
    finally:
        db.close()

    await hub.register_agent(agent_id, websocket)
    try:
        # Immediately tell agent if a newer policy version exists
        if latest_ver > 0:
            await websocket.send_json({"type": "POLICY_CHECK", "latest_version": latest_ver})

        while True:
            msg = await websocket.receive_json()
            msg_type = msg.get("type", "")
            db_inner = SessionLocal()
            try:
                ag = db_inner.query(Agent).filter(Agent.id == agent_id).first()
                if ag:
                    ag.last_heartbeat_at = _utcnow()
                    ag.status = "ONLINE"
                    if msg_type == "POLICY_ACK":
                        ver = int(msg.get("version", ag.current_policy_version))
                        ag.current_policy_version = ver
                        ag.sync_status = "SYNCED"
                        ag.sync_error = ""
                        db_inner.commit()
                        await hub.broadcast_console(
                            {
                                "type": "AGENT_SYNCED",
                                "agent_id": agent_id,
                                "hostname": ag.hostname,
                                "version": ver,
                            }
                        )
                    elif msg_type == "POLICY_NACK":
                        ag.sync_status = "ERROR"
                        ag.sync_error = str(msg.get("error", "验签或加载失败"))
                        db_inner.commit()
                        await hub.broadcast_console(
                            {
                                "type": "AGENT_SYNC_ERROR",
                                "agent_id": agent_id,
                                "error": ag.sync_error,
                            }
                        )
                    elif msg_type == "PING":
                        db_inner.commit()
                        await websocket.send_json({"type": "PONG"})
            finally:
                db_inner.close()
    except WebSocketDisconnect:
        pass
    finally:
        await hub.unregister_agent(agent_id, websocket)


# ---------------- Admin Agent Management ----------------
@router.get("/api/v1/agents")
def list_agents(
    group_id: Optional[int] = None,
    _user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    latest = get_latest_release(db)
    latest_ver = latest.version if latest else 0
    q = db.query(Agent)
    if group_id is not None:
        q = q.filter(Agent.group_id == group_id)
    agents = q.order_by(Agent.last_heartbeat_at.desc()).all()
    return {
        "latest_policy_version": latest_ver,
        "items": [_agent_to_dict(a, latest_ver) for a in agents],
    }


@router.put("/api/v1/agents/{agent_id}/group")
async def assign_agent_group(
    agent_id: str,
    payload: AgentGroupAssignRequest,
    user: User = Depends(require_roles("ADMIN", "POLICY_OP")),
    db: Session = Depends(get_db),
):
    agent = db.query(Agent).filter(Agent.id == agent_id).first()
    if not agent:
        raise HTTPException(status_code=404, detail="终端不存在")
    agent.group_id = payload.group_id
    latest = get_latest_release(db)
    if latest:
        agent.sync_status = "PENDING"
    record_audit(db, user.username, "ASSIGN_AGENT_GROUP", "AGENT", agent_id, {"group_id": payload.group_id})
    db.commit()
    if latest:
        await hub.push_policy_update(latest.version, latest.bundle_sha256, target_agent_ids=[agent_id])
    return {"ok": True, "agent_id": agent_id, "group_id": payload.group_id}


@router.post("/api/v1/agents/{agent_id}/force-sync")
async def force_sync_agent(
    agent_id: str,
    user: User = Depends(require_roles("ADMIN", "POLICY_OP")),
    db: Session = Depends(get_db),
):
    agent = db.query(Agent).filter(Agent.id == agent_id).first()
    if not agent:
        raise HTTPException(status_code=404, detail="终端不存在")
    latest = get_latest_release(db)
    if not latest:
        raise HTTPException(status_code=400, detail="尚未发布任何策略版本")
    pushed = await hub.push_to_agent(
        agent_id,
        {"type": "POLICY_UPDATE", "version": latest.version, "sha256": latest.bundle_sha256, "force": True},
    )
    record_audit(db, user.username, "FORCE_SYNC_AGENT", "AGENT", agent_id, {"pushed": pushed, "version": latest.version})
    db.commit()
    return {"agent_id": agent_id, "version": latest.version, "pushed_via_ws": pushed}


@router.delete("/api/v1/agents/{agent_id}")
def delete_agent(
    agent_id: str,
    user: User = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
):
    agent = db.query(Agent).filter(Agent.id == agent_id).first()
    if not agent:
        raise HTTPException(status_code=404, detail="终端不存在")
    hostname = agent.hostname
    db.delete(agent)
    record_audit(db, user.username, "DELETE_AGENT", "AGENT", agent_id, {"hostname": hostname})
    db.commit()
    return {"deleted": True, "agent_id": agent_id}
