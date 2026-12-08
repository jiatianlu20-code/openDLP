from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, WebSocket, WebSocketDisconnect
from sqlalchemy.orm import Session

from backend.config import settings
from backend.database import get_db
from backend.event_bus import hub
from backend.models import Agent, Incident, Policy, PolicyRelease, SensitiveType, User
from backend.security import get_current_user

router = APIRouter(tags=["安全态势大屏"])


@router.get("/api/v1/dashboard/overview")
def get_dashboard_overview(
    days: int = 7,
    _user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    since = now - timedelta(days=days)
    online_cutoff = now - timedelta(seconds=settings.AGENT_OFFLINE_SECONDS)

    agents = db.query(Agent).all()
    ws_ids = set(hub.connected_agent_ids())
    online_agents = [
        a for a in agents
        if a.id in ws_ids or (a.last_heartbeat_at and a.last_heartbeat_at >= online_cutoff)
    ]

    latest = db.query(PolicyRelease).order_by(PolicyRelease.version.desc()).first()
    latest_ver = latest.version if latest else 0
    synced_agents = [a for a in agents if latest_ver > 0 and a.current_policy_version >= latest_ver]

    total_policies = db.query(Policy).count()
    enabled_policies = db.query(Policy).filter(Policy.enabled.is_(True)).count()
    enabled_rules = db.query(SensitiveType).filter(SensitiveType.enabled.is_(True)).count()

    incidents = db.query(Incident).order_by(Incident.occurred_at.desc()).all()
    recent_period = [i for i in incidents if i.occurred_at and i.occurred_at >= since]

    blocked_total = sum(1 for i in incidents if i.action_taken in ("BLOCK", "QUARANTINE"))
    masked_total = sum(1 for i in incidents if i.action_taken == "MASK")
    open_critical = sum(1 for i in incidents if i.status == "OPEN" and i.severity in ("CRITICAL", "HIGH"))

    # Daily trend series
    trend_map = {}
    for offset in range(days - 1, -1, -1):
        day_str = (now - timedelta(days=offset)).strftime("%m-%d")
        trend_map[day_str] = {"date": day_str, "blocked": 0, "masked": 0, "warn_audit": 0}
    for inc in recent_period:
        d = inc.occurred_at.strftime("%m-%d")
        if d in trend_map:
            if inc.action_taken in ("BLOCK", "QUARANTINE"):
                trend_map[d]["blocked"] += 1
            elif inc.action_taken == "MASK":
                trend_map[d]["masked"] += 1
            else:
                trend_map[d]["warn_audit"] += 1

    entity_counter: Counter[str] = Counter()
    channel_counter: Counter[str] = Counter()
    dept_counter: Counter[str] = Counter()
    compliance_counter: Counter[str] = Counter()
    for inc in incidents:
        channel_counter[inc.channel] += 1
        dept_counter[inc.department or "未分组"] += 1
        compliance_counter[inc.compliance_template or "CUSTOM"] += 1
        for ent in inc.matched_entities or []:
            entity_counter[ent.get("entity_name") or ent.get("entity_code", "未知")] += int(ent.get("count", 1))

    return {
        "kpis": {
            "total_agents": len(agents),
            "online_agents": len(online_agents),
            "synced_agents": len(synced_agents),
            "sync_rate": round((len(synced_agents) / len(agents) * 100.0), 1) if agents else 100.0,
            "latest_policy_version": latest_ver,
            "total_policies": total_policies,
            "enabled_policies": enabled_policies,
            "enabled_rules": enabled_rules,
            "total_incidents": len(incidents),
            "blocked_total": blocked_total,
            "masked_total": masked_total,
            "open_high_risk": open_critical,
        },
        "trend": list(trend_map.values()),
        "top_entities": [{"name": k, "count": v} for k, v in entity_counter.most_common(8)],
        "by_channel": [{"channel": k, "count": v} for k, v in channel_counter.most_common()],
        "by_department": [{"department": k, "count": v} for k, v in dept_counter.most_common(6)],
        "by_compliance": [{"framework": k, "count": v} for k, v in compliance_counter.most_common()],
        "recent_incidents": [
            {
                "id": i.id,
                "agent_hostname": i.agent_hostname,
                "department": i.department,
                "channel": i.channel,
                "policy_name": i.policy_name,
                "action_taken": i.action_taken,
                "severity": i.severity,
                "status": i.status,
                "target_summary": i.target_summary,
                "masked_evidence": i.masked_evidence,
                "occurred_at": i.occurred_at.isoformat() if i.occurred_at else None,
            }
            for i in incidents[:8]
        ],
    }


@router.websocket("/ws/console")
async def console_ws_endpoint(websocket: WebSocket):
    await hub.register_console(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        await hub.unregister_console(websocket)
