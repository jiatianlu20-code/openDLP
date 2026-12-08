from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import datetime, timezone
from typing import List, Optional

import httpx
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.event_bus import hub
from backend.models import Agent, AlertWebhook, Incident, Policy, User
from backend.schemas import IncidentHandleRequest, IncidentReportItem, WebhookCreate
from backend.security import (
    authenticate_agent,
    get_current_user,
    record_audit,
    require_roles,
)

logger = logging.getLogger("dlp.incidents")
router = APIRouter(prefix="/api/v1/incidents", tags=["安全事件与审计取证"])

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _incident_to_dict(i: Incident) -> dict:
    return {
        "id": i.id,
        "agent_id": i.agent_id,
        "agent_hostname": i.agent_hostname,
        "department": i.department,
        "policy_id": i.policy_id,
        "policy_name": i.policy_name,
        "policy_version": i.policy_version,
        "compliance_template": i.compliance_template,
        "channel": i.channel,
        "user_account": i.user_account,
        "process_name": i.process_name,
        "target_summary": i.target_summary,
        "action_taken": i.action_taken,
        "severity": i.severity,
        "matched_entities": i.matched_entities or [],
        "masked_evidence": i.masked_evidence,
        "reason": i.reason,
        "status": i.status,
        "handler_note": i.handler_note,
        "handled_by": i.handled_by,
        "handled_at": i.handled_at.isoformat() if i.handled_at else None,
        "occurred_at": i.occurred_at.isoformat() if i.occurred_at else None,
        "reported_at": i.reported_at.isoformat() if i.reported_at else None,
    }


async def _dispatch_webhooks(webhooks: List[dict], incident_dict: dict) -> None:
    sev_val = SEVERITY_RANK.get(incident_dict.get("severity", "LOW"), 1)
    async with httpx.AsyncClient(timeout=5.0) as client:
        for wh in webhooks:
            if sev_val < SEVERITY_RANK.get(wh.get("min_severity", "HIGH"), 3):
                continue
            try:
                title = f"[DLP安全拦截-{incident_dict['severity']}] {incident_dict['policy_name']}"
                body_text = (
                    f"终端: {incident_dict['agent_hostname']} ({incident_dict['department']})\n"
                    f"通道: {incident_dict['channel']} | 动作: {incident_dict['action_taken']}\n"
                    f"载体: {incident_dict['target_summary']}\n"
                    f"脱敏证据: {incident_dict['masked_evidence'][:200]}"
                )
                ctype = wh.get("channel_type", "GENERIC").upper()
                if ctype == "DINGTALK":
                    payload = {"msgtype": "text", "text": {"content": f"{title}\n{body_text}"}}
                elif ctype == "WECOM":
                    payload = {"msgtype": "text", "text": {"content": f"{title}\n{body_text}"}}
                elif ctype == "FEISHU":
                    payload = {"msg_type": "text", "content": {"text": f"{title}\n{body_text}"}}
                else:
                    payload = {"event": "DLP_INCIDENT", "data": incident_dict}
                await client.post(wh["url"], json=payload)
            except Exception as exc:
                logger.warning("Webhook %s delivery failed: %s", wh.get("name"), exc)


def _persist_incident(db: Session, agent: Agent, item: IncidentReportItem) -> Incident:
    inc_id = item.id or f"inc-{uuid.uuid4().hex[:12]}"
    existing = db.query(Incident).filter(Incident.id == inc_id).first()
    if existing:
        return existing

    dept = agent.group.department if agent.group else "未分组"
    inc = Incident(
        id=inc_id,
        agent_id=agent.id,
        agent_hostname=agent.hostname,
        department=dept,
        policy_id=item.policy_id,
        policy_name=item.policy_name,
        policy_version=item.policy_version or agent.current_policy_version,
        compliance_template=item.compliance_template,
        channel=item.channel.upper(),
        user_account=item.user_account or agent.user_account or "unknown",
        process_name=item.process_name,
        target_summary=item.target_summary,
        action_taken=item.action_taken.upper(),
        severity=item.severity.upper(),
        matched_entities=item.matched_entities,
        masked_evidence=item.masked_evidence,
        reason=item.reason,
        status="OPEN",
        occurred_at=item.occurred_at.replace(tzinfo=None) if item.occurred_at else _utcnow(),
        reported_at=_utcnow(),
    )
    db.add(inc)
    return inc


@router.post("/report")
async def report_incident(
    payload: IncidentReportItem,
    background_tasks: BackgroundTasks,
    agent: Agent = Depends(authenticate_agent),
    db: Session = Depends(get_db),
):
    inc = _persist_incident(db, agent, payload)
    db.commit()
    db.refresh(inc)
    inc_dict = _incident_to_dict(inc)

    await hub.broadcast_console({"type": "NEW_INCIDENT", "incident": inc_dict})
    webhooks = [
        {"name": w.name, "channel_type": w.channel_type, "url": w.url, "min_severity": w.min_severity}
        for w in db.query(AlertWebhook).filter(AlertWebhook.enabled.is_(True)).all()
    ]
    if webhooks:
        background_tasks.add_task(_dispatch_webhooks, webhooks, inc_dict)
    return {"accepted": True, "incident_id": inc.id}


@router.post("/report-batch")
async def report_incidents_batch(
    items: List[IncidentReportItem],
    agent: Agent = Depends(authenticate_agent),
    db: Session = Depends(get_db),
):
    saved = []
    for item in items:
        inc = _persist_incident(db, agent, item)
        saved.append(inc)
    db.commit()
    for inc in saved[-5:]:
        await hub.broadcast_console({"type": "NEW_INCIDENT", "incident": _incident_to_dict(inc)})
    return {"accepted": len(saved), "ids": [i.id for i in saved]}


@router.get("")
def list_incidents(
    severity: Optional[str] = None,
    action: Optional[str] = None,
    channel: Optional[str] = None,
    status: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = Query(default=100, le=500),
    _user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(Incident)
    if severity and severity != "ALL":
        q = q.filter(Incident.severity == severity.upper())
    if action and action != "ALL":
        q = q.filter(Incident.action_taken == action.upper())
    if channel and channel != "ALL":
        q = q.filter(Incident.channel == channel.upper())
    if status and status != "ALL":
        q = q.filter(Incident.status == status.upper())

    rows = q.order_by(Incident.occurred_at.desc()).limit(limit).all()
    if search:
        kw = search.lower()
        rows = [
            r for r in rows
            if kw in r.agent_hostname.lower()
            or kw in r.policy_name.lower()
            or kw in r.target_summary.lower()
            or kw in r.masked_evidence.lower()
            or kw in r.user_account.lower()
        ]
    return {"total": len(rows), "items": [_incident_to_dict(r) for r in rows]}


@router.put("/{incident_id}/handle")
def handle_incident(
    incident_id: str,
    payload: IncidentHandleRequest,
    user: User = Depends(require_roles("ADMIN", "POLICY_OP", "AUDITOR")),
    db: Session = Depends(get_db),
):
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="安全事件不存在")

    inc.status = payload.status.upper()
    inc.handler_note = payload.handler_note
    inc.handled_by = user.username
    inc.handled_at = _utcnow()

    whitelisted = False
    if payload.add_whitelist_keyword and inc.policy_id:
        pol = db.query(Policy).filter(Policy.id == inc.policy_id).first()
        if pol:
            exc = dict(pol.exceptions or {})
            kws = list(exc.get("ignore_keywords") or [])
            if payload.add_whitelist_keyword not in kws:
                kws.append(payload.add_whitelist_keyword)
                exc["ignore_keywords"] = kws
                pol.exceptions = exc
                whitelisted = True

    record_audit(
        db,
        user.username,
        "HANDLE_INCIDENT",
        "INCIDENT",
        inc.id,
        {"status": inc.status, "whitelisted": whitelisted},
    )
    db.commit()
    db.refresh(inc)
    return {"incident": _incident_to_dict(inc), "policy_whitelist_updated": whitelisted}


# ---------------- Webhooks ----------------
@router.get("/webhooks")
def list_webhooks(_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = db.query(AlertWebhook).order_by(AlertWebhook.id.desc()).all()
    return [
        {
            "id": w.id,
            "name": w.name,
            "channel_type": w.channel_type,
            "url": w.url,
            "min_severity": w.min_severity,
            "enabled": w.enabled,
        }
        for w in rows
    ]


@router.post("/webhooks")
def create_webhook(
    payload: WebhookCreate,
    user: User = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
):
    wh = AlertWebhook(**payload.model_dump())
    db.add(wh)
    db.flush()
    record_audit(db, user.username, "CREATE_WEBHOOK", "WEBHOOK", str(wh.id), {"name": wh.name})
    db.commit()
    db.refresh(wh)
    return {"id": wh.id, "name": wh.name, "channel_type": wh.channel_type, "url": wh.url}


@router.delete("/webhooks/{webhook_id}")
def delete_webhook(
    webhook_id: int,
    user: User = Depends(require_roles("ADMIN")),
    db: Session = Depends(get_db),
):
    wh = db.query(AlertWebhook).filter(AlertWebhook.id == webhook_id).first()
    if not wh:
        raise HTTPException(status_code=404, detail="Webhook 不存在")
    db.delete(wh)
    db.commit()
    return {"deleted": True}
