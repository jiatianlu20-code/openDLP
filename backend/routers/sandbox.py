from __future__ import annotations

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from fastapi.responses import HTMLResponse, Response
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.event_bus import hub
from backend.models import Agent, Incident, User
from backend.schemas import SandboxAnalyzeRequest
from backend.security import get_current_user
from backend.services.policy_compiler import get_latest_release
from backend.services.report_generator import (
    build_report_data,
    render_csv_incidents,
    render_html_report,
)
from dlp_engine.extractor import extract_text_from_bytes
from dlp_engine.policy_evaluator import PolicyEvaluator

router = APIRouter(tags=["POC 演练台与合规报告"])


def _build_current_evaluator(db: Session) -> PolicyEvaluator:
    latest = get_latest_release(db)
    if not latest:
        raise HTTPException(status_code=400, detail="尚未发布任何策略版本")
    return PolicyEvaluator(latest.compiled_bundle)


@router.post("/api/v1/sandbox/analyze-text")
async def sandbox_analyze_text(
    payload: SandboxAnalyzeRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    evaluator = _build_current_evaluator(db)
    result = evaluator.evaluate(
        payload.text,
        channel=payload.channel,
        process_name=payload.process_name,
        file_path=payload.file_path,
    )

    recorded_incident_id = None
    if payload.record_demo_incident and result.matched:
        hostname = "POC演练沙箱"
        dept = "安全演练"
        if payload.agent_id:
            ag = db.query(Agent).filter(Agent.id == payload.agent_id).first()
            if ag:
                hostname = ag.hostname
                dept = ag.group.department if ag.group else "未分组"

        inc = Incident(
            id=f"inc-sim-{uuid.uuid4().hex[:10]}",
            agent_id=payload.agent_id,
            agent_hostname=hostname,
            department=dept,
            policy_id=result.policy_id,
            policy_name=result.policy_name or "",
            policy_version=result.policy_version,
            compliance_template=result.compliance_template or "CUSTOM",
            channel=payload.channel.upper(),
            user_account=user.username,
            process_name=payload.process_name or "sandbox-simulator",
            target_summary=payload.file_path or f"演练文本 ({len(payload.text)} 字符)",
            action_taken=result.action,
            severity=result.severity,
            matched_entities=result.matched_rules,
            masked_evidence=result.masked_evidence,
            reason=result.reason,
            status="OPEN",
            occurred_at=datetime.now(timezone.utc).replace(tzinfo=None),
        )
        db.add(inc)
        db.commit()
        recorded_incident_id = inc.id
        await hub.broadcast_console(
            {
                "type": "NEW_INCIDENT",
                "incident": {
                    "id": inc.id,
                    "agent_hostname": inc.agent_hostname,
                    "channel": inc.channel,
                    "policy_name": inc.policy_name,
                    "action_taken": inc.action_taken,
                    "severity": inc.severity,
                    "masked_evidence": inc.masked_evidence,
                },
            }
        )

    out = result.to_dict()
    out["recorded_incident_id"] = recorded_incident_id
    return out


@router.post("/api/v1/sandbox/analyze-file")
async def sandbox_analyze_file(
    file: UploadFile = File(...),
    channel: str = Form(default="FILE_TRANSFER"),
    record_demo_incident: bool = Form(default=False),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    raw = await file.read()
    filename = file.filename or "upload.txt"
    try:
        extracted_text, fmt = extract_text_from_bytes(raw, filename=filename)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    evaluator = _build_current_evaluator(db)
    result = evaluator.evaluate(extracted_text, channel=channel, file_path=filename)

    recorded_incident_id = None
    if record_demo_incident and result.matched:
        inc = Incident(
            id=f"inc-file-{uuid.uuid4().hex[:10]}",
            agent_id=None,
            agent_hostname="POC文件演练台",
            department="安全演练",
            policy_id=result.policy_id,
            policy_name=result.policy_name or "",
            policy_version=result.policy_version,
            compliance_template=result.compliance_template or "CUSTOM",
            channel=channel.upper(),
            user_account=user.username,
            process_name="web-upload",
            target_summary=f"{filename} ({len(raw)} bytes, {fmt})",
            action_taken=result.action,
            severity=result.severity,
            matched_entities=result.matched_rules,
            masked_evidence=result.masked_evidence,
            reason=result.reason,
            status="OPEN",
            occurred_at=datetime.now(timezone.utc).replace(tzinfo=None),
        )
        db.add(inc)
        db.commit()
        recorded_incident_id = inc.id

    out = result.to_dict()
    out["filename"] = filename
    out["file_size"] = len(raw)
    out["detected_format"] = fmt
    out["extracted_chars"] = len(extracted_text)
    out["recorded_incident_id"] = recorded_incident_id
    return out


@router.get("/api/v1/reports/summary")
def get_report_summary(
    days: int = 30,
    _user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return build_report_data(db, days=days)


@router.get("/api/v1/reports/html", response_class=HTMLResponse)
def download_html_report(
    days: int = 30,
    _user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    data = build_report_data(db, days=days)
    return HTMLResponse(content=render_html_report(data))


@router.get("/api/v1/reports/csv")
def download_csv_report(
    days: int = 30,
    _user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    csv_text = render_csv_incidents(db, days=days)
    return Response(
        content=csv_text.encode("utf-8"),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="dlp_incidents_{days}d.csv"'},
    )
