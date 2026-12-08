"""Executive POC & Domestic Compliance Evaluation Report Generator (HTML / CSV)."""

from __future__ import annotations

import csv
import html
import io
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

from sqlalchemy.orm import Session

from backend.config import settings
from backend.models import Agent, Incident, Policy, PolicyRelease, SensitiveType


def build_report_data(db: Session, days: int = 30) -> Dict[str, Any]:
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    since = now - timedelta(days=days)

    agents = db.query(Agent).all()
    online_cutoff = now - timedelta(seconds=settings.AGENT_OFFLINE_SECONDS)
    online_agents = [a for a in agents if a.last_heartbeat_at and a.last_heartbeat_at >= online_cutoff]
    latest_release = db.query(PolicyRelease).order_by(PolicyRelease.version.desc()).first()
    latest_ver = latest_release.version if latest_release else 0
    synced_agents = [a for a in agents if latest_ver > 0 and a.current_policy_version == latest_ver]

    policies = db.query(Policy).all()
    enabled_policies = [p for p in policies if p.enabled]
    rules_count = db.query(SensitiveType).filter(SensitiveType.enabled.is_(True)).count()

    incidents = (
        db.query(Incident)
        .filter(Incident.occurred_at >= since)
        .order_by(Incident.occurred_at.desc())
        .all()
    )

    by_action = Counter(i.action_taken for i in incidents)
    by_severity = Counter(i.severity for i in incidents)
    by_channel = Counter(i.channel for i in incidents)
    by_compliance = Counter(i.compliance_template for i in incidents)
    by_dept = Counter(i.department or "未分组" for i in incidents)
    entity_counter: Counter[str] = Counter()
    for inc in incidents:
        for ent in inc.matched_entities or []:
            entity_counter[ent.get("entity_name") or ent.get("entity_code", "未知")] += int(ent.get("count", 1))

    blocked_cnt = by_action.get("BLOCK", 0) + by_action.get("QUARANTINE", 0)
    masked_cnt = by_action.get("MASK", 0)

    recommendations: List[str] = []
    if by_severity.get("CRITICAL", 0) > 0:
        recommendations.append(
            f"检测到 {by_severity['CRITICAL']} 起极高危（CRITICAL）外泄拦截事件，建议核查涉事终端并加强《个保法》L4 敏感信息外发审批管控。"
        )
    if len(agents) > len(synced_agents) and latest_ver > 0:
        recommendations.append(
            f"当前有 {len(agents) - len(synced_agents)} 台终端策略版本落后于 v{latest_ver}，建议在终端管理页排查离线主机或执行强制同步。"
        )
    if entity_counter:
        top_entity, top_cnt = entity_counter.most_common(1)[0]
        recommendations.append(
            f"高频外泄敏感类型为「{top_entity}」（累计检出 {top_cnt} 条），建议结合业务部门开展定向数据防泄密宣贯与最小权限治理。"
        )
    if not recommendations:
        recommendations.append("当前周期内终端防泄密策略运行平稳，建议定期演练并按季度复核国内合规分类分级规则库。")

    return {
        "generated_at": now.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "period_days": days,
        "latest_policy_version": latest_ver,
        "total_agents": len(agents),
        "online_agents": len(online_agents),
        "synced_agents": len(synced_agents),
        "sync_rate": round((len(synced_agents) / len(agents) * 100.0), 1) if agents else 100.0,
        "total_policies": len(policies),
        "enabled_policies": len(enabled_policies),
        "enabled_rules": rules_count,
        "total_incidents": len(incidents),
        "blocked_incidents": blocked_cnt,
        "masked_incidents": masked_cnt,
        "by_action": dict(by_action),
        "by_severity": dict(by_severity),
        "by_channel": dict(by_channel),
        "by_compliance": dict(by_compliance),
        "by_department": dict(by_dept.most_common(10)),
        "top_entities": [{"name": k, "count": v} for k, v in entity_counter.most_common(10)],
        "recent_incidents": [
            {
                "id": i.id,
                "occurred_at": i.occurred_at.strftime("%Y-%m-%d %H:%M:%S"),
                "agent_hostname": i.agent_hostname,
                "department": i.department,
                "channel": i.channel,
                "policy_name": i.policy_name,
                "action_taken": i.action_taken,
                "severity": i.severity,
                "status": i.status,
                "masked_evidence": i.masked_evidence,
            }
            for i in incidents[:50]
        ],
        "recommendations": recommendations,
    }


def render_html_report(data: Dict[str, Any]) -> str:
    esc = html.escape
    top_rows = "".join(
        f"<tr><td>{esc(item['name'])}</td><td>{item['count']}</td></tr>"
        for item in data["top_entities"]
    ) or "<tr><td colspan='2'>暂无命中记录</td></tr>"

    dept_rows = "".join(
        f"<tr><td>{esc(k)}</td><td>{v}</td></tr>"
        for k, v in data["by_department"].items()
    ) or "<tr><td colspan='2'>暂无部门告警</td></tr>"

    inc_rows = "".join(
        f"""<tr>
            <td>{esc(i['occurred_at'])}</td>
            <td>{esc(i['agent_hostname'])} ({esc(i['department'])})</td>
            <td>{esc(i['channel'])}</td>
            <td>{esc(i['policy_name'])}</td>
            <td><span class="badge badge-{esc(i['action_taken'].lower())}">{esc(i['action_taken'])}</span></td>
            <td><span class="sev sev-{esc(i['severity'].lower())}">{esc(i['severity'])}</span></td>
            <td class="evidence">{esc(i['masked_evidence'][:120])}</td>
        </tr>"""
        for i in data["recent_incidents"]
    ) or "<tr><td colspan='7'>周期内暂无安全拦截事件</td></tr>"

    rec_items = "".join(f"<li>{esc(r)}</li>" for r in data["recommendations"])

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <title>终端数据防泄密 (DLP) POC 与合规评估报告</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "PingFang SC", "Microsoft YaHei", sans-serif; color: #0f172a; background: #f8fafc; margin: 0; padding: 32px; }}
    .container {{ max-width: 1080px; margin: 0 auto; background: #fff; border-radius: 12px; padding: 36px 40px; box-shadow: 0 4px 24px rgba(15,23,42,0.08); }}
    .header {{ border-bottom: 2px solid #0ea5e9; padding-bottom: 16px; margin-bottom: 24px; display: flex; justify-content: space-between; align-items: flex-end; }}
    .header h1 {{ margin: 0; font-size: 24px; color: #0f172a; }}
    .meta {{ color: #64748b; font-size: 13px; text-align: right; }}
    .kpi-grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; margin-bottom: 28px; }}
    .kpi {{ background: #f1f5f9; border-radius: 10px; padding: 16px; border-left: 4px solid #0284c7; }}
    .kpi-label {{ font-size: 12px; color: #475569; margin-bottom: 6px; }}
    .kpi-val {{ font-size: 26px; font-weight: 700; color: #0f172a; }}
    h2 {{ font-size: 17px; color: #0f172a; margin-top: 28px; margin-bottom: 12px; border-left: 4px solid #0284c7; padding-left: 10px; }}
    .two-col {{ display: grid; grid-template-columns: 1fr 1fr; gap: 20px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
    th, td {{ border: 1px solid #e2e8f0; padding: 8px 10px; text-align: left; }}
    th {{ background: #f8fafc; color: #334155; font-weight: 600; }}
    .evidence {{ font-family: ui-monospace, SFMono-Regular, monospace; font-size: 12px; color: #334155; max-width: 280px; word-break: break-all; }}
    .badge {{ padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 600; }}
    .badge-block, .badge-quarantine {{ background: #fee2e2; color: #991b1b; }}
    .badge-mask {{ background: #fef3c7; color: #92400e; }}
    .badge-warn {{ background: #e0f2fe; color: #075985; }}
    .badge-audit {{ background: #f1f5f9; color: #475569; }}
    .sev-critical {{ color: #dc2626; font-weight: 700; }}
    .sev-high {{ color: #ea580c; font-weight: 700; }}
    .sev-medium {{ color: #d97706; font-weight: 600; }}
    .recs {{ background: #f0f9ff; border: 1px solid #bae6fd; border-radius: 8px; padding: 14px 22px; }}
    .recs li {{ margin: 6px 0; font-size: 14px; color: #0c4a6e; }}
    @media print {{ body {{ background: #fff; padding: 0; }} .container {{ box-shadow: none; }} }}
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div>
        <h1>终端数据防泄密 (DLP) 合规与 POC 评估报告</h1>
        <div style="color:#475569;font-size:13px;margin-top:6px;">
          合规覆盖：《个人信息保护法 PIPL》 · 《数据安全法》 · 等保 2.0 · 金融 JR/T 0197
        </div>
      </div>
      <div class="meta">
        <div>统计周期：近 {data['period_days']} 天</div>
        <div>生成时间：{esc(data['generated_at'])}</div>
        <div>当前生效策略包：v{data['latest_policy_version']}</div>
      </div>
    </div>

    <div class="kpi-grid">
      <div class="kpi">
        <div class="kpi-label">纳管终端 / 在线数</div>
        <div class="kpi-val">{data['total_agents']} / {data['online_agents']}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">策略同步一致率 (v{data['latest_policy_version']})</div>
        <div class="kpi-val">{data['sync_rate']}%</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">拦截与隔离事件 / 自动脱敏</div>
        <div class="kpi-val">{data['blocked_incidents']} / {data['masked_incidents']}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">生效策略 / 敏感规则库</div>
        <div class="kpi-val">{data['enabled_policies']} / {data['enabled_rules']}</div>
      </div>
    </div>

    <h2>一、安全合规评估建议</h2>
    <div class="recs">
      <ul>{rec_items}</ul>
    </div>

    <div class="two-col">
      <div>
        <h2>二、高危敏感数据类型 Top 10</h2>
        <table>
          <thead><tr><th>敏感数据类型</th><th>累计检出条数</th></tr></thead>
          <tbody>{top_rows}</tbody>
        </table>
      </div>
      <div>
        <h2>三、部门风险事件分布</h2>
        <table>
          <thead><tr><th>组织部门</th><th>触发事件数</th></tr></thead>
          <tbody>{dept_rows}</tbody>
        </table>
      </div>
    </div>

    <h2>四、近期终端拦截与取证事件明细（已自动脱敏）</h2>
    <table>
      <thead>
        <tr>
          <th>发生时间</th>
          <th>终端 / 部门</th>
          <th>通道</th>
          <th>命中策略</th>
          <th>动作</th>
          <th>风险等级</th>
          <th>脱敏证据摘要</th>
        </tr>
      </thead>
      <tbody>{inc_rows}</tbody>
    </table>
  </div>
</body>
</html>"""


def render_csv_incidents(db: Session, days: int = 30) -> str:
    since = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=days)
    incidents = (
        db.query(Incident)
        .filter(Incident.occurred_at >= since)
        .order_by(Incident.occurred_at.desc())
        .all()
    )
    buf = io.StringIO()
    buf.write("\ufeff")  # UTF-8 BOM for Chinese Excel compatibility
    writer = csv.writer(buf)
    writer.writerow(
        [
            "事件ID", "发生时间", "终端主机名", "部门", "用户账号", "外发通道",
            "命中策略", "策略版本", "合规框架", "执行动作", "风险等级", "处置状态", "载体摘要", "脱敏证据",
        ]
    )
    for i in incidents:
        writer.writerow(
            [
                i.id,
                i.occurred_at.strftime("%Y-%m-%d %H:%M:%S"),
                i.agent_hostname,
                i.department,
                i.user_account,
                i.channel,
                i.policy_name,
                f"v{i.policy_version}",
                i.compliance_template,
                i.action_taken,
                i.severity,
                i.status,
                i.target_summary,
                i.masked_evidence,
            ]
        )
    return buf.getvalue()
