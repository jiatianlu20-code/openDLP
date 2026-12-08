from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    display_name: Mapped[str] = mapped_column(String(100), default="")
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(32), default="ADMIN")  # ADMIN | POLICY_OP | AUDITOR
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class AgentGroup(Base):
    __tablename__ = "agent_groups"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(100), unique=True, nullable=False)
    department: Mapped[str] = mapped_column(String(100), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    agents: Mapped[List["Agent"]] = relationship("Agent", back_populates="group")


class EnrollmentToken(Base):
    __tablename__ = "enrollment_tokens"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    token: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    label: Mapped[str] = mapped_column(String(120), default="默认接入令牌")
    group_id: Mapped[Optional[int]] = mapped_column(Integer, ForeignKey("agent_groups.id"), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    usage_count: Mapped[int] = mapped_column(Integer, default=0)
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Agent(Base):
    __tablename__ = "agents"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    hostname: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    os_type: Mapped[str] = mapped_column(String(64), default="Linux")
    os_version: Mapped[str] = mapped_column(String(128), default="")
    ip_address: Mapped[str] = mapped_column(String(64), default="127.0.0.1")
    agent_version: Mapped[str] = mapped_column(String(32), default="1.0.0")
    user_account: Mapped[str] = mapped_column(String(128), default="")
    group_id: Mapped[Optional[int]] = mapped_column(Integer, ForeignKey("agent_groups.id"), nullable=True)
    agent_token_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="ONLINE")  # ONLINE | OFFLINE | ISOLATED
    current_policy_version: Mapped[int] = mapped_column(Integer, default=0)
    target_policy_version: Mapped[int] = mapped_column(Integer, default=0)
    sync_status: Mapped[str] = mapped_column(String(32), default="PENDING")  # SYNCED | PENDING | OUTDATED | ERROR
    sync_error: Mapped[str] = mapped_column(Text, default="")
    channels_status: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    metrics: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    last_heartbeat_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    registered_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    group: Mapped[Optional["AgentGroup"]] = relationship("AgentGroup", back_populates="agents")


class SensitiveType(Base):
    __tablename__ = "sensitive_types"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    code: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    category: Mapped[str] = mapped_column(String(32), default="CUSTOM")  # PIPL | FINANCE | SECRET | DEV | CUSTOM
    level: Mapped[str] = mapped_column(String(8), default="L2")  # L1 | L2 | L3 | L4
    patterns: Mapped[List[str]] = mapped_column(JSON, default=list)
    keywords: Mapped[List[str]] = mapped_column(JSON, default=list)
    validator: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    context_positive: Mapped[List[str]] = mapped_column(JSON, default=list)
    context_negative: Mapped[List[str]] = mapped_column(JSON, default=list)
    base_confidence: Mapped[float] = mapped_column(default=0.85)
    mask_keep_head: Mapped[int] = mapped_column(Integer, default=3)
    mask_keep_tail: Mapped[int] = mapped_column(Integer, default=4)
    description: Mapped[str] = mapped_column(Text, default="")
    compliance_refs: Mapped[List[str]] = mapped_column(JSON, default=list)
    is_builtin: Mapped[bool] = mapped_column(Boolean, default=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Policy(Base):
    __tablename__ = "policies"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="")
    compliance_template: Mapped[str] = mapped_column(String(64), default="CUSTOM")  # PIPL | FINANCE | SECRET | DEV | CUSTOM
    priority: Mapped[int] = mapped_column(Integer, default=50)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    scope_type: Mapped[str] = mapped_column(String(16), default="ALL")  # ALL | GROUP | AGENT
    scope_targets: Mapped[List[Any]] = mapped_column(JSON, default=list)
    channels: Mapped[List[str]] = mapped_column(JSON, default=list)
    condition_logic: Mapped[str] = mapped_column(String(8), default="OR")  # OR | AND
    conditions: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, default=list)
    action: Mapped[str] = mapped_column(String(24), default="BLOCK")  # AUDIT | WARN | MASK | BLOCK | QUARANTINE
    exceptions: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    created_by: Mapped[str] = mapped_column(String(64), default="admin")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)


class PolicyRelease(Base):
    __tablename__ = "policy_releases"

    version: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    bundle_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    hmac_signature: Mapped[str] = mapped_column(String(128), nullable=False)
    compiled_bundle: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False)
    policy_count: Mapped[int] = mapped_column(Integer, default=0)
    rule_count: Mapped[int] = mapped_column(Integer, default=0)
    changelog: Mapped[str] = mapped_column(Text, default="")
    published_by: Mapped[str] = mapped_column(String(64), default="admin")
    published_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    agent_id: Mapped[Optional[str]] = mapped_column(String(64), ForeignKey("agents.id"), nullable=True, index=True)
    agent_hostname: Mapped[str] = mapped_column(String(128), default="POC演练沙箱")
    department: Mapped[str] = mapped_column(String(100), default="未分组")
    policy_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True, index=True)
    policy_name: Mapped[str] = mapped_column(String(160), default="")
    policy_version: Mapped[int] = mapped_column(Integer, default=0)
    compliance_template: Mapped[str] = mapped_column(String(64), default="CUSTOM")
    channel: Mapped[str] = mapped_column(String(32), default="CLIPBOARD", index=True)
    user_account: Mapped[str] = mapped_column(String(128), default="unknown")
    process_name: Mapped[str] = mapped_column(String(128), default="")
    target_summary: Mapped[str] = mapped_column(String(512), default="")
    action_taken: Mapped[str] = mapped_column(String(24), default="BLOCK", index=True)
    severity: Mapped[str] = mapped_column(String(16), default="HIGH", index=True)
    matched_entities: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, default=list)
    masked_evidence: Mapped[str] = mapped_column(Text, default="")
    reason: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(32), default="OPEN", index=True)  # OPEN | INVESTIGATING | CONFIRMED | FALSE_POSITIVE | APPROVED
    handler_note: Mapped[str] = mapped_column(Text, default="")
    handled_by: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    handled_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    occurred_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    reported_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    operator: Mapped[str] = mapped_column(String(64), nullable=False)
    action_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[str] = mapped_column(String(64), default="")
    detail: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)


class AlertWebhook(Base):
    __tablename__ = "alert_webhooks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    channel_type: Mapped[str] = mapped_column(String(32), default="GENERIC")  # DINGTALK | WECOM | FEISHU | GENERIC
    url: Mapped[str] = mapped_column(String(512), nullable=False)
    min_severity: Mapped[str] = mapped_column(String(16), default="HIGH")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
