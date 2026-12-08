from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


# ---------------- Auth ----------------
class LoginRequest(BaseModel):
    username: str
    password: str


class UserOut(BaseModel):
    id: int
    username: str
    display_name: str
    role: str
    is_active: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut


# ---------------- Rules / Sensitive Types ----------------
class SensitiveTypeCreate(BaseModel):
    code: str = Field(..., min_length=2, max_length=64)
    name: str = Field(..., min_length=1, max_length=128)
    category: str = "CUSTOM"
    level: str = "L2"
    patterns: List[str] = Field(default_factory=list)
    keywords: List[str] = Field(default_factory=list)
    validator: Optional[str] = None
    context_positive: List[str] = Field(default_factory=list)
    context_negative: List[str] = Field(default_factory=list)
    base_confidence: float = 0.85
    mask_keep_head: int = 3
    mask_keep_tail: int = 4
    description: str = ""
    compliance_refs: List[str] = Field(default_factory=list)
    enabled: bool = True


class SensitiveTypeUpdate(BaseModel):
    name: Optional[str] = None
    category: Optional[str] = None
    level: Optional[str] = None
    patterns: Optional[List[str]] = None
    keywords: Optional[List[str]] = None
    validator: Optional[str] = None
    context_positive: Optional[List[str]] = None
    context_negative: Optional[List[str]] = None
    base_confidence: Optional[float] = None
    mask_keep_head: Optional[int] = None
    mask_keep_tail: Optional[int] = None
    description: Optional[str] = None
    compliance_refs: Optional[List[str]] = None
    enabled: Optional[bool] = None


class RegexGenerateRequest(BaseModel):
    positives: List[str]
    negatives: List[str] = Field(default_factory=list)


class RegexTestRequest(BaseModel):
    pattern: str
    positives: List[str]
    negatives: List[str] = Field(default_factory=list)


# ---------------- Policies ----------------
class PolicyCondition(BaseModel):
    entity_code: str
    min_count: int = 1
    min_confidence: float = 0.5


class PolicyCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=160)
    description: str = ""
    compliance_template: str = "CUSTOM"
    priority: int = 50
    enabled: bool = True
    scope_type: str = "ALL"  # ALL | GROUP | AGENT
    scope_targets: List[Any] = Field(default_factory=list)
    channels: List[str] = Field(default_factory=lambda: ["CLIPBOARD", "FILE_TRANSFER", "USB_STORAGE"])
    condition_logic: str = "OR"
    conditions: List[PolicyCondition] = Field(default_factory=list)
    action: str = "BLOCK"
    exceptions: Dict[str, Any] = Field(default_factory=dict)


class PolicyUpdate(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    compliance_template: Optional[str] = None
    priority: Optional[int] = None
    enabled: Optional[bool] = None
    scope_type: Optional[str] = None
    scope_targets: Optional[List[Any]] = None
    channels: Optional[List[str]] = None
    condition_logic: Optional[str] = None
    conditions: Optional[List[PolicyCondition]] = None
    action: Optional[str] = None
    exceptions: Optional[Dict[str, Any]] = None


class PolicyPublishRequest(BaseModel):
    changelog: str = "策略更新并下发至终端"


# ---------------- Agents & Groups ----------------
class AgentGroupCreate(BaseModel):
    name: str
    department: str = ""
    description: str = ""


class EnrollmentTokenCreate(BaseModel):
    label: str = "POC 测试终端令牌"
    group_id: Optional[int] = None
    expires_days: Optional[int] = 30


class AgentRegisterRequest(BaseModel):
    enrollment_token: str
    hostname: str
    os_type: str = "Linux"
    os_version: str = ""
    ip_address: str = "127.0.0.1"
    agent_version: str = "1.0.0"
    user_account: str = ""
    agent_id: Optional[str] = None


class AgentHeartbeatRequest(BaseModel):
    current_policy_version: int = 0
    sync_status: str = "SYNCED"
    sync_error: str = ""
    ip_address: Optional[str] = None
    user_account: Optional[str] = None
    channels_status: Dict[str, Any] = Field(default_factory=dict)
    metrics: Dict[str, Any] = Field(default_factory=dict)


class AgentGroupAssignRequest(BaseModel):
    group_id: Optional[int] = None


# ---------------- Incidents ----------------
class IncidentReportItem(BaseModel):
    id: Optional[str] = None
    policy_id: Optional[int] = None
    policy_name: str = ""
    policy_version: int = 0
    compliance_template: str = "CUSTOM"
    channel: str = "CLIPBOARD"
    user_account: str = "unknown"
    process_name: str = ""
    target_summary: str = ""
    action_taken: str = "BLOCK"
    severity: str = "HIGH"
    matched_entities: List[Dict[str, Any]] = Field(default_factory=list)
    masked_evidence: str = ""
    reason: str = ""
    occurred_at: Optional[datetime] = None


class IncidentHandleRequest(BaseModel):
    status: str  # INVESTIGATING | CONFIRMED | FALSE_POSITIVE | APPROVED
    handler_note: str = ""
    add_whitelist_keyword: Optional[str] = None


class WebhookCreate(BaseModel):
    name: str
    channel_type: str = "GENERIC"
    url: str
    min_severity: str = "HIGH"
    enabled: bool = True


# ---------------- Sandbox / Online Detection ----------------
class SandboxAnalyzeRequest(BaseModel):
    text: str
    channel: str = "CLIPBOARD"
    process_name: str = ""
    file_path: str = ""
    record_demo_incident: bool = False
    agent_id: Optional[str] = None
