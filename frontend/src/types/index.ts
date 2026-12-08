export interface User {
  id: number;
  username: string;
  display_name: string;
  role: 'ADMIN' | 'POLICY_OP' | 'AUDITOR';
  is_active: boolean;
  created_at: string;
}

export interface SensitiveRule {
  id: number;
  code: string;
  name: string;
  category: string;
  level: string;
  patterns: string[];
  keywords: string[];
  validator: string | null;
  context_positive: string[];
  context_negative: string[];
  base_confidence: number;
  mask_keep_head: number;
  mask_keep_tail: number;
  description: string;
  compliance_refs: string[];
  is_builtin: boolean;
  enabled: boolean;
}

export interface PolicyCondition {
  entity_code: string;
  min_count: number;
  min_confidence: number;
}

export interface Policy {
  id: number;
  name: string;
  description: string;
  compliance_template: string;
  priority: number;
  enabled: boolean;
  scope_type: 'ALL' | 'GROUP' | 'AGENT';
  scope_targets: (number | string)[];
  channels: string[];
  condition_logic: 'OR' | 'AND';
  conditions: PolicyCondition[];
  action: 'AUDIT' | 'WARN' | 'MASK' | 'BLOCK' | 'QUARANTINE';
  exceptions: Record<string, unknown>;
  created_by: string;
  updated_at: string;
}

export interface PolicyRelease {
  version: number;
  bundle_sha256: string;
  hmac_signature: string;
  policy_count: number;
  rule_count: number;
  changelog: string;
  published_by: string;
  published_at: string;
}

export interface AgentGroup {
  id: number;
  name: string;
  department: string;
  description: string;
  agent_count?: number;
}

export interface EnrollmentToken {
  id: number;
  token: string;
  label: string;
  group_id: number | null;
  group_name: string;
  is_active: boolean;
  usage_count: number;
  expires_at: string | null;
}

export interface EndpointAgent {
  id: string;
  hostname: string;
  os_type: string;
  os_version: string;
  ip_address: string;
  agent_version: string;
  user_account: string;
  group_id: number | null;
  group_name: string;
  department: string;
  status: 'ONLINE' | 'OFFLINE' | 'ISOLATED';
  ws_connected: boolean;
  current_policy_version: number;
  target_policy_version: number;
  sync_status: 'SYNCED' | 'PENDING' | 'OUTDATED' | 'ERROR';
  sync_error: string;
  channels_status: Record<string, string>;
  metrics: Record<string, number>;
  last_heartbeat_at: string;
  registered_at: string;
}

export interface Incident {
  id: string;
  agent_id: string | null;
  agent_hostname: string;
  department: string;
  policy_id: number | null;
  policy_name: string;
  policy_version: number;
  compliance_template: string;
  channel: string;
  user_account: string;
  process_name: string;
  target_summary: string;
  action_taken: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  matched_entities: Array<{
    entity_code: string;
    entity_name: string;
    level: string;
    count: number;
    samples?: string[];
  }>;
  masked_evidence: string;
  reason: string;
  status: 'OPEN' | 'INVESTIGATING' | 'CONFIRMED' | 'FALSE_POSITIVE' | 'APPROVED';
  handler_note: string;
  handled_by: string | null;
  occurred_at: string;
}

export interface DashboardOverview {
  kpis: {
    total_agents: number;
    online_agents: number;
    synced_agents: number;
    sync_rate: number;
    latest_policy_version: number;
    total_policies: number;
    enabled_policies: number;
    enabled_rules: number;
    total_incidents: number;
    blocked_total: number;
    masked_total: number;
    open_high_risk: number;
  };
  trend: Array<{ date: string; blocked: number; masked: number; warn_audit: number }>;
  top_entities: Array<{ name: string; count: number }>;
  by_channel: Array<{ channel: string; count: number }>;
  by_department: Array<{ department: string; count: number }>;
  by_compliance: Array<{ framework: string; count: number }>;
  recent_incidents: Incident[];
}

export interface SandboxEvalResponse {
  matched: boolean;
  action: string;
  severity: string;
  policy_id: number | null;
  policy_name: string | null;
  policy_version: number;
  compliance_template: string | null;
  matched_rules: Array<{
    entity_code: string;
    entity_name: string;
    level: string;
    count: number;
    samples: string[];
  }>;
  masked_evidence: string;
  masked_content: string | null;
  reason: string;
  recorded_incident_id: string | null;
  filename?: string;
  detected_format?: string;
  detection?: {
    total_matches: number;
    highest_level: string;
    masked_text: string;
    elapsed_ms: number;
    matches: Array<{
      entity_code: string;
      entity_name: string;
      level: string;
      masked_value: string;
      confidence: number;
      context_snippet: string;
    }>;
  };
}
