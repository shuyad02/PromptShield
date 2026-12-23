export type PolicyAction = "ALLOW" | "WARN_AND_LOG" | "REDACT" | "BLOCK";

export interface User {
  id: string;
  org_id: string;
  email: string;
  full_name: string;
  role: "admin" | "security_analyst" | "developer";
  is_active: boolean;
}

export interface OverviewStats {
  total_requests: number;
  threats_blocked: number;
  secrets_redacted: number;
  pii_redacted: number;
  total_tokens: number;
  total_cost_usd: number;
  estimated_cost_saved_usd: number;
  avg_latency_ms: number;
  chain_valid: boolean;
  chain_length: number;
}

export interface TimeseriesPoint {
  date: string;
  iso_date: string;
  allowed: number;
  redacted: number;
  blocked: number;
  warned: number;
  total: number;
}

export interface TopPolicy {
  policy: string;
  count: number;
}

export interface ThreatEvent {
  id: string;
  sequence_number: number;
  action_taken: PolicyAction;
  risk_score: number;
  model: string | null;
  provider: string | null;
  triggered_policies: string[];
  redacted_prompt: string | null;
  created_at: string | null;
}

export interface Team {
  id: string;
  org_id: string;
  name: string;
  slug: string;
  description: string | null;
  monthly_budget_usd: number;
  monthly_token_limit: number;
  rpm_limit: number;
  primary_provider: string;
  fallback_provider: string;
}

export interface TeamUsage {
  team_id: string;
  team_name: string;
  used_tokens: number;
  monthly_token_limit: number;
  used_usd: number;
  monthly_budget_usd: number;
}

export interface VirtualKey {
  id: string;
  team_id: string;
  name: string;
  key_prefix: string;
  environment: string;
  scopes: string[];
  allowed_models: string[];
  allow_rehydration: boolean;
  rpm_limit: number;
  monthly_budget_usd: number;
  monthly_token_limit: number;
  is_active: boolean;
  last_used_at: string | null;
  created_at: string;
}

export interface Policy {
  id: string;
  team_id: string | null;
  name: string;
  description: string | null;
  enabled: boolean;
  priority: number;
  action: PolicyAction;
  conditions: {
    min_risk_score?: number;
    max_risk_score?: number;
    entity_types?: string[];
    categories?: string[];
    models?: string[];
    environments?: string[];
  };
}

export interface SimulateResult {
  decision: PolicyAction;
  reason: string;
  risk_score: number;
  redacted_prompt: string;
  findings: Array<{
    entity_type: string;
    category: string;
    severity: string;
    start: number;
    end: number;
    length: number;
    confidence: number;
    description: string;
  }>;
  injection_signals: Array<{
    rule_id: string;
    label: string;
    category: string;
    weight: number;
    matched_snippet: string;
    decoded_from: string | null;
  }>;
  triggered_policies: string[];
  placeholders: Record<string, string>;
  latency_ms: number;
}

export interface AuditLogItem {
  id: string;
  sequence_number: number;
  request_id: string;
  event_type: string;
  action_taken: PolicyAction;
  model: string | null;
  provider: string | null;
  risk_score: number;
  findings_summary: Array<Record<string, unknown>>;
  triggered_policies: string[];
  redacted_prompt: string | null;
  latency_ms: number;
  estimated_cost_usd: number;
  prev_hash: string;
  entry_hash: string;
  created_at: string | null;
}

export interface ChainVerification {
  valid: boolean;
  checked_entries: number;
  last_hash: string;
  tampered_record_id: string | null;
  tampered_sequence_number: number | null;
  reason: string | null;
  verified_at: string;
}
