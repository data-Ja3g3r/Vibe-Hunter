/**
 * Enterprise Internal Hunting MCP - Audit & Governance Models
 */

// ─── Audit Trail ─────────────────────────────────────────────

export interface AuditEntry {
  audit_id: string;
  timestamp: string;
  event_type: AuditEventType;
  actor: {
    user_id: string;
    username: string;
    source_ip?: string;
    client_id?: string;
  };
  action: {
    tool_name: string;
    operation: string;
    parameters: Record<string, unknown>;  // Sanitized - no raw credentials
  };
  result: {
    status: 'success' | 'failure' | 'partial';
    entities_accessed: number;
    sources_queried: string[];
    duration_ms: number;
    error?: string;
  };
  data_classification: string;
  investigation_id?: string;
  correlation_id: string;
}

export type AuditEventType =
  | 'hunt_plan_created'
  | 'hunt_executed'
  | 'source_queried'
  | 'entity_accessed'
  | 'entity_correlated'
  | 'risk_assessed'
  | 'explanation_generated'
  | 'source_registered'
  | 'source_health_check'
  | 'configuration_changed'
  | 'auth_attempt';

// ─── RBAC ────────────────────────────────────────────────────

export interface AccessPolicy {
  policy_id: string;
  role: string;                  // "soc_analyst_l1", "soc_analyst_l2", "hunt_lead", "admin"
  allowed_tools: string[];
  allowed_sources: string[];
  max_time_range_days: number;
  max_results_per_query: number;
  can_access_raw_data: boolean;
  data_classification_ceiling: string;
  rate_limit_per_hour: number;
}

// ─── Data Governance ─────────────────────────────────────────

export interface DataRetentionPolicy {
  entity_type: string;
  retention_days: number;
  anonymize_after_days: number;
  archive_after_days: number;
}

export interface DataLineage {
  entity_id: string;
  transformations: {
    step: string;
    input_source: string;
    output_format: string;
    timestamp: string;
  }[];
}
