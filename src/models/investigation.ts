/**
 * Enterprise Internal Hunting MCP - Investigation & Planning Models
 * 
 * These types define the investigation lifecycle:
 *   Intent → Plan → Execution → Correlation → Risk → Explanation
 */

import { SecurityEntity, EntityRelationship, TimeRange } from './entities';

// ─── Investigation Intent ────────────────────────────────────

export interface HuntIntent {
  raw_query: string;              // The analyst's natural language question
  parsed_entities: ParsedEntity[];// Entities extracted from the query
  investigation_type: InvestigationType;
  urgency: 'critical' | 'high' | 'medium' | 'low';
  scope: InvestigationScope;
}

export interface ParsedEntity {
  value: string;                  // "jsmith", "10.0.1.50", "T1059"
  type: 'username' | 'hostname' | 'ip' | 'domain' | 'hash' | 'detection_id' 
    | 'mitre_technique' | 'email' | 'file_path' | 'cve' | 'unknown';
  confidence: number;
}

export type InvestigationType =
  | 'alert_triage'               // "Is this alert real?"
  | 'threat_hunt'                // "Find lateral movement in the last 24h"
  | 'incident_investigation'     // "What happened with this compromise?"
  | 'entity_enrichment'          // "Tell me everything about this host"
  | 'attack_chain_analysis'      // "Is this part of a larger attack?"
  | 'blast_radius'               // "What's the impact scope?"
  | 'baseline_comparison'        // "Is this normal for this user?"
  | 'ioc_sweep';                 // "Has this hash been seen anywhere?"

export interface InvestigationScope {
  time_range: TimeRange;
  entity_types: SecurityEntity['entity_type'][];
  data_sources: string[];        // Which sources to query
  max_depth: number;             // How many hops for relationship traversal
}

// ─── Investigation Plan ──────────────────────────────────────

export interface InvestigationPlan {
  plan_id: string;
  intent: HuntIntent;
  created_at: string;
  steps: InvestigationStep[];
  estimated_duration_seconds: number;
  required_sources: string[];    // Sources that MUST be available
  optional_sources: string[];    // Nice-to-have sources
  dependencies: StepDependency[];// Which steps depend on which
  parallel_groups: string[][];   // Steps that can run in parallel
}

export interface InvestigationStep {
  step_id: string;
  sequence: number;
  description: string;           // Human-readable: "Query Falcon for detections on host X"
  source_id: string;             // Which connector to use
  tool_name: string;             // The MCP tool or API endpoint to call
  parameters: Record<string, unknown>;
  expected_entity_types: SecurityEntity['entity_type'][];
  timeout_seconds: number;
  required: boolean;             // Fail plan if this step fails?
  retry_count: number;
  fallback_step_id?: string;     // Alternative step if this one fails
}

export interface StepDependency {
  step_id: string;
  depends_on: string[];          // Step IDs that must complete first
  data_flow: DataFlowMapping[];  // How output from deps feeds into this step
}

export interface DataFlowMapping {
  from_step_id: string;
  from_field: string;            // JSONPath into the step result
  to_parameter: string;          // Parameter name in the dependent step
}

// ─── Execution Results ───────────────────────────────────────

export interface StepResult {
  step_id: string;
  source_id: string;
  status: 'success' | 'partial' | 'failed' | 'timeout' | 'skipped';
  started_at: string;
  completed_at: string;
  duration_ms: number;
  entities_found: SecurityEntity[];
  relationships_found: EntityRelationship[];
  raw_result_count: number;
  error?: string;
  warnings?: string[];
}

export interface InvestigationExecution {
  execution_id: string;
  plan_id: string;
  status: 'running' | 'completed' | 'partial' | 'failed';
  started_at: string;
  completed_at?: string;
  step_results: StepResult[];
  total_entities_found: number;
  total_relationships_found: number;
  sources_succeeded: string[];
  sources_failed: string[];
}

// ─── Correlation Results ─────────────────────────────────────

export interface CorrelationResult {
  correlation_id: string;
  execution_id: string;
  entity_graph: EntityGraphNode[];
  cross_source_links: CrossSourceLink[];
  temporal_chains: TemporalChain[];
  anomalies: Anomaly[];
}

export interface EntityGraphNode {
  entity: SecurityEntity;
  connections: {
    entity_id: string;
    relationship: EntityRelationship;
  }[];
  centrality_score: number;      // How connected is this entity (0-1)
  sources: string[];
}

export interface CrossSourceLink {
  link_id: string;
  entity_a_id: string;
  entity_a_source: string;
  entity_b_id: string;
  entity_b_source: string;
  link_type: string;             // "same_host", "same_user", "same_ip", etc.
  confidence: number;
  evidence: string[];
}

export interface TemporalChain {
  chain_id: string;
  events: TemporalEvent[];
  time_span: TimeRange;
  pattern: string;               // "credential_spray → lateral_movement → data_exfil"
  confidence: number;
}

export interface TemporalEvent {
  entity_id: string;
  entity_type: SecurityEntity['entity_type'];
  event_type: string;
  timestamp: string;
  source: string;
  description: string;
}

export interface Anomaly {
  anomaly_id: string;
  type: 'behavioral' | 'temporal' | 'volumetric' | 'geographic' | 'policy_violation';
  description: string;
  affected_entities: string[];
  baseline_value?: string;
  observed_value?: string;
  deviation_score: number;       // 0-100
  source: string;
}

// ─── Risk Assessment ─────────────────────────────────────────

export interface RiskAssessment {
  assessment_id: string;
  correlation_id: string;
  overall_risk_score: number;    // 0-100
  risk_level: 'critical' | 'high' | 'medium' | 'low' | 'informational';
  confidence: number;            // 0-100
  attack_stage?: MitreAttackStage;
  risk_factors: RiskFactor[];
  blast_radius: BlastRadius;
  recommended_actions: string[];
}

export type MitreAttackStage =
  | 'reconnaissance'
  | 'resource_development'
  | 'initial_access'
  | 'execution'
  | 'persistence'
  | 'privilege_escalation'
  | 'defense_evasion'
  | 'credential_access'
  | 'discovery'
  | 'lateral_movement'
  | 'collection'
  | 'command_and_control'
  | 'exfiltration'
  | 'impact';

export interface RiskFactor {
  factor_id: string;
  category: 'severity' | 'confidence' | 'asset_criticality' | 'user_privilege' 
    | 'anomaly' | 'historical' | 'threat_intel' | 'velocity';
  description: string;
  weight: number;                // 0-1, how much this factor contributes
  score: number;                 // 0-100
  evidence: string[];
  source: string;
}

export interface BlastRadius {
  affected_hosts: number;
  affected_identities: number;
  affected_applications: number;
  affected_data_assets: number;
  critical_assets_at_risk: string[];
  estimated_scope: 'isolated' | 'limited' | 'department' | 'cross_department' | 'organization_wide';
}

// ─── Explanation (Mandatory Output) ──────────────────────────

export interface HuntExplanation {
  explanation_id: string;
  investigation_id: string;
  
  // The analyst-facing narrative
  summary: string;               // One-paragraph TL;DR
  detailed_narrative: string;    // Full reasoning walkthrough
  
  // Evidence chain
  reasoning_steps: ReasoningStep[];
  
  // Structured findings
  risk_assessment: RiskAssessment;
  key_findings: KeyFinding[];
  
  // Provenance
  sources_consulted: SourceProvenance[];
  data_gaps: DataGap[];
  
  // Actionable output
  recommended_next_steps: string[];
  automated_actions_available: string[];
  
  // Metadata
  generated_at: string;
  generation_duration_ms: number;
}

export interface ReasoningStep {
  step_number: number;
  action: string;                // "Queried Falcon for host detections"
  result_summary: string;        // "Found 3 critical detections in 24h window"
  entities_involved: string[];
  source: string;
  confidence: number;
  led_to: string;               // "This triggered a pivot to Okta identity check"
}

export interface KeyFinding {
  finding_id: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'informational';
  title: string;
  description: string;
  evidence: string[];
  affected_entities: string[];
  mitre_mapping?: {
    tactic: string;
    technique: string;
    sub_technique?: string;
  };
}

export interface SourceProvenance {
  source_id: string;
  source_name: string;
  query_count: number;
  entities_returned: number;
  latency_ms: number;
  data_freshness: string;        // "real-time", "5 min delay", "1 hour batch"
  coverage: string;              // "full", "partial", "degraded"
}

export interface DataGap {
  gap_description: string;
  missing_source: string;
  impact_on_confidence: number;  // How much this gap reduces overall confidence
  mitigation: string;            // What we did instead
}
