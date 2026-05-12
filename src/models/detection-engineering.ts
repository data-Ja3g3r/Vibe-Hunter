/**
 * Enterprise Internal Hunting MCP - Detection Engineering Models
 * 
 * Data models for:
 *   1. Detection Tuning - FP reduction, threshold adjustment, exclusion management
 *   2. Detection Recommendation - Gap analysis, coverage suggestions
 *   3. Detection Engineering - Rule lifecycle (create, test, validate, deploy)
 *   4. Cost/Token Governance - API usage tracking, token consumption, cost attribution
 */

// ─── Detection Rule Lifecycle ───────────────────────────────────

export type DetectionStatus = 
  | 'draft'              // Initial creation
  | 'testing'            // Under validation
  | 'validated'          // Passed testing
  | 'deployed'           // Active in production
  | 'tuning'             // Being tuned for FP reduction
  | 'deprecated'         // No longer active
  | 'disabled';          // Temporarily disabled

export type DetectionLanguage = 'cql' | 'kql' | 'fql' | 'sigma' | 'yara' | 'splunk_spl' | 'eql' | 'custom';

export type DetectionSeverity = 'critical' | 'high' | 'medium' | 'low' | 'informational';

export interface DetectionRule {
  rule_id: string;
  name: string;
  description: string;
  
  // Rule content
  language: DetectionLanguage;
  query: string;                       // The actual detection query/rule
  query_version: number;               // Incremented on each edit
  
  // Classification
  severity: DetectionSeverity;
  confidence: number;                  // 0-100 expected true positive rate
  
  // MITRE mapping
  mitre_tactic: string;                // ATT&CK tactic shortName
  mitre_technique: string;             // e.g., T1059.001
  mitre_sub_technique?: string;
  
  // Metadata
  status: DetectionStatus;
  author: string;
  created_at: string;
  updated_at: string;
  deployed_at?: string;
  
  // Tuning state
  tuning_history: TuningRecord[];
  current_exclusions: DetectionExclusion[];
  false_positive_rate?: number;         // Measured FP rate (0-100)
  true_positive_rate?: number;          // Measured TP rate (0-100)
  
  // Performance
  avg_execution_ms?: number;
  events_per_day?: number;
  alerts_per_day?: number;
  
  // Testing
  test_cases: DetectionTestCase[];
  last_test_result?: TestResult;
  
  // Data source requirements
  required_data_sources: string[];
  required_fields: string[];
  
  // Tags & categorization
  tags: string[];
  platform: string[];                  // windows, linux, macos, cloud, etc.
  
  // Lifecycle
  review_date?: string;                // When to next review this rule
  expiry_date?: string;                // Auto-disable after this date
  depends_on?: string[];               // Other rule IDs this depends on
}

// ─── Detection Tuning ───────────────────────────────────────────

export interface TuningRecord {
  tuning_id: string;
  rule_id: string;
  timestamp: string;
  tuned_by: string;
  
  // What changed
  change_type: TuningChangeType;
  change_description: string;
  
  // Before/after
  previous_query: string;
  new_query: string;
  previous_exclusions: DetectionExclusion[];
  new_exclusions: DetectionExclusion[];
  
  // Impact
  fp_reduction_percent?: number;        // How much FP rate was reduced
  tp_impact_percent?: number;           // How much TP rate changed (negative = coverage loss)
  
  // Rationale
  rationale: string;
  evidence: string[];                   // References to FP examples
  
  // Rollback
  can_rollback: boolean;
  rollback_deadline?: string;           // After this date, rollback harder
}

export type TuningChangeType = 
  | 'exclusion_added'        // Added a scoped exclusion
  | 'exclusion_removed'      // Removed an exclusion
  | 'threshold_adjusted'     // Changed threshold/count
  | 'time_window_changed'    // Changed time window
  | 'field_filter_added'     // Added field-level filter
  | 'field_filter_removed'   // Removed field-level filter
  | 'logic_rewritten'        // Major logic rewrite
  | 'severity_changed'       // Changed severity level
  | 'scope_narrowed'         // Narrowed detection scope
  | 'scope_widened';         // Widened detection scope

export interface DetectionExclusion {
  exclusion_id: string;
  rule_id: string;
  
  // What to exclude
  field: string;                        // Field name to match
  operator: 'equals' | 'contains' | 'regex' | 'in_list' | 'cidr' | 'starts_with' | 'ends_with';
  value: string | string[];             // Value(s) to match
  
  // Scoping
  scope: ExclusionScope;
  
  // Governance
  created_by: string;
  created_at: string;
  expires_at?: string;                  // Time-boxed exclusion
  reason: string;
  approved_by?: string;
  
  // Monitoring
  hit_count: number;                    // How many times this exclusion fired
  last_hit?: string;
  is_active: boolean;
}

export interface ExclusionScope {
  // Context constraints - exclusion only applies when ALL match
  source_ips?: string[];
  destination_ips?: string[];
  usernames?: string[];
  hostnames?: string[];
  time_window?: {                       // Only exclude during these hours
    start_hour: number;                 // 0-23
    end_hour: number;
    timezone: string;
    days_of_week?: number[];            // 0=Sun, 6=Sat
  };
  environment?: string[];               // prod, staging, dev, etc.
}

export interface TuningRecommendation {
  recommendation_id: string;
  rule_id: string;
  
  // What to tune
  recommended_change: TuningChangeType;
  description: string;
  
  // Evidence
  fp_examples: FalsePositiveExample[];
  estimated_fp_reduction: number;       // 0-100
  estimated_tp_impact: number;          // 0-100 (0 = no impact on detection)
  
  // Suggested implementation
  suggested_exclusion?: DetectionExclusion;
  suggested_query_change?: string;
  
  // Priority
  priority: 'critical' | 'high' | 'medium' | 'low';
  confidence: number;                   // 0-100
  
  // Risk
  risk_of_over_tuning: string;
  monitoring_recommendation: string;
}

export interface FalsePositiveExample {
  example_id: string;
  timestamp: string;
  triggered_by: Record<string, unknown>;  // The event that triggered the FP
  reason_fp: string;                       // Why this is a false positive
  category: string;                        // service_account, scheduled_task, known_tool, etc.
  frequency: 'one_time' | 'recurring' | 'frequent';
}

// ─── Detection Recommendations (Gap Analysis) ───────────────────

export interface DetectionCoverageGap {
  gap_id: string;
  
  // What's missing
  mitre_tactic: string;
  mitre_technique: string;
  technique_name: string;
  
  // Current state
  current_coverage: CoverageLevel;
  desired_coverage: CoverageLevel;
  
  // Why it matters
  threat_relevance: 'critical' | 'high' | 'medium' | 'low';
  threat_actors_using: string[];         // Known threat groups using this technique
  recent_incidents: number;              // Times seen in incidents (last 90 days)
  
  // What's needed
  required_data_sources: string[];
  available_data_sources: string[];      // What we already have
  missing_data_sources: string[];        // What we'd need to add
  
  // Recommendation
  recommended_detection: DetectionRecommendationSuggestion;
  estimated_effort: 'trivial' | 'easy' | 'moderate' | 'complex' | 'research_required';
  
  // Priority scoring
  priority_score: number;               // 0-100 composite score
  priority_factors: PriorityFactor[];
}

export type CoverageLevel = 
  | 'none'               // No detection at all
  | 'minimal'            // Basic/noisy detection exists
  | 'partial'            // Some sub-techniques covered
  | 'good'              // Most sub-techniques covered, tuned
  | 'comprehensive';    // All variants covered, validated, low FP

export interface DetectionRecommendationSuggestion {
  suggestion_id: string;
  
  // What to build
  name: string;
  description: string;
  detection_approach: string;             // How to detect this
  
  // Implementation guidance
  suggested_language: DetectionLanguage;
  suggested_query_template: string;       // Template/skeleton query
  required_fields: string[];
  
  // Expected performance
  estimated_fp_rate: 'very_low' | 'low' | 'moderate' | 'high';
  estimated_detection_rate: number;       // 0-100
  
  // Testing guidance
  test_scenarios: string[];
  simulation_tools: string[];             // Atomic Red Team, Caldera, etc.
  
  // Cross-framework
  d3fend_techniques: string[];            // Defensive techniques to apply
  capec_patterns: string[];               // Attack patterns this detects
  nist_functions: string[];               // NIST CSF alignment
}

export interface PriorityFactor {
  factor: string;
  weight: number;                         // 0-1
  score: number;                          // 0-100
  reasoning: string;
}

export interface CoverageReport {
  report_id: string;
  generated_at: string;
  
  // Summary
  total_techniques_assessed: number;
  covered_techniques: number;
  partially_covered: number;
  uncovered_techniques: number;
  overall_coverage_percent: number;
  
  // By tactic
  tactic_coverage: TacticCoverage[];
  
  // Gaps ranked by priority
  top_gaps: DetectionCoverageGap[];
  
  // Existing detections
  existing_rules: DetectionRule[];
  
  // Recommendations
  recommendations: DetectionRecommendationSuggestion[];
  
  // Maturity assessment
  maturity_level: DetectionMaturityLevel;
  maturity_scores: MaturityScore[];
}

export type DetectionMaturityLevel = 
  | 'level_1_awareness'      // Know threats exist
  | 'level_2_detection'      // Have some detections
  | 'level_3_reliable'       // Detections fire consistently, low FP
  | 'level_4_optimized'      // Tuned, rapid response, continuous improvement
  | 'level_5_automated';     // Automated testing, deployment, feedback loops

export interface MaturityScore {
  dimension: string;
  score: number;                         // 0-100
  level: DetectionMaturityLevel;
  gaps: string[];
  recommendations: string[];
}

export interface TacticCoverage {
  tactic_id: string;
  tactic_name: string;
  total_techniques: number;
  covered: number;
  partially_covered: number;
  uncovered: number;
  coverage_percent: number;
  top_gap_technique?: string;
}

// ─── Detection Testing & Validation ─────────────────────────────

export interface DetectionTestCase {
  test_id: string;
  rule_id: string;
  name: string;
  description: string;
  
  // Test type
  test_type: 'true_positive' | 'true_negative' | 'performance' | 'edge_case';
  
  // Input
  test_event: Record<string, unknown>;   // Simulated event data
  
  // Expected outcome
  expected_result: 'should_trigger' | 'should_not_trigger';
  expected_severity?: DetectionSeverity;
  
  // Actual outcome (after running)
  actual_result?: 'triggered' | 'not_triggered' | 'error';
  execution_time_ms?: number;
  
  // Metadata
  created_by: string;
  created_at: string;
  last_run?: string;
  
  // Simulation reference
  atomic_red_team_id?: string;           // Atomic Red Team test ID
  caldera_ability_id?: string;           // Caldera ability ID
}

export interface TestResult {
  test_run_id: string;
  rule_id: string;
  run_at: string;
  run_by: string;
  
  // Results
  total_tests: number;
  passed: number;
  failed: number;
  errors: number;
  
  // Details
  test_results: TestCaseResult[];
  
  // Performance
  avg_execution_ms: number;
  max_execution_ms: number;
  
  // Verdict
  verdict: 'pass' | 'fail' | 'partial';
  blocking_issues: string[];
  warnings: string[];
}

export interface TestCaseResult {
  test_id: string;
  status: 'pass' | 'fail' | 'error' | 'skipped';
  expected: string;
  actual: string;
  execution_ms: number;
  error_message?: string;
}

// ─── Cost / Token Governance ────────────────────────────────────

export interface TokenUsageRecord {
  record_id: string;
  timestamp: string;
  
  // Who
  user_id: string;
  investigation_id?: string;
  correlation_id: string;
  
  // What
  source_id: string;                    // Which connector/source
  operation: string;                    // Which operation was called
  tool_name: string;                    // MCP tool or API endpoint
  
  // Usage metrics
  api_calls: number;                    // Number of API calls made
  tokens_consumed: number;              // Token count (for LLM-based sources)
  data_bytes_transferred: number;       // Bytes moved
  
  // Cost
  estimated_cost_usd: number;           // Estimated dollar cost
  cost_tier: CostTier;                  // Which pricing tier
  
  // Performance
  duration_ms: number;
  retry_count: number;
  
  // Context
  request_complexity: 'simple' | 'moderate' | 'complex' | 'heavy';
  cache_hit: boolean;
}

export type CostTier = 'free' | 'standard' | 'premium' | 'enterprise';

export interface CostBudget {
  budget_id: string;
  name: string;
  
  // Scope
  scope_type: 'global' | 'per_user' | 'per_source' | 'per_team' | 'per_investigation';
  scope_value?: string;                 // user_id, source_id, team_name, etc.
  
  // Limits
  period: 'hourly' | 'daily' | 'weekly' | 'monthly';
  max_api_calls: number;
  max_tokens: number;
  max_cost_usd: number;
  max_data_bytes: number;
  
  // Current usage
  current_api_calls: number;
  current_tokens: number;
  current_cost_usd: number;
  current_data_bytes: number;
  period_start: string;
  period_end: string;
  
  // Alerts
  alert_threshold_percent: number;       // Alert when usage hits this % (e.g., 80)
  hard_limit: boolean;                   // If true, block requests over budget
  
  // Status
  status: 'active' | 'warning' | 'exceeded' | 'blocked';
  last_alert_sent?: string;
}

export interface CostReport {
  report_id: string;
  generated_at: string;
  period: { start: string; end: string };
  
  // Summary
  total_api_calls: number;
  total_tokens: number;
  total_cost_usd: number;
  total_data_bytes: number;
  total_investigations: number;
  
  // Breakdown by source
  by_source: SourceCostBreakdown[];
  
  // Breakdown by user
  by_user: UserCostBreakdown[];
  
  // Breakdown by operation
  by_operation: OperationCostBreakdown[];
  
  // Trends
  daily_trend: DailyCostTrend[];
  
  // Anomalies
  cost_anomalies: CostAnomaly[];
  
  // Budget status
  budget_utilization: BudgetUtilization[];
  
  // Recommendations
  optimization_suggestions: CostOptimization[];
}

export interface SourceCostBreakdown {
  source_id: string;
  source_name: string;
  api_calls: number;
  tokens: number;
  cost_usd: number;
  data_bytes: number;
  avg_latency_ms: number;
  error_rate_percent: number;
  cost_per_call_usd: number;
}

export interface UserCostBreakdown {
  user_id: string;
  username: string;
  api_calls: number;
  tokens: number;
  cost_usd: number;
  investigations: number;
  avg_cost_per_investigation: number;
}

export interface OperationCostBreakdown {
  operation: string;
  source_id: string;
  call_count: number;
  total_tokens: number;
  total_cost_usd: number;
  avg_cost_per_call: number;
  avg_duration_ms: number;
  cache_hit_rate: number;
}

export interface DailyCostTrend {
  date: string;
  api_calls: number;
  tokens: number;
  cost_usd: number;
  investigations: number;
}

export interface CostAnomaly {
  anomaly_id: string;
  timestamp: string;
  type: 'spike' | 'unusual_source' | 'excessive_retries' | 'budget_breach' | 'unusual_pattern';
  description: string;
  affected_source?: string;
  affected_user?: string;
  expected_value: number;
  actual_value: number;
  deviation_percent: number;
  severity: 'critical' | 'high' | 'medium' | 'low';
}

export interface BudgetUtilization {
  budget_id: string;
  budget_name: string;
  utilization_percent: number;
  remaining_api_calls: number;
  remaining_tokens: number;
  remaining_cost_usd: number;
  projected_end_of_period: string;      // Will it exceed before period ends?
  projected_overage_usd: number;
}

export interface CostOptimization {
  optimization_id: string;
  type: 'caching' | 'batching' | 'source_switch' | 'query_simplification' | 'rate_limiting' | 'deduplication';
  description: string;
  estimated_savings_usd: number;
  estimated_savings_percent: number;
  implementation_effort: 'trivial' | 'easy' | 'moderate' | 'complex';
  risk: 'none' | 'low' | 'medium' | 'high';
}

// ─── Source Cost Configuration ──────────────────────────────────

export interface SourceCostConfig {
  source_id: string;
  
  // Pricing model
  pricing_model: 'per_call' | 'per_token' | 'per_byte' | 'flat_rate' | 'tiered';
  
  // Rates
  cost_per_api_call: number;             // USD per API call
  cost_per_1k_tokens: number;            // USD per 1000 tokens
  cost_per_gb: number;                   // USD per GB transferred
  flat_rate_monthly?: number;            // Monthly flat rate if applicable
  
  // Tiers (if tiered pricing)
  tiers?: CostTierConfig[];
  
  // Free tier
  free_calls_per_month: number;
  free_tokens_per_month: number;
  
  // Caching
  cache_enabled: boolean;
  cache_ttl_seconds: number;
  cache_hit_cost: number;                // Usually 0 or very low
}

export interface CostTierConfig {
  tier_name: string;
  min_calls: number;
  max_calls: number;
  cost_per_call: number;
}
