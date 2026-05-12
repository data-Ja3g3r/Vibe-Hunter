/**
 * Detection Tuning Engine
 * 
 * Deterministic engine for tuning existing detections:
 *   - False positive analysis and reduction
 *   - Threshold adjustment recommendations
 *   - Exclusion management (scoped, time-boxed, audited)
 *   - Tuning history tracking
 *   - Rollback capability
 *   - Tuning report generation
 * 
 * Design: No LLM calls. All tuning logic is rule-based and deterministic.
 */

import {
  DetectionRule,
  DetectionExclusion,
  TuningRecord,
  TuningChangeType,
  TuningRecommendation,
  FalsePositiveExample,
  ExclusionScope,
  DetectionSeverity,
} from '../models/detection-engineering';

// ─── Tuning Configuration ───────────────────────────────────────

interface TuningConfig {
  max_exclusions_per_rule: number;
  max_exclusion_ttl_days: number;
  min_fp_examples_for_tuning: number;
  auto_expire_exclusions: boolean;
  require_approval_for_scope_widening: boolean;
}

const DEFAULT_TUNING_CONFIG: TuningConfig = {
  max_exclusions_per_rule: 25,
  max_exclusion_ttl_days: 90,
  min_fp_examples_for_tuning: 3,
  auto_expire_exclusions: true,
  require_approval_for_scope_widening: true,
};

// ─── Detection Tuning Engine ────────────────────────────────────

export class DetectionTuningEngine {
  private rules: Map<string, DetectionRule> = new Map();
  private tuningHistory: TuningRecord[] = [];
  private config: TuningConfig;

  constructor(config?: Partial<TuningConfig>) {
    this.config = { ...DEFAULT_TUNING_CONFIG, ...config };
  }

  // ─── Rule Management ────────────────────────────────────────

  registerRule(rule: DetectionRule): void {
    this.rules.set(rule.rule_id, rule);
  }

  getRule(ruleId: string): DetectionRule | undefined {
    return this.rules.get(ruleId);
  }

  getAllRules(): DetectionRule[] {
    return Array.from(this.rules.values());
  }

  getRulesByStatus(status: DetectionRule['status']): DetectionRule[] {
    return this.getAllRules().filter(r => r.status === status);
  }

  getRulesByTechnique(techniqueId: string): DetectionRule[] {
    return this.getAllRules().filter(r => r.mitre_technique === techniqueId);
  }

  // ─── False Positive Analysis ────────────────────────────────

  analyzeFalsePositives(
    ruleId: string,
    fpExamples: FalsePositiveExample[]
  ): TuningRecommendation[] {
    const rule = this.rules.get(ruleId);
    if (!rule) return [];

    const recommendations: TuningRecommendation[] = [];

    // Group FPs by category
    const fpByCategory = this.groupByCategory(fpExamples);

    for (const [category, examples] of Object.entries(fpByCategory)) {
      if (examples.length < this.config.min_fp_examples_for_tuning) continue;

      const recommendation = this.generateTuningRecommendation(rule, category, examples);
      if (recommendation) {
        recommendations.push(recommendation);
      }
    }

    // Check for time-based patterns
    const timeBasedRec = this.analyzeTimePatterns(rule, fpExamples);
    if (timeBasedRec) recommendations.push(timeBasedRec);

    // Check for source-based patterns
    const sourceBasedRec = this.analyzeSourcePatterns(rule, fpExamples);
    if (sourceBasedRec) recommendations.push(sourceBasedRec);

    // Sort by priority
    return recommendations.sort((a, b) => {
      const priorityOrder = { critical: 0, high: 1, medium: 2, low: 3 };
      return priorityOrder[a.priority] - priorityOrder[b.priority];
    });
  }

  private groupByCategory(examples: FalsePositiveExample[]): Record<string, FalsePositiveExample[]> {
    const grouped: Record<string, FalsePositiveExample[]> = {};
    for (const ex of examples) {
      if (!grouped[ex.category]) grouped[ex.category] = [];
      grouped[ex.category].push(ex);
    }
    return grouped;
  }

  private generateTuningRecommendation(
    rule: DetectionRule,
    category: string,
    examples: FalsePositiveExample[]
  ): TuningRecommendation | null {
    // Determine change type and recommendation based on category
    const categoryStrategies: Record<string, {
      changeType: TuningChangeType;
      field: string;
      operator: DetectionExclusion['operator'];
      description: string;
    }> = {
      service_account: {
        changeType: 'exclusion_added',
        field: 'user.name',
        operator: 'regex',
        description: `Exclude service accounts matching pattern from ${rule.name}`,
      },
      scheduled_task: {
        changeType: 'exclusion_added',
        field: 'process.parent.name',
        operator: 'in_list',
        description: `Exclude scheduled task parent processes from ${rule.name}`,
      },
      known_tool: {
        changeType: 'exclusion_added',
        field: 'process.name',
        operator: 'in_list',
        description: `Exclude known legitimate tools from ${rule.name}`,
      },
      backup_operation: {
        changeType: 'time_window_changed',
        field: 'timestamp',
        operator: 'regex',
        description: `Add time-window exclusion for backup operations in ${rule.name}`,
      },
      monitoring_system: {
        changeType: 'exclusion_added',
        field: 'source.ip',
        operator: 'cidr',
        description: `Exclude monitoring system IPs from ${rule.name}`,
      },
      admin_activity: {
        changeType: 'scope_narrowed',
        field: 'user.roles',
        operator: 'in_list',
        description: `Scope ${rule.name} to non-admin activity during business hours`,
      },
    };

    const strategy = categoryStrategies[category] || {
      changeType: 'exclusion_added' as TuningChangeType,
      field: 'unknown',
      operator: 'equals' as DetectionExclusion['operator'],
      description: `Add exclusion for ${category} pattern in ${rule.name}`,
    };

    // Extract common values from FP examples
    const commonValues = this.extractCommonValues(examples, strategy.field);

    // Build the exclusion
    const suggestedExclusion: DetectionExclusion = {
      exclusion_id: `exc-${Date.now()}-${Math.random().toString(36).substr(2, 6)}`,
      rule_id: rule.rule_id,
      field: strategy.field,
      operator: strategy.operator,
      value: commonValues.length > 0 ? commonValues : [`${category}_pattern`],
      scope: this.buildExclusionScope(examples),
      created_by: 'tuning_engine',
      created_at: new Date().toISOString(),
      expires_at: this.calculateExpiryDate(),
      reason: `Auto-recommended: ${examples.length} FP examples in category '${category}'`,
      hit_count: 0,
      is_active: false, // Needs manual activation
    };

    // Estimate impact
    const fpReduction = Math.min(95, Math.round((examples.length / (rule.alerts_per_day || 10)) * 100));
    const tpImpact = this.estimateTPImpact(strategy.changeType, category);

    return {
      recommendation_id: `rec-${Date.now()}-${Math.random().toString(36).substr(2, 6)}`,
      rule_id: rule.rule_id,
      recommended_change: strategy.changeType,
      description: strategy.description,
      fp_examples: examples,
      estimated_fp_reduction: fpReduction,
      estimated_tp_impact: tpImpact,
      suggested_exclusion: suggestedExclusion,
      suggested_query_change: this.buildQueryModification(rule, strategy, commonValues),
      priority: this.calculateRecommendationPriority(examples, fpReduction, tpImpact),
      confidence: Math.min(95, examples.length * 15),
      risk_of_over_tuning: this.assessOverTuningRisk(rule, strategy.changeType, category),
      monitoring_recommendation: this.buildMonitoringRecommendation(rule, category),
    };
  }

  private extractCommonValues(examples: FalsePositiveExample[], field: string): string[] {
    const values = new Set<string>();
    for (const ex of examples) {
      const fieldParts = field.split('.');
      let value: unknown = ex.triggered_by;
      for (const part of fieldParts) {
        if (value && typeof value === 'object') {
          value = (value as Record<string, unknown>)[part];
        }
      }
      if (typeof value === 'string') values.add(value);
    }
    return Array.from(values).slice(0, 20); // Cap at 20 values
  }

  private buildExclusionScope(examples: FalsePositiveExample[]): ExclusionScope {
    const scope: ExclusionScope = {};
    
    // Try to extract common source IPs
    const ips = new Set<string>();
    const hosts = new Set<string>();
    
    for (const ex of examples) {
      const sourceIp = (ex.triggered_by as any)?.source?.ip;
      const hostname = (ex.triggered_by as any)?.host?.name;
      if (sourceIp) ips.add(sourceIp);
      if (hostname) hosts.add(hostname);
    }
    
    if (ips.size > 0 && ips.size <= 10) scope.source_ips = Array.from(ips);
    if (hosts.size > 0 && hosts.size <= 10) scope.hostnames = Array.from(hosts);
    
    return scope;
  }

  private calculateExpiryDate(): string {
    const expiry = new Date();
    expiry.setDate(expiry.getDate() + this.config.max_exclusion_ttl_days);
    return expiry.toISOString();
  }

  private estimateTPImpact(changeType: TuningChangeType, category: string): number {
    // Low-risk categories have minimal TP impact
    const lowRiskCategories = ['service_account', 'scheduled_task', 'monitoring_system', 'backup_operation'];
    if (lowRiskCategories.includes(category)) return 2; // 2% potential TP loss

    // Moderate risk
    if (changeType === 'scope_narrowed') return 10;
    if (changeType === 'threshold_adjusted') return 8;
    if (changeType === 'logic_rewritten') return 15;

    return 5;
  }

  private calculateRecommendationPriority(
    examples: FalsePositiveExample[],
    fpReduction: number,
    tpImpact: number
  ): 'critical' | 'high' | 'medium' | 'low' {
    const frequentFPs = examples.filter(e => e.frequency === 'frequent').length;
    
    if (frequentFPs > 5 && fpReduction > 50 && tpImpact < 5) return 'critical';
    if (examples.length > 10 && fpReduction > 30 && tpImpact < 10) return 'high';
    if (examples.length > 5 && fpReduction > 20) return 'medium';
    return 'low';
  }

  private assessOverTuningRisk(rule: DetectionRule, changeType: TuningChangeType, category: string): string {
    const existingExclusions = rule.current_exclusions.length;
    
    if (existingExclusions >= this.config.max_exclusions_per_rule * 0.8) {
      return `HIGH: Rule already has ${existingExclusions} exclusions (max ${this.config.max_exclusions_per_rule}). Consider rewriting detection logic instead.`;
    }
    
    if (changeType === 'scope_narrowed') {
      return `MEDIUM: Narrowing scope may miss variants of ${category}. Monitor for 14 days after applying.`;
    }
    
    if (changeType === 'logic_rewritten') {
      return `HIGH: Logic rewrite may introduce gaps. Requires full test suite execution before deployment.`;
    }
    
    return `LOW: Scoped exclusion for '${category}' pattern. Time-boxed to ${this.config.max_exclusion_ttl_days} days.`;
  }

  private buildMonitoringRecommendation(rule: DetectionRule, category: string): string {
    return `After tuning, run the following for 14 days: ` +
      `1) Monitor rule.alerts_per_day — should decrease by expected FP reduction. ` +
      `2) Check for new TP misses by comparing with known-attack simulations. ` +
      `3) Review exclusion hit_count daily — high hits confirm tuning is working. ` +
      `4) Category '${category}' events should no longer trigger rule '${rule.name}'.`;
  }

  private buildQueryModification(
    rule: DetectionRule,
    strategy: { changeType: TuningChangeType; field: string; operator: string },
    values: string[]
  ): string | undefined {
    if (values.length === 0) return undefined;

    // Generate CQL-style exclusion clause
    if (rule.language === 'cql') {
      if (strategy.operator === 'in_list' && values.length > 1) {
        return `| ${strategy.field} != in(values=[${values.map(v => `"${v}"`).join(', ')}])`;
      }
      if (strategy.operator === 'regex') {
        return `| ${strategy.field} != /^(${values.join('|')})/`;
      }
      if (strategy.operator === 'cidr') {
        return `| !cidr(field="${strategy.field}", subnet="${values[0]}/24")`;
      }
      return `| ${strategy.field} != "${values[0]}"`;
    }

    // KQL-style
    if (rule.language === 'kql') {
      if (values.length > 1) {
        return `| where ${strategy.field} !in (${values.map(v => `"${v}"`).join(', ')})`;
      }
      return `| where ${strategy.field} != "${values[0]}"`;
    }

    return undefined;
  }

  // ─── Time Pattern Analysis ──────────────────────────────────

  private analyzeTimePatterns(
    rule: DetectionRule,
    examples: FalsePositiveExample[]
  ): TuningRecommendation | null {
    if (examples.length < 5) return null;

    // Check if FPs cluster around specific hours
    const hourCounts: number[] = new Array(24).fill(0);
    for (const ex of examples) {
      const hour = new Date(ex.timestamp).getUTCHours();
      hourCounts[hour]++;
    }

    const totalFPs = examples.length;
    const maxHourFPs = Math.max(...hourCounts);
    const peakHour = hourCounts.indexOf(maxHourFPs);

    // If >50% of FPs happen in a 3-hour window, recommend time exclusion
    const windowFPs = hourCounts[peakHour] + 
      hourCounts[(peakHour + 1) % 24] + 
      hourCounts[(peakHour + 2) % 24];

    if (windowFPs / totalFPs < 0.5) return null;

    const startHour = peakHour;
    const endHour = (peakHour + 3) % 24;

    return {
      recommendation_id: `rec-time-${Date.now()}`,
      rule_id: rule.rule_id,
      recommended_change: 'time_window_changed',
      description: `${Math.round(windowFPs / totalFPs * 100)}% of FPs occur between ${startHour}:00-${endHour}:00 UTC. Consider adding time-window exclusion.`,
      fp_examples: examples.filter(ex => {
        const h = new Date(ex.timestamp).getUTCHours();
        return h >= startHour && h < endHour;
      }),
      estimated_fp_reduction: Math.round(windowFPs / totalFPs * 100),
      estimated_tp_impact: 8, // Time exclusions carry moderate risk
      suggested_exclusion: {
        exclusion_id: `exc-time-${Date.now()}`,
        rule_id: rule.rule_id,
        field: 'timestamp',
        operator: 'regex',
        value: `.*T(${String(startHour).padStart(2, '0')}|${String((startHour + 1) % 24).padStart(2, '0')}|${String((startHour + 2) % 24).padStart(2, '0')}):.*`,
        scope: {
          time_window: {
            start_hour: startHour,
            end_hour: endHour,
            timezone: 'UTC',
          },
        },
        created_by: 'tuning_engine',
        created_at: new Date().toISOString(),
        expires_at: this.calculateExpiryDate(),
        reason: `Time-based FP pattern: ${windowFPs}/${totalFPs} FPs in ${startHour}:00-${endHour}:00 UTC window`,
        hit_count: 0,
        is_active: false,
      },
      priority: windowFPs / totalFPs > 0.7 ? 'high' : 'medium',
      confidence: Math.min(90, Math.round(windowFPs / totalFPs * 100)),
      risk_of_over_tuning: `MEDIUM: Time-window exclusions can miss attacks that deliberately occur during these hours. Maintain a separate alerting rule without time filter at lower severity.`,
      monitoring_recommendation: `Monitor for any TPs that occur in the ${startHour}:00-${endHour}:00 window over next 14 days.`,
    };
  }

  // ─── Source Pattern Analysis ────────────────────────────────

  private analyzeSourcePatterns(
    rule: DetectionRule,
    examples: FalsePositiveExample[]
  ): TuningRecommendation | null {
    if (examples.length < 3) return null;

    // Check if FPs come from specific source IPs
    const sourceCounts: Record<string, number> = {};
    for (const ex of examples) {
      const ip = (ex.triggered_by as any)?.source?.ip || (ex.triggered_by as any)?.src_ip;
      if (ip) {
        sourceCounts[ip] = (sourceCounts[ip] || 0) + 1;
      }
    }

    const entries = Object.entries(sourceCounts).sort((a, b) => b[1] - a[1]);
    if (entries.length === 0) return null;

    // If top source accounts for >40% of FPs
    const [topIp, topCount] = entries[0];
    if (topCount / examples.length < 0.4) return null;

    return {
      recommendation_id: `rec-source-${Date.now()}`,
      rule_id: rule.rule_id,
      recommended_change: 'exclusion_added',
      description: `Source IP ${topIp} accounts for ${Math.round(topCount / examples.length * 100)}% of FPs. Likely a monitoring or scanning system.`,
      fp_examples: examples.filter(ex => {
        const ip = (ex.triggered_by as any)?.source?.ip || (ex.triggered_by as any)?.src_ip;
        return ip === topIp;
      }),
      estimated_fp_reduction: Math.round(topCount / examples.length * 100),
      estimated_tp_impact: 3,
      suggested_exclusion: {
        exclusion_id: `exc-src-${Date.now()}`,
        rule_id: rule.rule_id,
        field: 'source.ip',
        operator: 'equals',
        value: topIp,
        scope: { source_ips: [topIp] },
        created_by: 'tuning_engine',
        created_at: new Date().toISOString(),
        expires_at: this.calculateExpiryDate(),
        reason: `Source IP ${topIp} generates ${topCount}/${examples.length} FPs — likely scanning/monitoring system`,
        hit_count: 0,
        is_active: false,
      },
      priority: topCount > 10 ? 'high' : 'medium',
      confidence: Math.min(85, topCount * 10),
      risk_of_over_tuning: `LOW: Single-IP exclusion is highly scoped. Verify ${topIp} is a known infrastructure IP before applying.`,
      monitoring_recommendation: `Verify ${topIp} ownership. After exclusion, monitor for any legitimate threat traffic from this IP.`,
    };
  }

  // ─── Apply Tuning ──────────────────────────────────────────

  applyTuning(
    ruleId: string,
    recommendation: TuningRecommendation,
    appliedBy: string
  ): TuningRecord | null {
    const rule = this.rules.get(ruleId);
    if (!rule) return null;

    // Create tuning record
    const record: TuningRecord = {
      tuning_id: `tune-${Date.now()}-${Math.random().toString(36).substr(2, 6)}`,
      rule_id: ruleId,
      timestamp: new Date().toISOString(),
      tuned_by: appliedBy,
      change_type: recommendation.recommended_change,
      change_description: recommendation.description,
      previous_query: rule.query,
      new_query: recommendation.suggested_query_change 
        ? `${rule.query}\n${recommendation.suggested_query_change}` 
        : rule.query,
      previous_exclusions: [...rule.current_exclusions],
      new_exclusions: recommendation.suggested_exclusion 
        ? [...rule.current_exclusions, { ...recommendation.suggested_exclusion, is_active: true }]
        : [...rule.current_exclusions],
      fp_reduction_percent: recommendation.estimated_fp_reduction,
      tp_impact_percent: recommendation.estimated_tp_impact,
      rationale: recommendation.description,
      evidence: recommendation.fp_examples.map(e => e.example_id),
      can_rollback: true,
      rollback_deadline: this.calculateExpiryDate(),
    };

    // Apply changes to the rule
    if (recommendation.suggested_query_change) {
      rule.query = record.new_query;
      rule.query_version++;
    }
    if (recommendation.suggested_exclusion) {
      rule.current_exclusions.push({ ...recommendation.suggested_exclusion, is_active: true });
    }
    
    rule.tuning_history.push(record);
    rule.updated_at = new Date().toISOString();
    rule.status = 'tuning';

    this.tuningHistory.push(record);
    return record;
  }

  // ─── Rollback Tuning ───────────────────────────────────────

  rollbackTuning(tuningId: string, rolledBackBy: string): boolean {
    const record = this.tuningHistory.find(r => r.tuning_id === tuningId);
    if (!record || !record.can_rollback) return false;

    const rule = this.rules.get(record.rule_id);
    if (!rule) return false;

    // Restore previous state
    rule.query = record.previous_query;
    rule.current_exclusions = [...record.previous_exclusions];
    rule.query_version++;
    rule.updated_at = new Date().toISOString();

    // Mark record as rolled back
    record.can_rollback = false;
    record.change_description = `[ROLLED BACK by ${rolledBackBy}] ${record.change_description}`;

    return true;
  }

  // ─── Exclusion Management ──────────────────────────────────

  addExclusion(ruleId: string, exclusion: Omit<DetectionExclusion, 'exclusion_id' | 'hit_count' | 'is_active'>): DetectionExclusion | null {
    const rule = this.rules.get(ruleId);
    if (!rule) return null;

    if (rule.current_exclusions.length >= this.config.max_exclusions_per_rule) {
      return null; // At limit
    }

    const fullExclusion: DetectionExclusion = {
      ...exclusion,
      exclusion_id: `exc-${Date.now()}-${Math.random().toString(36).substr(2, 6)}`,
      hit_count: 0,
      is_active: true,
    };

    rule.current_exclusions.push(fullExclusion);
    rule.updated_at = new Date().toISOString();
    return fullExclusion;
  }

  removeExclusion(ruleId: string, exclusionId: string): boolean {
    const rule = this.rules.get(ruleId);
    if (!rule) return false;

    const idx = rule.current_exclusions.findIndex(e => e.exclusion_id === exclusionId);
    if (idx === -1) return false;

    rule.current_exclusions.splice(idx, 1);
    rule.updated_at = new Date().toISOString();
    return true;
  }

  getExpiredExclusions(): { rule_id: string; exclusion: DetectionExclusion }[] {
    const expired: { rule_id: string; exclusion: DetectionExclusion }[] = [];
    const now = new Date().toISOString();

    for (const rule of this.rules.values()) {
      for (const exclusion of rule.current_exclusions) {
        if (exclusion.expires_at && exclusion.expires_at < now && exclusion.is_active) {
          expired.push({ rule_id: rule.rule_id, exclusion });
        }
      }
    }

    return expired;
  }

  cleanExpiredExclusions(): number {
    const expired = this.getExpiredExclusions();
    for (const { rule_id, exclusion } of expired) {
      exclusion.is_active = false;
    }
    return expired.length;
  }

  // ─── Severity Adjustment ───────────────────────────────────

  recommendSeverityAdjustment(ruleId: string): {
    current: DetectionSeverity;
    recommended: DetectionSeverity;
    reason: string;
  } | null {
    const rule = this.rules.get(ruleId);
    if (!rule) return null;

    const fpRate = rule.false_positive_rate || 0;
    const tpRate = rule.true_positive_rate || 100;
    const alertsPerDay = rule.alerts_per_day || 0;

    // If FP rate is very high, consider lowering severity
    if (fpRate > 80 && rule.severity !== 'informational') {
      const severityOrder: DetectionSeverity[] = ['critical', 'high', 'medium', 'low', 'informational'];
      const currentIdx = severityOrder.indexOf(rule.severity);
      const newSeverity = severityOrder[Math.min(currentIdx + 1, 4)];
      return {
        current: rule.severity,
        recommended: newSeverity,
        reason: `FP rate is ${fpRate}% — too noisy for ${rule.severity} severity. Recommend lowering to ${newSeverity} until tuned.`,
      };
    }

    // If TP rate is very high and severity is low, consider raising
    if (tpRate > 90 && fpRate < 10 && (rule.severity === 'low' || rule.severity === 'informational')) {
      return {
        current: rule.severity,
        recommended: 'medium',
        reason: `TP rate is ${tpRate}% with only ${fpRate}% FP — this is a reliable detection. Recommend raising severity.`,
      };
    }

    return null;
  }

  // ─── Threshold Recommendations ─────────────────────────────

  recommendThresholdAdjustment(ruleId: string, currentThreshold: number, eventCounts: number[]): {
    current_threshold: number;
    recommended_threshold: number;
    reason: string;
    estimated_fp_reduction: number;
  } | null {
    const rule = this.rules.get(ruleId);
    if (!rule || eventCounts.length < 7) return null;

    // Calculate statistics
    const sorted = [...eventCounts].sort((a, b) => a - b);
    const median = sorted[Math.floor(sorted.length / 2)];
    const p95 = sorted[Math.floor(sorted.length * 0.95)];
    const p99 = sorted[Math.floor(sorted.length * 0.99)];
    const mean = eventCounts.reduce((a, b) => a + b, 0) / eventCounts.length;
    const stdDev = Math.sqrt(eventCounts.reduce((sum, x) => sum + Math.pow(x - mean, 2), 0) / eventCounts.length);

    // If current threshold is below p95, many events are triggering
    if (currentThreshold < p95) {
      const newThreshold = Math.ceil(p95 + stdDev);
      const eventsAboveNew = eventCounts.filter(c => c > newThreshold).length;
      const eventsAboveCurrent = eventCounts.filter(c => c > currentThreshold).length;
      const fpReduction = eventsAboveCurrent > 0 
        ? Math.round((1 - eventsAboveNew / eventsAboveCurrent) * 100) 
        : 0;

      return {
        current_threshold: currentThreshold,
        recommended_threshold: newThreshold,
        reason: `Current threshold (${currentThreshold}) is below p95 (${p95}). Raising to ${newThreshold} (p95 + 1σ) would reduce noise while catching true anomalies.`,
        estimated_fp_reduction: fpReduction,
      };
    }

    return null;
  }

  // ─── Tuning Report Generation ──────────────────────────────

  generateTuningReport(ruleId: string): TuningReport | null {
    const rule = this.rules.get(ruleId);
    if (!rule) return null;

    const recentTuning = rule.tuning_history.slice(-10); // Last 10 tuning records

    return {
      rule_id: ruleId,
      rule_name: rule.name,
      generated_at: new Date().toISOString(),
      
      current_state: {
        status: rule.status,
        severity: rule.severity,
        query_version: rule.query_version,
        active_exclusions: rule.current_exclusions.filter(e => e.is_active).length,
        total_exclusions: rule.current_exclusions.length,
        false_positive_rate: rule.false_positive_rate,
        true_positive_rate: rule.true_positive_rate,
        alerts_per_day: rule.alerts_per_day,
      },

      tuning_history_summary: {
        total_tuning_actions: rule.tuning_history.length,
        recent_actions: recentTuning.map(t => ({
          tuning_id: t.tuning_id,
          timestamp: t.timestamp,
          change_type: t.change_type,
          description: t.change_description,
          tuned_by: t.tuned_by,
          fp_reduction: t.fp_reduction_percent,
        })),
      },

      exclusion_health: {
        active: rule.current_exclusions.filter(e => e.is_active).length,
        expired: rule.current_exclusions.filter(e => !e.is_active).length,
        expiring_soon: rule.current_exclusions.filter(e => {
          if (!e.expires_at || !e.is_active) return false;
          const daysToExpiry = (new Date(e.expires_at).getTime() - Date.now()) / (1000 * 60 * 60 * 24);
          return daysToExpiry <= 7;
        }).length,
        zero_hit_exclusions: rule.current_exclusions.filter(e => e.is_active && e.hit_count === 0).length,
      },

      recommendations: [],
      overall_health: this.assessRuleHealth(rule),
    };
  }

  private assessRuleHealth(rule: DetectionRule): 'healthy' | 'needs_attention' | 'critical' {
    const fpRate = rule.false_positive_rate || 0;
    const exclusionCount = rule.current_exclusions.filter(e => e.is_active).length;
    
    if (fpRate > 70 || exclusionCount >= this.config.max_exclusions_per_rule * 0.9) return 'critical';
    if (fpRate > 40 || exclusionCount >= this.config.max_exclusions_per_rule * 0.6) return 'needs_attention';
    return 'healthy';
  }

  // ─── Stats ─────────────────────────────────────────────────

  getStats(): TuningStats {
    const allRules = this.getAllRules();
    const activeExclusions = allRules.reduce((sum, r) => sum + r.current_exclusions.filter(e => e.is_active).length, 0);

    return {
      total_rules: allRules.length,
      rules_by_status: this.countByField(allRules, 'status'),
      total_tuning_actions: this.tuningHistory.length,
      active_exclusions: activeExclusions,
      rules_needing_attention: allRules.filter(r => this.assessRuleHealth(r) !== 'healthy').length,
      avg_false_positive_rate: this.avgField(allRules, 'false_positive_rate'),
      avg_true_positive_rate: this.avgField(allRules, 'true_positive_rate'),
    };
  }

  private countByField(rules: DetectionRule[], field: keyof DetectionRule): Record<string, number> {
    const counts: Record<string, number> = {};
    for (const rule of rules) {
      const val = String(rule[field]);
      counts[val] = (counts[val] || 0) + 1;
    }
    return counts;
  }

  private avgField(rules: DetectionRule[], field: 'false_positive_rate' | 'true_positive_rate'): number {
    const withField = rules.filter(r => r[field] !== undefined);
    if (withField.length === 0) return 0;
    return Math.round(withField.reduce((sum, r) => sum + (r[field] || 0), 0) / withField.length);
  }
}

// ─── Types ──────────────────────────────────────────────────────

export interface TuningReport {
  rule_id: string;
  rule_name: string;
  generated_at: string;
  current_state: {
    status: DetectionRule['status'];
    severity: DetectionSeverity;
    query_version: number;
    active_exclusions: number;
    total_exclusions: number;
    false_positive_rate?: number;
    true_positive_rate?: number;
    alerts_per_day?: number;
  };
  tuning_history_summary: {
    total_tuning_actions: number;
    recent_actions: {
      tuning_id: string;
      timestamp: string;
      change_type: TuningChangeType;
      description: string;
      tuned_by: string;
      fp_reduction?: number;
    }[];
  };
  exclusion_health: {
    active: number;
    expired: number;
    expiring_soon: number;
    zero_hit_exclusions: number;
  };
  recommendations: TuningRecommendation[];
  overall_health: 'healthy' | 'needs_attention' | 'critical';
}

export interface TuningStats {
  total_rules: number;
  rules_by_status: Record<string, number>;
  total_tuning_actions: number;
  active_exclusions: number;
  rules_needing_attention: number;
  avg_false_positive_rate: number;
  avg_true_positive_rate: number;
}
