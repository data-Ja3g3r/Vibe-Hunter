/**
 * Cost/Token Governance Layer
 * 
 * Enhanced audit system that tracks:
 *   - API calls per source/operation/user
 *   - Token consumption (for LLM-based sources)
 *   - Cost attribution per operation/investigation
 *   - Budget limits and alerts
 *   - Usage dashboards and reports
 *   - Cost anomaly detection
 *   - Optimization suggestions
 * 
 * Integrates with the existing AuditLogger to add cost tracking
 * without breaking existing audit functionality.
 */

import {
  TokenUsageRecord,
  CostBudget,
  CostReport,
  SourceCostBreakdown,
  UserCostBreakdown,
  OperationCostBreakdown,
  DailyCostTrend,
  CostAnomaly,
  BudgetUtilization,
  CostOptimization,
  SourceCostConfig,
  CostTier,
} from '../models/detection-engineering';
import { AuditEntry, AuditEventType } from '../models/audit';

// ─── Default Source Cost Configurations ─────────────────────────

const DEFAULT_SOURCE_COSTS: Record<string, SourceCostConfig> = {
  'falcon-mcp': {
    source_id: 'falcon-mcp',
    pricing_model: 'per_call',
    cost_per_api_call: 0.001,
    cost_per_1k_tokens: 0,
    cost_per_gb: 0.01,
    free_calls_per_month: 10000,
    free_tokens_per_month: 0,
    cache_enabled: true,
    cache_ttl_seconds: 300,
    cache_hit_cost: 0,
  },
  'okta-mcp': {
    source_id: 'okta-mcp',
    pricing_model: 'per_call',
    cost_per_api_call: 0.0005,
    cost_per_1k_tokens: 0,
    cost_per_gb: 0.005,
    free_calls_per_month: 50000,
    free_tokens_per_month: 0,
    cache_enabled: true,
    cache_ttl_seconds: 60,
    cache_hit_cost: 0,
  },
  'azure-kql-mcp': {
    source_id: 'azure-kql-mcp',
    pricing_model: 'per_call',
    cost_per_api_call: 0.005,
    cost_per_1k_tokens: 0,
    cost_per_gb: 0.02,
    free_calls_per_month: 5000,
    free_tokens_per_month: 0,
    cache_enabled: true,
    cache_ttl_seconds: 120,
    cache_hit_cost: 0,
  },
  'ngsiem-connector': {
    source_id: 'ngsiem-connector',
    pricing_model: 'per_call',
    cost_per_api_call: 0.002,
    cost_per_1k_tokens: 0,
    cost_per_gb: 0.015,
    free_calls_per_month: 20000,
    free_tokens_per_month: 0,
    cache_enabled: true,
    cache_ttl_seconds: 180,
    cache_hit_cost: 0,
  },
  'databricks-mcp': {
    source_id: 'databricks-mcp',
    pricing_model: 'per_call',
    cost_per_api_call: 0.01,
    cost_per_1k_tokens: 0,
    cost_per_gb: 0.05,
    free_calls_per_month: 2000,
    free_tokens_per_month: 0,
    cache_enabled: true,
    cache_ttl_seconds: 600,
    cache_hit_cost: 0,
  },
  'rest-api-generic': {
    source_id: 'rest-api-generic',
    pricing_model: 'per_call',
    cost_per_api_call: 0.0001,
    cost_per_1k_tokens: 0,
    cost_per_gb: 0.001,
    free_calls_per_month: 100000,
    free_tokens_per_month: 0,
    cache_enabled: false,
    cache_ttl_seconds: 0,
    cache_hit_cost: 0,
  },
  'charlotte-ai': {
    source_id: 'charlotte-ai',
    pricing_model: 'per_call',
    cost_per_api_call: 0.008,
    cost_per_1k_tokens: 0.003,
    cost_per_gb: 0.02,
    free_calls_per_month: 2000,
    free_tokens_per_month: 500000,
    cache_enabled: true,
    cache_ttl_seconds: 600,
    cache_hit_cost: 0,
  },
  'paloalto-cortex': {
    source_id: 'paloalto-cortex',
    pricing_model: 'per_call',
    cost_per_api_call: 0.002,
    cost_per_1k_tokens: 0,
    cost_per_gb: 0.015,
    free_calls_per_month: 15000,
    free_tokens_per_month: 0,
    cache_enabled: true,
    cache_ttl_seconds: 120,
    cache_hit_cost: 0,
  },
};

// ─── Cost/Token Governance Engine ───────────────────────────────

export class CostGovernanceEngine {
  private usageRecords: TokenUsageRecord[] = [];
  private budgets: Map<string, CostBudget> = new Map();
  private sourceCosts: Map<string, SourceCostConfig> = new Map();
  private maxRecords: number = 500000;
  private anomalyThreshold: number = 3.0; // Standard deviations for anomaly detection

  constructor() {
    // Load default source cost configs
    for (const [id, config] of Object.entries(DEFAULT_SOURCE_COSTS)) {
      this.sourceCosts.set(id, config);
    }
  }

  // ─── Usage Tracking ────────────────────────────────────────

  trackUsage(params: TrackUsageParams): TokenUsageRecord {
    const sourceConfig = this.sourceCosts.get(params.source_id) || DEFAULT_SOURCE_COSTS['rest-api-generic'];
    
    // Calculate estimated cost
    const estimatedCost = this.calculateCost(params, sourceConfig);
    const costTier = this.determineCostTier(params.source_id);

    const record: TokenUsageRecord = {
      record_id: `usage-${Date.now()}-${Math.random().toString(36).substr(2, 8)}`,
      timestamp: new Date().toISOString(),
      user_id: params.user_id,
      investigation_id: params.investigation_id,
      correlation_id: params.correlation_id,
      source_id: params.source_id,
      operation: params.operation,
      tool_name: params.tool_name,
      api_calls: params.api_calls || 1,
      tokens_consumed: params.tokens_consumed || 0,
      data_bytes_transferred: params.data_bytes || 0,
      estimated_cost_usd: estimatedCost,
      cost_tier: costTier,
      duration_ms: params.duration_ms,
      retry_count: params.retry_count || 0,
      request_complexity: params.complexity || 'simple',
      cache_hit: params.cache_hit || false,
    };

    this.usageRecords.push(record);

    // Ring buffer
    if (this.usageRecords.length > this.maxRecords) {
      this.usageRecords = this.usageRecords.slice(-this.maxRecords);
    }

    // Update budget utilization
    this.updateBudgets(record);

    return record;
  }

  private calculateCost(params: TrackUsageParams, config: SourceCostConfig): number {
    if (params.cache_hit) return config.cache_hit_cost;

    let cost = 0;
    
    // Per-call cost
    cost += (params.api_calls || 1) * config.cost_per_api_call;
    
    // Per-token cost
    if (params.tokens_consumed) {
      cost += (params.tokens_consumed / 1000) * config.cost_per_1k_tokens;
    }
    
    // Per-byte cost
    if (params.data_bytes) {
      cost += (params.data_bytes / (1024 * 1024 * 1024)) * config.cost_per_gb;
    }

    return Math.round(cost * 1000000) / 1000000; // 6 decimal places
  }

  private determineCostTier(sourceId: string): CostTier {
    const config = this.sourceCosts.get(sourceId);
    if (!config) return 'standard';

    // Check if within free tier
    const monthlyUsage = this.getMonthlyUsageForSource(sourceId);
    if (monthlyUsage.api_calls <= config.free_calls_per_month) return 'free';
    
    return 'standard';
  }

  private getMonthlyUsageForSource(sourceId: string): { api_calls: number; tokens: number } {
    const now = new Date();
    const monthStart = new Date(now.getFullYear(), now.getMonth(), 1).toISOString();
    
    const monthlyRecords = this.usageRecords.filter(r => 
      r.source_id === sourceId && r.timestamp >= monthStart
    );

    return {
      api_calls: monthlyRecords.reduce((s, r) => s + r.api_calls, 0),
      tokens: monthlyRecords.reduce((s, r) => s + r.tokens_consumed, 0),
    };
  }

  // ─── Budget Management ─────────────────────────────────────

  createBudget(params: CreateBudgetParams): CostBudget {
    const now = new Date();
    const periodEnd = this.calculatePeriodEnd(now, params.period);

    const budget: CostBudget = {
      budget_id: `budget-${Date.now()}-${Math.random().toString(36).substr(2, 6)}`,
      name: params.name,
      scope_type: params.scope_type,
      scope_value: params.scope_value,
      period: params.period,
      max_api_calls: params.max_api_calls,
      max_tokens: params.max_tokens,
      max_cost_usd: params.max_cost_usd,
      max_data_bytes: params.max_data_bytes || Infinity,
      current_api_calls: 0,
      current_tokens: 0,
      current_cost_usd: 0,
      current_data_bytes: 0,
      period_start: now.toISOString(),
      period_end: periodEnd.toISOString(),
      alert_threshold_percent: params.alert_threshold_percent || 80,
      hard_limit: params.hard_limit || false,
      status: 'active',
    };

    this.budgets.set(budget.budget_id, budget);
    return budget;
  }

  private calculatePeriodEnd(start: Date, period: CostBudget['period']): Date {
    const end = new Date(start);
    switch (period) {
      case 'hourly': end.setHours(end.getHours() + 1); break;
      case 'daily': end.setDate(end.getDate() + 1); break;
      case 'weekly': end.setDate(end.getDate() + 7); break;
      case 'monthly': end.setMonth(end.getMonth() + 1); break;
    }
    return end;
  }

  private updateBudgets(record: TokenUsageRecord): void {
    for (const budget of this.budgets.values()) {
      if (!this.recordMatchesBudget(record, budget)) continue;

      // Check if period has expired — reset if so
      if (new Date(budget.period_end) < new Date()) {
        this.resetBudgetPeriod(budget);
      }

      // Update usage
      budget.current_api_calls += record.api_calls;
      budget.current_tokens += record.tokens_consumed;
      budget.current_cost_usd += record.estimated_cost_usd;
      budget.current_data_bytes += record.data_bytes_transferred;

      // Check thresholds
      this.checkBudgetThresholds(budget);
    }
  }

  private recordMatchesBudget(record: TokenUsageRecord, budget: CostBudget): boolean {
    switch (budget.scope_type) {
      case 'global': return true;
      case 'per_user': return record.user_id === budget.scope_value;
      case 'per_source': return record.source_id === budget.scope_value;
      case 'per_investigation': return record.investigation_id === budget.scope_value;
      default: return false;
    }
  }

  private resetBudgetPeriod(budget: CostBudget): void {
    const now = new Date();
    budget.period_start = now.toISOString();
    budget.period_end = this.calculatePeriodEnd(now, budget.period).toISOString();
    budget.current_api_calls = 0;
    budget.current_tokens = 0;
    budget.current_cost_usd = 0;
    budget.current_data_bytes = 0;
    budget.status = 'active';
  }

  private checkBudgetThresholds(budget: CostBudget): void {
    const costUtilization = (budget.current_cost_usd / budget.max_cost_usd) * 100;
    const callUtilization = (budget.current_api_calls / budget.max_api_calls) * 100;
    const tokenUtilization = budget.max_tokens > 0 ? (budget.current_tokens / budget.max_tokens) * 100 : 0;
    
    const maxUtilization = Math.max(costUtilization, callUtilization, tokenUtilization);

    if (maxUtilization >= 100) {
      budget.status = budget.hard_limit ? 'blocked' : 'exceeded';
    } else if (maxUtilization >= budget.alert_threshold_percent) {
      budget.status = 'warning';
    } else {
      budget.status = 'active';
    }
  }

  checkBudgetAllowsRequest(userId: string, sourceId: string): { allowed: boolean; reason?: string; budget_id?: string } {
    for (const budget of this.budgets.values()) {
      if (!budget.hard_limit) continue;
      if (budget.status !== 'blocked') continue;

      // Check if this request would be blocked
      if (budget.scope_type === 'global' ||
          (budget.scope_type === 'per_user' && budget.scope_value === userId) ||
          (budget.scope_type === 'per_source' && budget.scope_value === sourceId)) {
        return {
          allowed: false,
          reason: `Budget '${budget.name}' exceeded: ${budget.current_cost_usd.toFixed(4)} / ${budget.max_cost_usd} USD`,
          budget_id: budget.budget_id,
        };
      }
    }
    return { allowed: true };
  }

  getBudgets(): CostBudget[] {
    return Array.from(this.budgets.values());
  }

  getBudget(budgetId: string): CostBudget | undefined {
    return this.budgets.get(budgetId);
  }

  // ─── Cost Reporting ────────────────────────────────────────

  generateCostReport(periodDays: number = 30): CostReport {
    const now = new Date();
    const periodStart = new Date(now.getTime() - periodDays * 24 * 60 * 60 * 1000);
    
    const periodRecords = this.usageRecords.filter(r => r.timestamp >= periodStart.toISOString());

    return {
      report_id: `report-${Date.now()}`,
      generated_at: now.toISOString(),
      period: { start: periodStart.toISOString(), end: now.toISOString() },
      
      // Summary
      total_api_calls: periodRecords.reduce((s, r) => s + r.api_calls, 0),
      total_tokens: periodRecords.reduce((s, r) => s + r.tokens_consumed, 0),
      total_cost_usd: Math.round(periodRecords.reduce((s, r) => s + r.estimated_cost_usd, 0) * 10000) / 10000,
      total_data_bytes: periodRecords.reduce((s, r) => s + r.data_bytes_transferred, 0),
      total_investigations: new Set(periodRecords.filter(r => r.investigation_id).map(r => r.investigation_id)).size,
      
      // Breakdowns
      by_source: this.breakdownBySource(periodRecords),
      by_user: this.breakdownByUser(periodRecords),
      by_operation: this.breakdownByOperation(periodRecords),
      
      // Trends
      daily_trend: this.buildDailyTrend(periodRecords, periodDays),
      
      // Anomalies
      cost_anomalies: this.detectAnomalies(periodRecords),
      
      // Budget status
      budget_utilization: this.getBudgetUtilization(),
      
      // Recommendations
      optimization_suggestions: this.generateOptimizations(periodRecords),
    };
  }

  private breakdownBySource(records: TokenUsageRecord[]): SourceCostBreakdown[] {
    const bySource: Record<string, TokenUsageRecord[]> = {};
    for (const r of records) {
      if (!bySource[r.source_id]) bySource[r.source_id] = [];
      bySource[r.source_id].push(r);
    }

    return Object.entries(bySource).map(([sourceId, recs]) => {
      const totalCalls = recs.reduce((s, r) => s + r.api_calls, 0);
      const totalCost = recs.reduce((s, r) => s + r.estimated_cost_usd, 0);
      const errors = recs.filter(r => r.retry_count > 0).length;
      
      return {
        source_id: sourceId,
        source_name: sourceId, // Would be enriched from source registry
        api_calls: totalCalls,
        tokens: recs.reduce((s, r) => s + r.tokens_consumed, 0),
        cost_usd: Math.round(totalCost * 10000) / 10000,
        data_bytes: recs.reduce((s, r) => s + r.data_bytes_transferred, 0),
        avg_latency_ms: Math.round(recs.reduce((s, r) => s + r.duration_ms, 0) / recs.length),
        error_rate_percent: Math.round((errors / recs.length) * 100),
        cost_per_call_usd: totalCalls > 0 ? Math.round((totalCost / totalCalls) * 1000000) / 1000000 : 0,
      };
    }).sort((a, b) => b.cost_usd - a.cost_usd);
  }

  private breakdownByUser(records: TokenUsageRecord[]): UserCostBreakdown[] {
    const byUser: Record<string, TokenUsageRecord[]> = {};
    for (const r of records) {
      if (!byUser[r.user_id]) byUser[r.user_id] = [];
      byUser[r.user_id].push(r);
    }

    return Object.entries(byUser).map(([userId, recs]) => {
      const investigations = new Set(recs.filter(r => r.investigation_id).map(r => r.investigation_id)).size;
      const totalCost = recs.reduce((s, r) => s + r.estimated_cost_usd, 0);
      
      return {
        user_id: userId,
        username: userId,
        api_calls: recs.reduce((s, r) => s + r.api_calls, 0),
        tokens: recs.reduce((s, r) => s + r.tokens_consumed, 0),
        cost_usd: Math.round(totalCost * 10000) / 10000,
        investigations,
        avg_cost_per_investigation: investigations > 0 ? Math.round((totalCost / investigations) * 10000) / 10000 : 0,
      };
    }).sort((a, b) => b.cost_usd - a.cost_usd);
  }

  private breakdownByOperation(records: TokenUsageRecord[]): OperationCostBreakdown[] {
    const byOp: Record<string, TokenUsageRecord[]> = {};
    for (const r of records) {
      const key = `${r.source_id}::${r.operation}`;
      if (!byOp[key]) byOp[key] = [];
      byOp[key].push(r);
    }

    return Object.entries(byOp).map(([key, recs]) => {
      const [sourceId, operation] = key.split('::');
      const cacheHits = recs.filter(r => r.cache_hit).length;
      const totalCost = recs.reduce((s, r) => s + r.estimated_cost_usd, 0);
      
      return {
        operation,
        source_id: sourceId,
        call_count: recs.length,
        total_tokens: recs.reduce((s, r) => s + r.tokens_consumed, 0),
        total_cost_usd: Math.round(totalCost * 10000) / 10000,
        avg_cost_per_call: recs.length > 0 ? Math.round((totalCost / recs.length) * 1000000) / 1000000 : 0,
        avg_duration_ms: Math.round(recs.reduce((s, r) => s + r.duration_ms, 0) / recs.length),
        cache_hit_rate: recs.length > 0 ? Math.round((cacheHits / recs.length) * 100) : 0,
      };
    }).sort((a, b) => b.total_cost_usd - a.total_cost_usd);
  }

  private buildDailyTrend(records: TokenUsageRecord[], periodDays: number): DailyCostTrend[] {
    const trend: DailyCostTrend[] = [];
    const now = new Date();

    for (let i = periodDays - 1; i >= 0; i--) {
      const date = new Date(now.getTime() - i * 24 * 60 * 60 * 1000);
      const dateStr = date.toISOString().split('T')[0];
      
      const dayRecords = records.filter(r => r.timestamp.startsWith(dateStr));
      
      trend.push({
        date: dateStr,
        api_calls: dayRecords.reduce((s, r) => s + r.api_calls, 0),
        tokens: dayRecords.reduce((s, r) => s + r.tokens_consumed, 0),
        cost_usd: Math.round(dayRecords.reduce((s, r) => s + r.estimated_cost_usd, 0) * 10000) / 10000,
        investigations: new Set(dayRecords.filter(r => r.investigation_id).map(r => r.investigation_id)).size,
      });
    }

    return trend;
  }

  // ─── Anomaly Detection ─────────────────────────────────────

  private detectAnomalies(records: TokenUsageRecord[]): CostAnomaly[] {
    const anomalies: CostAnomaly[] = [];

    // Group by day and detect daily cost spikes
    const dailyCosts: Record<string, number> = {};
    for (const r of records) {
      const date = r.timestamp.split('T')[0];
      dailyCosts[date] = (dailyCosts[date] || 0) + r.estimated_cost_usd;
    }

    const dailyValues = Object.values(dailyCosts);
    if (dailyValues.length >= 7) {
      const mean = dailyValues.reduce((s, v) => s + v, 0) / dailyValues.length;
      const stdDev = Math.sqrt(dailyValues.reduce((s, v) => s + Math.pow(v - mean, 2), 0) / dailyValues.length);

      for (const [date, cost] of Object.entries(dailyCosts)) {
        if (stdDev > 0 && (cost - mean) / stdDev > this.anomalyThreshold) {
          anomalies.push({
            anomaly_id: `anomaly-${date}`,
            timestamp: `${date}T00:00:00Z`,
            type: 'spike',
            description: `Daily cost spike on ${date}: $${cost.toFixed(4)} vs average $${mean.toFixed(4)}`,
            expected_value: mean,
            actual_value: cost,
            deviation_percent: Math.round(((cost - mean) / mean) * 100),
            severity: (cost - mean) / stdDev > 5 ? 'critical' : 'high',
          });
        }
      }
    }

    // Detect unusual retry patterns
    const highRetryRecords = records.filter(r => r.retry_count >= 3);
    if (highRetryRecords.length > records.length * 0.1) {
      anomalies.push({
        anomaly_id: `anomaly-retries-${Date.now()}`,
        timestamp: new Date().toISOString(),
        type: 'excessive_retries',
        description: `${highRetryRecords.length} requests with 3+ retries (${Math.round(highRetryRecords.length / records.length * 100)}% of traffic)`,
        expected_value: records.length * 0.02, // 2% is normal
        actual_value: highRetryRecords.length,
        deviation_percent: Math.round(((highRetryRecords.length / records.length) - 0.02) / 0.02 * 100),
        severity: 'medium',
      });
    }

    // Detect per-source anomalies
    const sourceGroups: Record<string, number[]> = {};
    for (const r of records) {
      if (!sourceGroups[r.source_id]) sourceGroups[r.source_id] = [];
      sourceGroups[r.source_id].push(r.estimated_cost_usd);
    }

    for (const [sourceId, costs] of Object.entries(sourceGroups)) {
      if (costs.length < 10) continue;
      const lastFive = costs.slice(-5);
      const previous = costs.slice(0, -5);
      const prevMean = previous.reduce((s, v) => s + v, 0) / previous.length;
      const recentMean = lastFive.reduce((s, v) => s + v, 0) / lastFive.length;
      
      if (prevMean > 0 && recentMean / prevMean > 3) {
        anomalies.push({
          anomaly_id: `anomaly-source-${sourceId}-${Date.now()}`,
          timestamp: new Date().toISOString(),
          type: 'unusual_source',
          description: `Source ${sourceId}: recent avg cost $${recentMean.toFixed(6)}/call vs historical $${prevMean.toFixed(6)}/call (${Math.round(recentMean / prevMean)}x increase)`,
          affected_source: sourceId,
          expected_value: prevMean,
          actual_value: recentMean,
          deviation_percent: Math.round(((recentMean - prevMean) / prevMean) * 100),
          severity: recentMean / prevMean > 5 ? 'high' : 'medium',
        });
      }
    }

    return anomalies.sort((a, b) => {
      const severityOrder = { critical: 0, high: 1, medium: 2, low: 3 };
      return (severityOrder[a.severity] || 3) - (severityOrder[b.severity] || 3);
    });
  }

  // ─── Budget Utilization ────────────────────────────────────

  private getBudgetUtilization(): BudgetUtilization[] {
    return Array.from(this.budgets.values()).map(budget => {
      const costUtil = budget.max_cost_usd > 0 ? (budget.current_cost_usd / budget.max_cost_usd) * 100 : 0;
      
      // Project end-of-period usage
      const periodMs = new Date(budget.period_end).getTime() - new Date(budget.period_start).getTime();
      const elapsedMs = Date.now() - new Date(budget.period_start).getTime();
      const projectionFactor = elapsedMs > 0 ? periodMs / elapsedMs : 1;
      const projectedCost = budget.current_cost_usd * projectionFactor;
      const overage = Math.max(0, projectedCost - budget.max_cost_usd);

      return {
        budget_id: budget.budget_id,
        budget_name: budget.name,
        utilization_percent: Math.round(costUtil),
        remaining_api_calls: Math.max(0, budget.max_api_calls - budget.current_api_calls),
        remaining_tokens: Math.max(0, budget.max_tokens - budget.current_tokens),
        remaining_cost_usd: Math.round(Math.max(0, budget.max_cost_usd - budget.current_cost_usd) * 10000) / 10000,
        projected_end_of_period: overage > 0 ? 'OVER BUDGET' : 'Within budget',
        projected_overage_usd: Math.round(overage * 10000) / 10000,
      };
    });
  }

  // ─── Optimization Suggestions ──────────────────────────────

  private generateOptimizations(records: TokenUsageRecord[]): CostOptimization[] {
    const optimizations: CostOptimization[] = [];

    // Check cache hit rates
    const cacheableRecords = records.filter(r => !r.cache_hit);
    const totalRecords = records.length;
    const cacheHitRate = totalRecords > 0 ? records.filter(r => r.cache_hit).length / totalRecords : 0;

    if (cacheHitRate < 0.3 && totalRecords > 100) {
      const potentialSavings = cacheableRecords.reduce((s, r) => s + r.estimated_cost_usd, 0) * 0.4;
      optimizations.push({
        optimization_id: `opt-cache-${Date.now()}`,
        type: 'caching',
        description: `Cache hit rate is ${Math.round(cacheHitRate * 100)}%. Increasing cache TTL could save ~$${potentialSavings.toFixed(4)}/period.`,
        estimated_savings_usd: Math.round(potentialSavings * 10000) / 10000,
        estimated_savings_percent: 40,
        implementation_effort: 'easy',
        risk: 'low',
      });
    }

    // Check for duplicate queries
    const querySignatures: Record<string, number> = {};
    for (const r of records) {
      const sig = `${r.source_id}:${r.operation}:${r.user_id}`;
      querySignatures[sig] = (querySignatures[sig] || 0) + 1;
    }
    const duplicates = Object.entries(querySignatures).filter(([_, count]) => count > 10);
    if (duplicates.length > 0) {
      const dupCost = duplicates.reduce((s, [sig, count]) => {
        const avgCost = records.filter(r => `${r.source_id}:${r.operation}:${r.user_id}` === sig)
          .reduce((ss, r) => ss + r.estimated_cost_usd, 0) / count;
        return s + avgCost * (count - 1) * 0.8; // 80% could be deduplicated
      }, 0);

      optimizations.push({
        optimization_id: `opt-dedup-${Date.now()}`,
        type: 'deduplication',
        description: `${duplicates.length} frequently repeated query patterns detected. Deduplication could save ~$${dupCost.toFixed(4)}/period.`,
        estimated_savings_usd: Math.round(dupCost * 10000) / 10000,
        estimated_savings_percent: Math.round((dupCost / records.reduce((s, r) => s + r.estimated_cost_usd, 0)) * 100) || 5,
        implementation_effort: 'moderate',
        risk: 'none',
      });
    }

    // Check for expensive sources with cheaper alternatives
    const sourceBreakdown = this.breakdownBySource(records);
    const expensiveSources = sourceBreakdown.filter(s => s.cost_per_call_usd > 0.005);
    for (const source of expensiveSources) {
      optimizations.push({
        optimization_id: `opt-source-${source.source_id}-${Date.now()}`,
        type: 'source_switch',
        description: `Source '${source.source_id}' costs $${source.cost_per_call_usd.toFixed(6)}/call. Consider caching frequent queries or batching requests.`,
        estimated_savings_usd: Math.round(source.cost_usd * 0.2 * 10000) / 10000,
        estimated_savings_percent: 20,
        implementation_effort: 'moderate',
        risk: 'low',
      });
    }

    // Check for rate-limiting opportunities
    const highVolumeUsers = this.breakdownByUser(records).filter(u => u.api_calls > 1000);
    if (highVolumeUsers.length > 0) {
      optimizations.push({
        optimization_id: `opt-ratelimit-${Date.now()}`,
        type: 'rate_limiting',
        description: `${highVolumeUsers.length} user(s) with >1000 API calls. Consider implementing rate limiting to prevent runaway costs.`,
        estimated_savings_usd: Math.round(highVolumeUsers.reduce((s, u) => s + u.cost_usd * 0.1, 0) * 10000) / 10000,
        estimated_savings_percent: 10,
        implementation_effort: 'easy',
        risk: 'medium',
      });
    }

    return optimizations.sort((a, b) => b.estimated_savings_usd - a.estimated_savings_usd);
  }

  // ─── Source Cost Configuration ─────────────────────────────

  setSourceCost(config: SourceCostConfig): void {
    this.sourceCosts.set(config.source_id, config);
  }

  getSourceCost(sourceId: string): SourceCostConfig | undefined {
    return this.sourceCosts.get(sourceId);
  }

  getAllSourceCosts(): SourceCostConfig[] {
    return Array.from(this.sourceCosts.values());
  }

  // ─── Usage Queries ─────────────────────────────────────────

  getUsageRecords(filter?: UsageFilter): TokenUsageRecord[] {
    let results = [...this.usageRecords];
    
    if (filter?.user_id) results = results.filter(r => r.user_id === filter.user_id);
    if (filter?.source_id) results = results.filter(r => r.source_id === filter.source_id);
    if (filter?.investigation_id) results = results.filter(r => r.investigation_id === filter.investigation_id);
    if (filter?.since) results = results.filter(r => r.timestamp >= filter.since!);
    if (filter?.until) results = results.filter(r => r.timestamp <= filter.until!);
    if (filter?.min_cost) results = results.filter(r => r.estimated_cost_usd >= filter.min_cost!);
    if (filter?.limit) results = results.slice(-filter.limit);
    
    return results;
  }

  // ─── Stats ─────────────────────────────────────────────────

  getStats(): GovernanceStats {
    const now = new Date();
    const last24h = new Date(now.getTime() - 24 * 60 * 60 * 1000).toISOString();
    const last7d = new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000).toISOString();

    const all = this.usageRecords;
    const recent24h = all.filter(r => r.timestamp >= last24h);
    const recent7d = all.filter(r => r.timestamp >= last7d);

    return {
      total_records: all.length,
      total_cost_all_time: Math.round(all.reduce((s, r) => s + r.estimated_cost_usd, 0) * 10000) / 10000,
      cost_last_24h: Math.round(recent24h.reduce((s, r) => s + r.estimated_cost_usd, 0) * 10000) / 10000,
      cost_last_7d: Math.round(recent7d.reduce((s, r) => s + r.estimated_cost_usd, 0) * 10000) / 10000,
      api_calls_last_24h: recent24h.reduce((s, r) => s + r.api_calls, 0),
      tokens_last_24h: recent24h.reduce((s, r) => s + r.tokens_consumed, 0),
      active_budgets: Array.from(this.budgets.values()).filter(b => b.status === 'active').length,
      budgets_warning: Array.from(this.budgets.values()).filter(b => b.status === 'warning').length,
      budgets_exceeded: Array.from(this.budgets.values()).filter(b => b.status === 'exceeded' || b.status === 'blocked').length,
      configured_sources: this.sourceCosts.size,
      cache_hit_rate: all.length > 0 ? Math.round(all.filter(r => r.cache_hit).length / all.length * 100) : 0,
    };
  }
}

// ─── Types ──────────────────────────────────────────────────────

interface TrackUsageParams {
  user_id: string;
  source_id: string;
  operation: string;
  tool_name: string;
  correlation_id: string;
  investigation_id?: string;
  api_calls?: number;
  tokens_consumed?: number;
  data_bytes?: number;
  duration_ms: number;
  retry_count?: number;
  complexity?: TokenUsageRecord['request_complexity'];
  cache_hit?: boolean;
}

interface CreateBudgetParams {
  name: string;
  scope_type: CostBudget['scope_type'];
  scope_value?: string;
  period: CostBudget['period'];
  max_api_calls: number;
  max_tokens: number;
  max_cost_usd: number;
  max_data_bytes?: number;
  alert_threshold_percent?: number;
  hard_limit?: boolean;
}

interface UsageFilter {
  user_id?: string;
  source_id?: string;
  investigation_id?: string;
  since?: string;
  until?: string;
  min_cost?: number;
  limit?: number;
}

export interface GovernanceStats {
  total_records: number;
  total_cost_all_time: number;
  cost_last_24h: number;
  cost_last_7d: number;
  api_calls_last_24h: number;
  tokens_last_24h: number;
  active_budgets: number;
  budgets_warning: number;
  budgets_exceeded: number;
  configured_sources: number;
  cache_hit_rate: number;
}
