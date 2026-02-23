/**
 * Source Registry - Dynamic MCP & API Discovery and Selection
 * 
 * This is the brain that knows what data sources exist, what they can do,
 * and which ones to use for a given investigation.
 * 
 * Design: In-memory registry with heartbeat monitoring.
 * Production: Would back this with D1 or KV for persistence.
 */

import {
  DataSourceRegistration,
  SourceCapabilities,
  SourceHealth,
  SourceSelectionRequest,
  SourceSelectionResult,
  SelectedSource,
  RejectedSource,
  SourceOperation,
} from '../models/connectors';
import { SecurityEntity } from '../models/entities';

export class SourceRegistry {
  private sources: Map<string, DataSourceRegistration> = new Map();
  private healthCheckInterval: number = 30000; // 30s

  // ─── Registration ────────────────────────────────────────

  register(source: DataSourceRegistration): void {
    // Validate registration
    if (!source.source_id || !source.source_name) {
      throw new Error('Source must have source_id and source_name');
    }
    if (!source.capabilities.operations.length) {
      throw new Error(`Source ${source.source_id} has no operations defined`);
    }

    source.registered_at = new Date().toISOString();
    source.health = source.health || {
      status: 'unknown',
      last_check: new Date().toISOString(),
      latency_p50_ms: 0,
      latency_p99_ms: 0,
      error_rate_percent: 0,
      circuit_breaker_state: 'closed',
      available_operations: source.capabilities.operations.map(o => o.operation_id),
      degraded_operations: [],
    };

    this.sources.set(source.source_id, source);
  }

  unregister(sourceId: string): boolean {
    return this.sources.delete(sourceId);
  }

  // ─── Discovery ───────────────────────────────────────────

  discover(): DataSourceRegistration[] {
    return Array.from(this.sources.values());
  }

  getSource(sourceId: string): DataSourceRegistration | undefined {
    return this.sources.get(sourceId);
  }

  getSourcesByEntityType(entityType: SecurityEntity['entity_type']): DataSourceRegistration[] {
    return Array.from(this.sources.values()).filter(s =>
      s.capabilities.entity_types.includes(entityType) &&
      s.health.status !== 'unhealthy'
    );
  }

  getSourcesByCapability(operationId: string): DataSourceRegistration[] {
    return Array.from(this.sources.values()).filter(s =>
      s.capabilities.operations.some(op => op.operation_id === operationId) &&
      s.health.status !== 'unhealthy'
    );
  }

  // ─── Source Selection (the critical intelligence) ────────

  selectSources(request: SourceSelectionRequest): SourceSelectionResult {
    const selected: SelectedSource[] = [];
    const rejected: RejectedSource[] = [];
    const entityTypesCovered = new Set<string>();

    // Score and rank all available sources
    const scoredSources = Array.from(this.sources.values())
      .map(source => ({
        source,
        score: this.scoreSource(source, request),
      }))
      .sort((a, b) => b.score - a.score);

    for (const { source, score } of scoredSources) {
      // Check exclusion list
      if (request.excluded_sources?.includes(source.source_id)) {
        rejected.push({
          source_id: source.source_id,
          rejection_reason: 'Explicitly excluded by request',
        });
        continue;
      }

      // Check health
      if (source.health.status === 'unhealthy') {
        rejected.push({
          source_id: source.source_id,
          rejection_reason: `Source is unhealthy (circuit breaker: ${source.health.circuit_breaker_state})`,
        });
        continue;
      }

      // Check circuit breaker
      if (source.health.circuit_breaker_state === 'open') {
        rejected.push({
          source_id: source.source_id,
          rejection_reason: 'Circuit breaker is open due to repeated failures',
        });
        continue;
      }

      // Check latency constraint
      if (request.max_latency_ms && source.health.latency_p99_ms > request.max_latency_ms) {
        rejected.push({
          source_id: source.source_id,
          rejection_reason: `Latency too high: p99=${source.health.latency_p99_ms}ms > max=${request.max_latency_ms}ms`,
        });
        continue;
      }

      // Check entity type coverage
      const coveredTypes = source.capabilities.entity_types.filter(et =>
        request.required_entity_types.includes(et)
      );

      if (coveredTypes.length === 0) {
        rejected.push({
          source_id: source.source_id,
          rejection_reason: `Does not provide required entity types: ${request.required_entity_types.join(', ')}`,
        });
        continue;
      }

      // Determine which operations to use
      const relevantOps = source.capabilities.operations.filter(op =>
        op.output_entity_types.some(et => request.required_entity_types.includes(et as SecurityEntity['entity_type']))
      );

      // Determine priority
      const isPrimary = request.preferred_sources?.includes(source.source_id) || score > 70;

      selected.push({
        source_id: source.source_id,
        source_name: source.source_name,
        connector_type: source.connector_type,
        selection_reason: this.explainSelection(source, request, score),
        operations_to_use: relevantOps.map(op => op.operation_id),
        priority: isPrimary ? 1 : 2,
        expected_latency_ms: source.health.latency_p50_ms,
      });

      coveredTypes.forEach(et => entityTypesCovered.add(et));
    }

    // Calculate uncovered entity types
    const uncovered = request.required_entity_types.filter(et => !entityTypesCovered.has(et));

    return {
      selected_sources: selected,
      rejected_sources: rejected,
      selection_reasoning: this.generateSelectionNarrative(selected, rejected, uncovered),
      coverage_assessment: {
        entity_types_covered: Array.from(entityTypesCovered),
        entity_types_uncovered: uncovered,
        estimated_total_latency_ms: selected.reduce((sum, s) => sum + s.expected_latency_ms, 0),
      },
    };
  }

  // ─── Scoring Logic ───────────────────────────────────────

  private scoreSource(source: DataSourceRegistration, request: SourceSelectionRequest): number {
    let score = 0;

    // Entity type coverage (0-40 points)
    const coveredTypes = source.capabilities.entity_types.filter(et =>
      request.required_entity_types.includes(et)
    );
    score += (coveredTypes.length / request.required_entity_types.length) * 40;

    // Health score (0-20 points)
    const healthScores: Record<string, number> = {
      'healthy': 20, 'degraded': 10, 'unhealthy': 0, 'unknown': 5,
    };
    score += healthScores[source.health.status] || 0;

    // Latency score (0-15 points)
    if (source.health.latency_p50_ms < 500) score += 15;
    else if (source.health.latency_p50_ms < 2000) score += 10;
    else if (source.health.latency_p50_ms < 5000) score += 5;

    // Real-time data bonus (0-10 points)
    if (source.capabilities.real_time) score += 10;

    // Preferred source bonus (0-15 points)
    if (request.preferred_sources?.includes(source.source_id)) score += 15;

    // Error rate penalty (0 to -20 points)
    score -= source.health.error_rate_percent * 0.2;

    return Math.max(0, Math.min(100, score));
  }

  private explainSelection(
    source: DataSourceRegistration,
    request: SourceSelectionRequest,
    score: number
  ): string {
    const parts: string[] = [];

    const coveredTypes = source.capabilities.entity_types.filter(et =>
      request.required_entity_types.includes(et)
    );
    parts.push(`Provides ${coveredTypes.join(', ')} entities`);
    parts.push(`Health: ${source.health.status}`);
    parts.push(`Latency: p50=${source.health.latency_p50_ms}ms`);
    if (source.capabilities.real_time) parts.push('Real-time data');
    parts.push(`Score: ${score.toFixed(0)}/100`);

    return parts.join(' | ');
  }

  private generateSelectionNarrative(
    selected: SelectedSource[],
    rejected: RejectedSource[],
    uncovered: string[]
  ): string {
    const parts: string[] = [];
    parts.push(`Selected ${selected.length} source(s) for this investigation.`);

    if (selected.length > 0) {
      const primary = selected.filter(s => s.priority === 1);
      const secondary = selected.filter(s => s.priority === 2);
      if (primary.length) parts.push(`Primary: ${primary.map(s => s.source_name).join(', ')}`);
      if (secondary.length) parts.push(`Enrichment: ${secondary.map(s => s.source_name).join(', ')}`);
    }

    if (rejected.length > 0) {
      parts.push(`Rejected ${rejected.length} source(s): ${rejected.map(r => `${r.source_id} (${r.rejection_reason})`).join('; ')}`);
    }

    if (uncovered.length > 0) {
      parts.push(`WARNING: No sources available for entity types: ${uncovered.join(', ')}. Investigation results may be incomplete.`);
    }

    return parts.join(' ');
  }

  // ─── Health Management ───────────────────────────────────

  updateHealth(sourceId: string, health: Partial<SourceHealth>): void {
    const source = this.sources.get(sourceId);
    if (source) {
      source.health = { ...source.health, ...health, last_check: new Date().toISOString() };
      source.last_heartbeat = new Date().toISOString();
    }
  }

  recordSuccess(sourceId: string, latencyMs: number): void {
    const source = this.sources.get(sourceId);
    if (!source) return;

    // Simple moving average for latency
    source.health.latency_p50_ms = Math.round(
      (source.health.latency_p50_ms * 0.7) + (latencyMs * 0.3)
    );
    source.health.error_rate_percent = Math.max(0, source.health.error_rate_percent - 1);

    if (source.health.circuit_breaker_state === 'half_open') {
      source.health.circuit_breaker_state = 'closed';
      source.health.status = 'healthy';
    }
  }

  recordFailure(sourceId: string): void {
    const source = this.sources.get(sourceId);
    if (!source) return;

    source.health.error_rate_percent = Math.min(100, source.health.error_rate_percent + 10);

    if (source.health.error_rate_percent > source.connection.circuit_breaker_threshold * 10) {
      source.health.circuit_breaker_state = 'open';
      source.health.status = 'unhealthy';

      // Schedule half-open check (in production, use a proper timer)
      setTimeout(() => {
        if (source.health.circuit_breaker_state === 'open') {
          source.health.circuit_breaker_state = 'half_open';
          source.health.status = 'degraded';
        }
      }, 30000);
    } else if (source.health.error_rate_percent > 20) {
      source.health.status = 'degraded';
    }
  }

  // ─── Capability Queries ──────────────────────────────────

  getCapabilityMatrix(): Record<string, string[]> {
    const matrix: Record<string, string[]> = {};
    for (const source of this.sources.values()) {
      for (const entityType of source.capabilities.entity_types) {
        if (!matrix[entityType]) matrix[entityType] = [];
        matrix[entityType].push(source.source_id);
      }
    }
    return matrix;
  }

  getOperationCatalog(): { source_id: string; operations: SourceOperation[] }[] {
    return Array.from(this.sources.values()).map(source => ({
      source_id: source.source_id,
      operations: source.capabilities.operations,
    }));
  }
}
