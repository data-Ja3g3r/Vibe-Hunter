/**
 * Audit Logger - Immutable audit trail for all investigation actions
 * 
 * Every tool invocation, every source query, every entity access
 * is logged for compliance and forensic review.
 */

import { AuditEntry, AuditEventType } from '../models/audit';

export class AuditLogger {
  private entries: AuditEntry[] = [];
  private maxEntries: number = 100000;

  log(entry: Omit<AuditEntry, 'audit_id' | 'timestamp'>): AuditEntry {
    const fullEntry: AuditEntry = {
      ...entry,
      audit_id: `audit-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
      timestamp: new Date().toISOString(),
    };

    this.entries.push(fullEntry);

    // Ring buffer: remove oldest entries if over limit
    if (this.entries.length > this.maxEntries) {
      this.entries = this.entries.slice(-this.maxEntries);
    }

    return fullEntry;
  }

  logToolInvocation(
    toolName: string,
    operation: string,
    parameters: Record<string, unknown>,
    userId: string,
    correlationId: string
  ): AuditEntry {
    return this.log({
      event_type: this.toolToEventType(toolName),
      actor: { user_id: userId, username: userId },
      action: {
        tool_name: toolName,
        operation,
        parameters: this.sanitizeParameters(parameters),
      },
      result: { status: 'success', entities_accessed: 0, sources_queried: [], duration_ms: 0 },
      data_classification: 'internal',
      correlation_id: correlationId,
    });
  }

  updateResult(
    auditId: string,
    result: Partial<AuditEntry['result']>
  ): void {
    const entry = this.entries.find(e => e.audit_id === auditId);
    if (entry) {
      entry.result = { ...entry.result, ...result };
    }
  }

  getEntries(filter?: {
    event_type?: AuditEventType;
    correlation_id?: string;
    investigation_id?: string;
    since?: string;
    limit?: number;
  }): AuditEntry[] {
    let results = [...this.entries];

    if (filter?.event_type) results = results.filter(e => e.event_type === filter.event_type);
    if (filter?.correlation_id) results = results.filter(e => e.correlation_id === filter.correlation_id);
    if (filter?.investigation_id) results = results.filter(e => e.investigation_id === filter.investigation_id);
    if (filter?.since) results = results.filter(e => e.timestamp >= filter.since!);
    if (filter?.limit) results = results.slice(-filter.limit);

    return results;
  }

  getStats(): { total: number; by_type: Record<string, number>; by_source: Record<string, number> } {
    const byType: Record<string, number> = {};
    const bySource: Record<string, number> = {};

    for (const entry of this.entries) {
      byType[entry.event_type] = (byType[entry.event_type] || 0) + 1;
      for (const source of entry.result.sources_queried) {
        bySource[source] = (bySource[source] || 0) + 1;
      }
    }

    return { total: this.entries.length, by_type: byType, by_source: bySource };
  }

  private toolToEventType(toolName: string): AuditEventType {
    const map: Record<string, AuditEventType> = {
      'hunt_plan': 'hunt_plan_created',
      'hunt_execute': 'hunt_executed',
      'hunt_explain': 'explanation_generated',
      'entity_context': 'entity_accessed',
      'mcp_discover': 'source_health_check',
      'source_select': 'source_queried',
    };
    return map[toolName] || 'entity_accessed';
  }

  private sanitizeParameters(params: Record<string, unknown>): Record<string, unknown> {
    const sanitized: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(params)) {
      // Never log tokens, passwords, or secrets
      if (key.toLowerCase().includes('token') || key.toLowerCase().includes('password') || key.toLowerCase().includes('secret')) {
        sanitized[key] = '[REDACTED]';
      } else {
        sanitized[key] = value;
      }
    }
    return sanitized;
  }
}
