/**
 * Okta Connector - Identity & Authentication Normalization
 */

import { BaseConnector } from './base-connector';
import { ConnectorRequest, ConnectorResponse, DataSourceRegistration } from '../models/connectors';
import { SecurityEntity, IdentityEntity, SessionEntity } from '../models/entities';

export class OktaConnector extends BaseConnector {
  readonly sourceId = 'okta-mcp';
  readonly registration: DataSourceRegistration = {
    source_id: 'okta-mcp',
    source_name: 'Okta Identity',
    connector_type: 'mcp',
    capabilities: {
      entity_types: ['identity', 'session', 'application'],
      operations: [
        { operation_id: 'get_identity_context', description: 'Get user profile and risk context', input_schema: {}, output_entity_types: ['identity'], supports_time_range: false, supports_pagination: false, estimated_latency_ms: 500 },
        { operation_id: 'search_identity_anomalies', description: 'Search for auth anomalies and suspicious sessions', input_schema: {}, output_entity_types: ['identity', 'session'], supports_time_range: true, supports_pagination: true, estimated_latency_ms: 1500 },
        { operation_id: 'get_auth_events', description: 'Retrieve authentication event log for a user', input_schema: {}, output_entity_types: ['session'], supports_time_range: true, supports_pagination: true, estimated_latency_ms: 1000 },
        { operation_id: 'get_user_applications', description: 'List applications a user has access to', input_schema: {}, output_entity_types: ['application'], supports_time_range: false, supports_pagination: true, estimated_latency_ms: 800 },
      ],
      query_patterns: [
        { pattern_id: 'by-username', description: 'Lookup by username/email', entity_input_type: 'username', entity_output_types: ['identity', 'session'], example: '{ "username": "jsmith@company.com" }' },
      ],
      data_retention_days: 90,
      real_time: true,
      rate_limit_per_minute: 600,
      max_result_size: 1000,
    },
    connection: {
      mcp_server_url: 'stdio://okta-mcp',
      mcp_transport: 'stdio',
      mcp_auth: { type: 'api_key', token_env_var: 'OKTA_API_TOKEN' },
      timeout_ms: 15000,
      retry_count: 3,
      circuit_breaker_threshold: 5,
    },
    health: {
      status: 'healthy',
      last_check: new Date().toISOString(),
      latency_p50_ms: 400,
      latency_p99_ms: 1500,
      error_rate_percent: 0.2,
      circuit_breaker_state: 'closed',
      available_operations: ['get_identity_context', 'search_identity_anomalies', 'get_auth_events', 'get_user_applications'],
      degraded_operations: [],
    },
    data_classification: 'confidential',
    owner_team: 'identity-team',
    sla_response_ms: 3000,
    registered_at: new Date().toISOString(),
  };

  async execute(request: ConnectorRequest): Promise<ConnectorResponse> {
    const start = Date.now();
    try {
      const rawData = await this.callOktaMCP(request);
      const entities = this.normalize(rawData, request.operation_id);
      return this.buildSuccessResponse(request, entities, rawData, Date.now() - start);
    } catch (err) {
      return this.buildErrorResponse(request, `Okta MCP call failed: ${err instanceof Error ? err.message : String(err)}`, true);
    }
  }

  private async callOktaMCP(request: ConnectorRequest): Promise<Record<string, unknown>> {
    return { users: [], events: [] };
  }

  normalize(rawData: Record<string, unknown>, operationId: string): SecurityEntity[] {
    const entities: SecurityEntity[] = [];

    const users = (rawData.users || []) as any[];
    for (const user of users) { entities.push(this.normalizeIdentity(user)); }

    const events = (rawData.events || []) as any[];
    for (const event of events) { entities.push(this.normalizeSession(event)); }

    return entities;
  }

  private normalizeIdentity(raw: any): IdentityEntity {
    return {
      entity_type: 'identity',
      id: `okta:${raw.id}`,
      username: raw.profile?.login,
      email: raw.profile?.email,
      upn: raw.profile?.login,
      display_name: `${raw.profile?.firstName} ${raw.profile?.lastName}`.trim(),
      department: raw.profile?.department,
      title: raw.profile?.title,
      manager: raw.profile?.manager,
      account_type: raw.profile?.userType === 'ServiceAccount' ? 'service' : 'user',
      risk_level: this.mapRiskLevel(raw.riskLevel),
      status: this.mapStatus(raw.status),
      mfa_enrolled: raw.profile?.mfaEnrolled,
      groups: raw.groups?.map((g: any) => g.profile?.name).filter(Boolean),
      privileged: raw.profile?.isAdmin || false,
      first_seen: raw.created,
      last_seen: raw.lastLogin,
      source: 'okta-mcp',
      raw_ids: { okta_id: raw.id },
    };
  }

  private normalizeSession(raw: any): SessionEntity {
    return {
      entity_type: 'session',
      id: `okta:event:${raw.uuid}`,
      identity_id: raw.actor?.id ? `okta:${raw.actor.id}` : undefined,
      session_type: 'authentication',
      source_ip: raw.client?.ipAddress,
      source_geo: raw.client?.geographicalContext ? {
        country: raw.client.geographicalContext.country,
        country_code: raw.client.geographicalContext.countryCode,
        city: raw.client.geographicalContext.city,
        latitude: raw.client.geographicalContext.geolocation?.lat,
        longitude: raw.client.geographicalContext.geolocation?.lon,
      } : undefined,
      status: this.mapEventOutcome(raw.outcome?.result),
      auth_method: raw.authenticationContext?.authenticationProvider,
      application: raw.target?.[0]?.displayName,
      user_agent: raw.client?.userAgent?.rawUserAgent,
      risk_reasons: raw.securityContext?.threatSuspected ? ['suspicious_activity'] : [],
      timestamp: { observed: raw.published },
      source: 'okta-mcp',
      raw_ids: { okta_event_id: raw.uuid },
    };
  }

  private mapRiskLevel(risk: string): IdentityEntity['risk_level'] {
    const r = (risk || '').toLowerCase();
    if (r === 'critical') return 'critical';
    if (r === 'high') return 'high';
    if (r === 'medium') return 'medium';
    if (r === 'low') return 'low';
    return 'none';
  }

  private mapStatus(status: string): IdentityEntity['status'] {
    const s = (status || '').toUpperCase();
    if (s === 'ACTIVE') return 'active';
    if (s === 'SUSPENDED') return 'suspended';
    if (s === 'LOCKED_OUT') return 'locked';
    if (s === 'DEPROVISIONED') return 'deprovisioned';
    return 'active';
  }

  private mapEventOutcome(outcome: string): SessionEntity['status'] {
    const o = (outcome || '').toUpperCase();
    if (o === 'SUCCESS') return 'success';
    if (o === 'FAILURE') return 'failure';
    if (o === 'DENIED') return 'denied';
    return 'suspicious';
  }
}
