/**
 * Falcon Charlotte AI Connector
 * 
 * CrowdStrike Charlotte AI is the generative AI analyst built into the Falcon platform.
 * Charlotte AI provides NL-driven security operations: triage, investigation summaries,
 * threat assessment, remediation guidance, and conversational SOC assistance.
 * 
 * Charlotte AI capabilities are accessed via the Falcon MCP Server. The falcon-mcp server
 * already includes Charlotte AI as part of the platform when the relevant modules are enabled.
 * However, Charlotte AI provides *distinct* agentic capabilities beyond raw FQL queries:
 * 
 *   - NL-driven alert triage and prioritization
 *   - Automated investigation summaries with context
 *   - Threat assessment with actor attribution
 *   - Remediation recommendations
 *   - Real-time conversational SOC assistance
 *   - Cross-module correlation (detections + hosts + intel + identity)
 * 
 * This connector models Charlotte AI as a separate logical source because:
 *   1. It provides AI-augmented analysis *on top of* raw Falcon data
 *   2. It has different latency/cost characteristics (LLM inference)
 *   3. It can be independently enabled/disabled for cost governance
 *   4. The AgentWorks ecosystem treats Charlotte AI as a distinct agent
 * 
 * Transport: stdio via falcon-mcp (--modules detections,hosts,intel,idp,ngsiem,cloud,spotlight)
 * Auth: Same FALCON_CLIENT_ID/SECRET as falcon-mcp
 * Ref: https://github.com/CrowdStrike/falcon-mcp
 *      https://www.crowdstrike.com/en-us/platform/charlotte-ai/
 */

import { BaseConnector } from './base-connector.js';
import { ConnectorRequest, ConnectorResponse, DataSourceRegistration } from '../models/connectors.js';
import { SecurityEntity, HostEntity, DetectionEntity, IdentityEntity } from '../models/entities.js';

export class CharlotteAIConnector extends BaseConnector {
  readonly sourceId = 'charlotte-ai';
  readonly registration: DataSourceRegistration = {
    source_id: 'charlotte-ai',
    source_name: 'CrowdStrike Charlotte AI',
    connector_type: 'mcp',
    capabilities: {
      entity_types: ['host', 'detection', 'identity', 'network_indicator', 'application'],
      operations: [
        {
          operation_id: 'triage_alert',
          description: 'AI-powered alert triage: assess severity, context, and recommend actions using Charlotte AI',
          input_schema: {
            type: 'object',
            properties: {
              detection_id: { type: 'string', description: 'Falcon detection ID or composite ID' },
              hostname: { type: 'string' },
              severity: { type: 'string' },
              additional_context: { type: 'string', description: 'Additional NL context for triage' },
            },
          },
          output_entity_types: ['detection', 'host'],
          supports_time_range: true,
          supports_pagination: false,
          estimated_latency_ms: 5000,
        },
        {
          operation_id: 'investigate_summary',
          description: 'Generate comprehensive NL investigation summary for an incident or set of detections',
          input_schema: {
            type: 'object',
            properties: {
              incident_id: { type: 'string' },
              detection_ids: { type: 'array', items: { type: 'string' } },
              hostname: { type: 'string' },
              time_range: { type: 'object' },
            },
          },
          output_entity_types: ['detection', 'host', 'identity'],
          supports_time_range: true,
          supports_pagination: false,
          estimated_latency_ms: 8000,
        },
        {
          operation_id: 'threat_assess',
          description: 'AI threat assessment: actor attribution, TTP mapping, campaign linkage via Charlotte AI + Falcon Intel',
          input_schema: {
            type: 'object',
            properties: {
              indicators: { type: 'array', description: 'IOCs to assess' },
              techniques: { type: 'array', description: 'MITRE technique IDs observed' },
              detection_ids: { type: 'array' },
            },
          },
          output_entity_types: ['detection', 'network_indicator'],
          supports_time_range: false,
          supports_pagination: false,
          estimated_latency_ms: 6000,
        },
        {
          operation_id: 'remediation_guide',
          description: 'Generate AI-powered remediation recommendations for a specific detection or incident',
          input_schema: {
            type: 'object',
            properties: {
              detection_id: { type: 'string' },
              incident_id: { type: 'string' },
              hostname: { type: 'string' },
              attack_stage: { type: 'string' },
            },
          },
          output_entity_types: ['host', 'detection'],
          supports_time_range: false,
          supports_pagination: false,
          estimated_latency_ms: 4000,
        },
        {
          operation_id: 'identity_risk_assess',
          description: 'Charlotte AI identity risk assessment: compromised credential analysis, lateral movement risk, privilege exposure',
          input_schema: {
            type: 'object',
            properties: {
              username: { type: 'string' },
              email: { type: 'string' },
              domain: { type: 'string' },
            },
          },
          output_entity_types: ['identity', 'host', 'session'],
          supports_time_range: true,
          supports_pagination: false,
          estimated_latency_ms: 5000,
        },
        {
          operation_id: 'exposure_analysis',
          description: 'Charlotte AI vulnerability exposure analysis: Spotlight + Cloud + Discover correlation for attack surface assessment',
          input_schema: {
            type: 'object',
            properties: {
              hostname: { type: 'string' },
              cve_ids: { type: 'array', items: { type: 'string' } },
              asset_criticality: { type: 'string' },
            },
          },
          output_entity_types: ['host', 'application'],
          supports_time_range: false,
          supports_pagination: false,
          estimated_latency_ms: 7000,
        },
        {
          operation_id: 'ask_charlotte',
          description: 'Free-form NL question to Charlotte AI about any security topic within the Falcon platform scope',
          input_schema: {
            type: 'object',
            properties: {
              question: { type: 'string', description: 'Natural language security question' },
              context: { type: 'object', description: 'Optional context (entities, time range, etc.)' },
            },
          },
          output_entity_types: ['detection', 'host', 'identity', 'network_indicator'],
          supports_time_range: true,
          supports_pagination: false,
          estimated_latency_ms: 6000,
        },
      ],
      query_patterns: [
        { pattern_id: 'by-detection', description: 'Triage by detection ID', entity_input_type: 'detection_id', entity_output_types: ['detection', 'host'], example: '{ "detection_id": "ldt:abc123:456" }' },
        { pattern_id: 'by-incident', description: 'Summarize by incident', entity_input_type: 'incident_id', entity_output_types: ['detection', 'host', 'identity'], example: '{ "incident_id": "inc:abc123:456" }' },
        { pattern_id: 'by-hostname', description: 'AI analysis by hostname', entity_input_type: 'hostname', entity_output_types: ['host', 'detection'], example: '{ "hostname": "SRV-DC-01" }' },
        { pattern_id: 'nl-question', description: 'Natural language security question', entity_input_type: 'string', entity_output_types: ['detection', 'host', 'identity', 'network_indicator'], example: '{ "question": "What happened with host SRV-01 in the last 24 hours?" }' },
      ],
      data_retention_days: 90,
      real_time: true,
      rate_limit_per_minute: 30, // Lower rate limit due to LLM inference cost
      max_result_size: 100,
    },
    connection: {
      mcp_server_url: 'stdio://falcon-mcp',
      mcp_transport: 'stdio',
      mcp_auth: {
        type: 'oauth2',
        oauth2_config: {
          token_url: 'https://api.crowdstrike.com/oauth2/token',
          client_id_env_var: 'FALCON_CLIENT_ID',
          client_secret_env_var: 'FALCON_CLIENT_SECRET',
          scope: 'detections:read hosts:read intel:read idp:read ngsiem:read cloud:read spotlight:read',
        },
      },
      timeout_ms: 60000, // Longer timeout for AI inference
      retry_count: 2,
      circuit_breaker_threshold: 3,
    },
    health: {
      status: 'healthy',
      last_check: new Date().toISOString(),
      latency_p50_ms: 4000,
      latency_p99_ms: 12000,
      error_rate_percent: 1.0,
      circuit_breaker_state: 'closed',
      available_operations: [
        'triage_alert', 'investigate_summary', 'threat_assess',
        'remediation_guide', 'identity_risk_assess', 'exposure_analysis', 'ask_charlotte',
      ],
      degraded_operations: [],
    },
    data_classification: 'confidential',
    owner_team: 'security-engineering',
    sla_response_ms: 15000,
    registered_at: new Date().toISOString(),
    version: 'charlotte-ai-v2.0',
  };

  async execute(request: ConnectorRequest): Promise<ConnectorResponse> {
    const start = Date.now();

    try {
      // In production: Routes through falcon-mcp server which invokes Charlotte AI
      // Charlotte AI is accessed via the Falcon platform's agentic API layer
      //
      // Example flow:
      //   1. MCP client sends tool call to falcon-mcp
      //   2. falcon-mcp routes to Charlotte AI API endpoint
      //   3. Charlotte AI processes with full Falcon platform context
      //   4. Returns structured analysis + entities
      //
      // For reference architecture: simulate the normalization contract
      const rawData = await this.callCharlotteAI(request);
      const entities = this.normalize(rawData, request.operation_id);

      return this.buildSuccessResponse(request, entities, rawData, Date.now() - start);
    } catch (err) {
      return this.buildErrorResponse(
        request,
        `Charlotte AI call failed: ${err instanceof Error ? err.message : String(err)}`,
        true
      );
    }
  }

  private async callCharlotteAI(request: ConnectorRequest): Promise<Record<string, unknown>> {
    // Placeholder: In production, this calls falcon-mcp which routes to Charlotte AI
    //
    // Charlotte AI interaction via falcon-mcp:
    //   const mcpClient = new MCPClient('stdio://falcon-mcp');
    //   
    //   // For triage:
    //   const result = await mcpClient.callTool('charlotte_triage', {
    //     detection_id: request.parameters.detection_id,
    //     context: 'Provide severity assessment, actor attribution, and recommended actions'
    //   });
    //   
    //   // For free-form:
    //   const result = await mcpClient.callTool('charlotte_ask', {
    //     question: request.parameters.question,
    //   });
    //
    // Charlotte AI returns structured JSON with:
    //   - summary: NL summary
    //   - risk_level: critical/high/medium/low
    //   - actor_attribution: { actor_name, confidence, campaign }
    //   - ttps: [{ technique_id, technique_name, evidence }]
    //   - recommendations: [{ action, priority, details }]
    //   - related_entities: { hosts: [], identities: [], detections: [] }
    //   - confidence_score: 0-100

    return {
      summary: '',
      risk_level: 'unknown',
      actor_attribution: null,
      ttps: [],
      recommendations: [],
      related_entities: { hosts: [], identities: [], detections: [] },
      confidence_score: 0,
    };
  }

  normalize(rawData: Record<string, unknown>, operationId: string): SecurityEntity[] {
    const entities: SecurityEntity[] = [];
    const related = (rawData.related_entities || {}) as any;

    // Normalize hosts from Charlotte AI response
    const hosts = (related.hosts || []) as any[];
    for (const host of hosts) {
      entities.push(this.normalizeHost(host));
    }

    // Normalize detections
    const detections = (related.detections || []) as any[];
    for (const det of detections) {
      entities.push(this.normalizeDetection(det));
    }

    // Normalize identities
    const identities = (related.identities || []) as any[];
    for (const ident of identities) {
      entities.push(this.normalizeIdentity(ident));
    }

    return entities;
  }

  private normalizeHost(raw: any): HostEntity {
    return {
      entity_type: 'host',
      id: `charlotte:${raw.device_id || raw.aid || raw.hostname}`,
      hostname: raw.hostname,
      fqdn: raw.fqdn,
      ip_addresses: [raw.local_ip, raw.external_ip].filter(Boolean),
      os_type: this.mapOSType(raw.platform_name || raw.os_type),
      os_version: raw.os_version,
      agent_id: raw.device_id || raw.aid,
      domain: raw.domain,
      asset_criticality: raw.criticality || 'unknown',
      tags: raw.tags || [],
      first_seen: raw.first_seen,
      last_seen: raw.last_seen,
      source: 'charlotte-ai',
      raw_ids: { falcon_aid: raw.device_id || raw.aid },
    };
  }

  private normalizeDetection(raw: any): DetectionEntity {
    return {
      entity_type: 'detection',
      id: `charlotte:${raw.detection_id || raw.composite_id}`,
      title: raw.title || raw.detect_name || 'Charlotte AI Detection',
      description: raw.description || raw.ai_summary,
      severity: this.mapSeverity(raw.severity || raw.max_severity),
      confidence: raw.confidence || raw.ai_confidence,
      tactic: raw.tactic,
      technique: raw.technique_id || raw.technique,
      technique_name: raw.technique_name,
      status: this.mapStatus(raw.status),
      related_host_ids: raw.device_id ? [`charlotte:${raw.device_id}`] : [],
      related_identity_ids: raw.user_name ? [`charlotte:user:${raw.user_name}`] : [],
      timestamp: {
        observed: raw.created_timestamp || new Date().toISOString(),
        ingested: raw.updated_timestamp,
      },
      source: 'charlotte-ai',
      raw_ids: {
        falcon_detection_id: raw.detection_id,
        charlotte_analysis_id: raw.analysis_id,
      },
    };
  }

  private normalizeIdentity(raw: any): IdentityEntity {
    return {
      entity_type: 'identity',
      id: `charlotte:identity:${raw.user_name || raw.email || raw.upn}`,
      username: raw.user_name || raw.username,
      email: raw.email,
      upn: raw.upn,
      display_name: raw.display_name,
      department: raw.department,
      job_title: raw.job_title,
      risk_score: raw.risk_score || raw.ai_risk_score,
      account_status: raw.account_status || 'active',
      mfa_enabled: raw.mfa_enabled,
      last_login: raw.last_login,
      source: 'charlotte-ai',
      raw_ids: {
        falcon_uid: raw.user_id,
        charlotte_identity_id: raw.identity_id,
      },
    };
  }

  private mapOSType(platform: string): HostEntity['os_type'] {
    const p = (platform || '').toLowerCase();
    if (p.includes('windows')) return 'windows';
    if (p.includes('linux')) return 'linux';
    if (p.includes('mac')) return 'macos';
    return 'other';
  }

  private mapSeverity(severity: number | string): DetectionEntity['severity'] {
    if (typeof severity === 'number') {
      if (severity >= 80) return 'critical';
      if (severity >= 60) return 'high';
      if (severity >= 40) return 'medium';
      if (severity >= 20) return 'low';
      return 'informational';
    }
    const s = String(severity).toLowerCase();
    if (['critical', 'high', 'medium', 'low', 'informational'].includes(s)) return s as DetectionEntity['severity'];
    return 'medium';
  }

  private mapStatus(status: string): DetectionEntity['status'] {
    const s = (status || '').toLowerCase();
    if (s.includes('new')) return 'new';
    if (s.includes('progress') || s.includes('open')) return 'in_progress';
    if (s.includes('resolved') || s.includes('closed')) return 'resolved';
    if (s.includes('false')) return 'false_positive';
    return 'new';
  }
}
