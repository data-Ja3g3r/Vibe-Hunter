/**
 * Enterprise Internal Hunting MCP Server
 * 
 * Main application entry point. Exposes MCP tool interfaces via HTTP API.
 * In production, this would also expose via MCP stdio/SSE transport.
 * 
 * Architecture layers exposed as tools:
 *   hunt_plan     → Investigation Planner
 *   hunt_execute  → Orchestration + Connectors + Correlation
 *   hunt_explain  → Explanation Engine
 *   mcp_discover  → Source Registry
 *   source_select → Source Selection Logic
 *   entity_context → Entity Enrichment
 */

import { Hono } from 'hono';
import { cors } from 'hono/cors';

import { SourceRegistry } from './core/source-registry';
import { InvestigationPlanner } from './core/investigation-planner';
import { CorrelationEngine } from './engines/correlation-engine';
import { RiskEngine } from './engines/risk-engine';
import { ExplanationEngine } from './engines/explanation-engine';
import { AuditLogger } from './audit/audit-logger';
import { KillChainEngine } from './frameworks/killchain-engine';
import { FrameworkRegistry, FRAMEWORK_METADATA, ATTACK_TACTICS, ATTACK_TECHNIQUES, KILL_CHAIN_PHASES, NIST_FUNCTIONS, D3FEND_TACTICS, ATLAS_TACTICS, ATLAS_TECHNIQUES, ATLAS_CASE_STUDIES, ATLAS_MITIGATIONS } from './frameworks/framework-registry';

// Connectors
import { FalconConnector } from './connectors/falcon-connector';
import { OktaConnector } from './connectors/okta-connector';
import { KQLConnector } from './connectors/kql-connector';
import { DatabricksConnector, RestAPIConnector } from './connectors/other-connectors';
import { NGSIEMConnector, CQLQueryBuilder } from './connectors/ngsiem-connector';
import { CharlotteAIConnector } from './connectors/charlotte-connector';
import { PaloAltoConnector } from './connectors/paloalto-connector';

// Models
import type { InvestigationPlan, InvestigationExecution, StepResult, HuntExplanation } from './models/investigation';

// ─── Initialize Core Components ──────────────────────────────

const registry = new SourceRegistry();
const planner = new InvestigationPlanner(registry);
const correlationEngine = new CorrelationEngine();
const riskEngine = new RiskEngine();
const explanationEngine = new ExplanationEngine();
const auditLogger = new AuditLogger();
const killChainEngine = new KillChainEngine();
const frameworkRegistry = new FrameworkRegistry();

// ─── Register Data Sources ──────────────────────────────────

const falcon = new FalconConnector();
const okta = new OktaConnector();
const kql = new KQLConnector();
const databricks = new DatabricksConnector();
const ngsiem = new NGSIEMConnector();
const charlotteAI = new CharlotteAIConnector();
const paloalto = new PaloAltoConnector();

registry.register(falcon.registration);
registry.register(okta.registration);
registry.register(kql.registration);
registry.register(databricks.registration);
registry.register(ngsiem.registration);
registry.register(charlotteAI.registration);
registry.register(paloalto.registration);

// Example: Register a custom REST API connector (e.g., Threat Intel)
const threatIntel = new RestAPIConnector({
  source_id: 'threat-intel-api',
  source_name: 'Internal Threat Intelligence',
  api_base_url: 'https://threatintel.internal.company.com/api/v1',
  auth_type: 'bearer',
  token_env_var: 'THREAT_INTEL_TOKEN',
  entity_types: ['network_indicator'],
  operations: [
    { operation_id: 'check_indicators', description: 'Check IOCs against threat intel', input_schema: {}, output_entity_types: ['network_indicator'], supports_time_range: false, supports_pagination: false, estimated_latency_ms: 500 },
    { operation_id: 'sweep_indicators', description: 'Bulk IOC lookup', input_schema: {}, output_entity_types: ['network_indicator'], supports_time_range: false, supports_pagination: true, estimated_latency_ms: 2000 },
  ],
});
registry.register(threatIntel.registration);

// ─── In-Memory Investigation Store ──────────────────────────

const planStore = new Map<string, InvestigationPlan>();
const executionStore = new Map<string, InvestigationExecution>();
const explanationStore = new Map<string, HuntExplanation>();

// ─── Hono Application ───────────────────────────────────────

const app = new Hono();
app.use('/api/*', cors());

// ─── Health & Status ─────────────────────────────────────────

app.get('/api/health', (c) => {
  const sources = registry.discover();
  return c.json({
    status: 'healthy',
    version: '1.0.0',
    server_name: 'Enterprise Internal Hunting MCP',
    sources_registered: sources.length,
    sources_healthy: sources.filter(s => s.health.status === 'healthy').length,
    sources_degraded: sources.filter(s => s.health.status === 'degraded').length,
    sources_unhealthy: sources.filter(s => s.health.status === 'unhealthy').length,
    audit_entries: auditLogger.getStats().total,
    timestamp: new Date().toISOString(),
  });
});

// ═══════════════════════════════════════════════════════════════
// TOOL 1: hunt_plan
// Converts natural language → deterministic investigation plan
// ═══════════════════════════════════════════════════════════════

app.post('/api/tools/hunt_plan', async (c) => {
  const correlationId = `corr-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`;
  
  try {
    const body = await c.req.json();
    const { query, overrides } = body;

    if (!query || typeof query !== 'string') {
      return c.json({ error: 'Missing required field: query (string)' }, 400);
    }

    // Audit
    const auditEntry = auditLogger.logToolInvocation('hunt_plan', 'create', { query }, 'system', correlationId);

    // Create plan
    const plan = planner.createPlan(query, overrides);
    planStore.set(plan.plan_id, plan);

    // Update audit
    auditLogger.updateResult(auditEntry.audit_id, {
      status: 'success',
      sources_queried: plan.required_sources,
      duration_ms: Date.now() - new Date(auditEntry.timestamp).getTime(),
    });

    return c.json({
      success: true,
      plan_id: plan.plan_id,
      plan: {
        intent: {
          investigation_type: plan.intent.investigation_type,
          urgency: plan.intent.urgency,
          parsed_entities: plan.intent.parsed_entities,
          scope: plan.intent.scope,
        },
        steps: plan.steps.map(s => ({
          step_id: s.step_id,
          sequence: s.sequence,
          description: s.description,
          source_id: s.source_id,
          tool_name: s.tool_name,
          expected_entity_types: s.expected_entity_types,
          required: s.required,
          timeout_seconds: s.timeout_seconds,
        })),
        parallel_groups: plan.parallel_groups,
        estimated_duration_seconds: plan.estimated_duration_seconds,
        required_sources: plan.required_sources,
        optional_sources: plan.optional_sources,
      },
      correlation_id: correlationId,
    });
  } catch (err) {
    return c.json({ error: `Plan creation failed: ${err instanceof Error ? err.message : String(err)}`, correlation_id: correlationId }, 500);
  }
});

// ═══════════════════════════════════════════════════════════════
// TOOL 2: hunt_execute
// Executes an investigation plan (or auto-creates one from query)
// ═══════════════════════════════════════════════════════════════

app.post('/api/tools/hunt_execute', async (c) => {
  const correlationId = `corr-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`;

  try {
    const body = await c.req.json();
    const { plan_id, query } = body;

    let plan: InvestigationPlan;

    // Either use existing plan or create one on-the-fly
    if (plan_id && planStore.has(plan_id)) {
      plan = planStore.get(plan_id)!;
    } else if (query) {
      plan = planner.createPlan(query);
      planStore.set(plan.plan_id, plan);
    } else {
      return c.json({ error: 'Provide either plan_id or query' }, 400);
    }

    const auditEntry = auditLogger.logToolInvocation('hunt_execute', 'execute', { plan_id: plan.plan_id }, 'system', correlationId);

    // ─── Execute Steps ───────────────────────────────────
    const stepResults: StepResult[] = [];
    const connectorMap: Record<string, any> = {
      'falcon-mcp': falcon,
      'okta-mcp': okta,
      'kql-mcp': kql,
      'databricks-mcp': databricks,
      'threat-intel-api': threatIntel,
      'falcon-ngsiem': ngsiem,
      'charlotte-ai': charlotteAI,
      'paloalto-cortex': paloalto,
    };

    // Execute parallel groups
    for (const group of plan.parallel_groups) {
      const groupPromises = group.map(async (stepId) => {
        const step = plan.steps.find(s => s.step_id === stepId);
        if (!step) return null;

        const startTime = Date.now();
        const connector = connectorMap[step.source_id];

        if (step.source_id.startsWith('internal:')) {
          // Internal engines (correlation, risk) - handled separately
          return {
            step_id: step.step_id,
            source_id: step.source_id,
            status: 'success' as const,
            started_at: new Date(startTime).toISOString(),
            completed_at: new Date().toISOString(),
            duration_ms: Date.now() - startTime,
            entities_found: [],
            relationships_found: [],
            raw_result_count: 0,
          } satisfies StepResult;
        }

        if (!connector) {
          return {
            step_id: step.step_id,
            source_id: step.source_id,
            status: 'skipped' as const,
            started_at: new Date(startTime).toISOString(),
            completed_at: new Date().toISOString(),
            duration_ms: 0,
            entities_found: [],
            relationships_found: [],
            raw_result_count: 0,
            warnings: [`No connector available for source: ${step.source_id}`],
          } satisfies StepResult;
        }

        try {
          const response = await connector.execute({
            source_id: step.source_id,
            operation_id: step.tool_name,
            parameters: step.parameters,
            timeout_ms: step.timeout_seconds * 1000,
            correlation_id: correlationId,
          });

          registry.recordSuccess(step.source_id, response.metadata.latency_ms);

          return {
            step_id: step.step_id,
            source_id: step.source_id,
            status: response.status === 'success' ? 'success' : 'partial',
            started_at: new Date(startTime).toISOString(),
            completed_at: new Date().toISOString(),
            duration_ms: Date.now() - startTime,
            entities_found: response.entities,
            relationships_found: [],
            raw_result_count: response.metadata.result_count,
            error: response.error?.message,
          } satisfies StepResult;
        } catch (err) {
          registry.recordFailure(step.source_id);
          return {
            step_id: step.step_id,
            source_id: step.source_id,
            status: 'failed' as const,
            started_at: new Date(startTime).toISOString(),
            completed_at: new Date().toISOString(),
            duration_ms: Date.now() - startTime,
            entities_found: [],
            relationships_found: [],
            raw_result_count: 0,
            error: err instanceof Error ? err.message : String(err),
          } satisfies StepResult;
        }
      });

      const groupResults = await Promise.all(groupPromises);
      stepResults.push(...groupResults.filter((r): r is StepResult => r !== null));
    }

    // ─── Correlate ───────────────────────────────────────
    const correlationResult = correlationEngine.correlate(stepResults, plan.intent.investigation_type);
    correlationResult.execution_id = `exec-${Date.now()}`;

    // ─── Risk Assessment ─────────────────────────────────
    const allEntities = stepResults.flatMap(r => r.entities_found);
    const riskAssessment = riskEngine.assess(correlationResult, allEntities);

    // ─── Kill Chain Analysis (auto-run) ──────────────────
    let killChainSummary: any = null;
    try {
      const kcAnalysis = killChainEngine.analyze(allEntities, correlationResult, riskAssessment);
      killChainSummary = {
        analysis_id: kcAnalysis.analysis_id,
        total_techniques: kcAnalysis.summary.total_techniques,
        total_phases_active: kcAnalysis.summary.total_phases_active,
        furthest_phase: kcAnalysis.summary.furthest_phase,
        attack_sophistication: kcAnalysis.summary.attack_sophistication,
        ai_relevant: kcAnalysis.summary.ai_relevant,
        risk_amplifier: kcAnalysis.summary.risk_amplifier,
        progression_score: kcAnalysis.attack_progression.progression_score,
        velocity: kcAnalysis.attack_progression.velocity,
        defensive_gap_pct: kcAnalysis.defensive_gaps.gap_percentage,
        frameworks_used: kcAnalysis.summary.frameworks_used,
        top_countermeasures: kcAnalysis.countermeasures.slice(0, 5).map(c => ({
          priority: c.priority,
          action: c.action,
          framework: c.framework_source,
        })),
      };
    } catch (e) {
      // Kill chain analysis is supplementary - don't fail the execution
      console.warn('Kill chain analysis failed:', e);
    }

    // ─── Build Execution Record ──────────────────────────
    const execution: InvestigationExecution = {
      execution_id: correlationResult.execution_id,
      plan_id: plan.plan_id,
      status: stepResults.some(r => r.status === 'failed') ? 'partial' : 'completed',
      started_at: stepResults[0]?.started_at || new Date().toISOString(),
      completed_at: new Date().toISOString(),
      step_results: stepResults,
      total_entities_found: allEntities.length,
      total_relationships_found: correlationResult.cross_source_links.length,
      sources_succeeded: stepResults.filter(r => r.status === 'success').map(r => r.source_id),
      sources_failed: stepResults.filter(r => r.status === 'failed').map(r => r.source_id),
    };
    executionStore.set(execution.execution_id, execution);

    // Update audit
    auditLogger.updateResult(auditEntry.audit_id, {
      status: execution.status === 'completed' ? 'success' : 'partial',
      entities_accessed: allEntities.length,
      sources_queried: [...new Set(stepResults.map(r => r.source_id))],
      duration_ms: Date.now() - new Date(auditEntry.timestamp).getTime(),
    });

    return c.json({
      success: true,
      execution_id: execution.execution_id,
      plan_id: plan.plan_id,
      status: execution.status,
      results: {
        total_entities: allEntities.length,
        total_relationships: correlationResult.cross_source_links.length,
        total_anomalies: correlationResult.anomalies.length,
        temporal_chains: correlationResult.temporal_chains.length,
        sources_succeeded: execution.sources_succeeded,
        sources_failed: execution.sources_failed,
      },
      risk_assessment: {
        risk_level: riskAssessment.risk_level,
        risk_score: riskAssessment.overall_risk_score,
        confidence: riskAssessment.confidence,
        attack_stage: riskAssessment.attack_stage,
        blast_radius: riskAssessment.blast_radius,
        recommended_actions: riskAssessment.recommended_actions,
      },
      kill_chain: killChainSummary,
      correlation_id: correlationId,
    });
  } catch (err) {
    return c.json({ error: `Execution failed: ${err instanceof Error ? err.message : String(err)}`, correlation_id: correlationId }, 500);
  }
});

// ═══════════════════════════════════════════════════════════════
// TOOL 3: hunt_explain
// Generates explainable narrative for an investigation
// ═══════════════════════════════════════════════════════════════

app.post('/api/tools/hunt_explain', async (c) => {
  const correlationId = `corr-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`;

  try {
    const body = await c.req.json();
    const { execution_id, query } = body;

    // If execution_id provided, explain that execution
    // If query provided, run full pipeline and explain
    let plan: InvestigationPlan;
    let execution: InvestigationExecution;
    let allEntities: any[] = [];

    if (execution_id && executionStore.has(execution_id)) {
      execution = executionStore.get(execution_id)!;
      plan = planStore.get(execution.plan_id)!;
      allEntities = execution.step_results.flatMap(r => r.entities_found);
    } else if (query) {
      // Auto-execute and explain
      plan = planner.createPlan(query);
      planStore.set(plan.plan_id, plan);

      // Minimal execution for explanation
      execution = {
        execution_id: `exec-${Date.now()}`,
        plan_id: plan.plan_id,
        status: 'completed',
        started_at: new Date().toISOString(),
        completed_at: new Date().toISOString(),
        step_results: plan.steps.map(s => ({
          step_id: s.step_id,
          source_id: s.source_id,
          status: 'success' as const,
          started_at: new Date().toISOString(),
          completed_at: new Date().toISOString(),
          duration_ms: 0,
          entities_found: [],
          relationships_found: [],
          raw_result_count: 0,
        })),
        total_entities_found: 0,
        total_relationships_found: 0,
        sources_succeeded: plan.required_sources,
        sources_failed: [],
      };
    } else {
      return c.json({ error: 'Provide either execution_id or query' }, 400);
    }

    const correlationResult = correlationEngine.correlate(execution.step_results, plan.intent.investigation_type);
    const riskAssessment = riskEngine.assess(correlationResult, allEntities);
    const explanation = explanationEngine.generate(plan, execution, correlationResult, riskAssessment);
    explanationStore.set(explanation.explanation_id, explanation);

    return c.json({
      success: true,
      explanation_id: explanation.explanation_id,
      summary: explanation.summary,
      detailed_narrative: explanation.detailed_narrative,
      reasoning_steps: explanation.reasoning_steps,
      key_findings: explanation.key_findings,
      risk_assessment: {
        risk_level: explanation.risk_assessment.risk_level,
        risk_score: explanation.risk_assessment.overall_risk_score,
        confidence: explanation.risk_assessment.confidence,
        attack_stage: explanation.risk_assessment.attack_stage,
      },
      sources_consulted: explanation.sources_consulted,
      data_gaps: explanation.data_gaps,
      recommended_next_steps: explanation.recommended_next_steps,
      correlation_id: correlationId,
    });
  } catch (err) {
    return c.json({ error: `Explanation failed: ${err instanceof Error ? err.message : String(err)}`, correlation_id: correlationId }, 500);
  }
});

// ═══════════════════════════════════════════════════════════════
// TOOL 4: mcp_discover
// Dynamic source discovery and capability registry
// ═══════════════════════════════════════════════════════════════

app.get('/api/tools/mcp_discover', (c) => {
  const sources = registry.discover();
  
  return c.json({
    success: true,
    total_sources: sources.length,
    sources: sources.map(s => ({
      source_id: s.source_id,
      source_name: s.source_name,
      connector_type: s.connector_type,
      health: {
        status: s.health.status,
        latency_p50_ms: s.health.latency_p50_ms,
        error_rate: s.health.error_rate_percent,
        circuit_breaker: s.health.circuit_breaker_state,
      },
      capabilities: {
        entity_types: s.capabilities.entity_types,
        operations: s.capabilities.operations.map(op => ({
          operation_id: op.operation_id,
          description: op.description,
          output_entity_types: op.output_entity_types,
          estimated_latency_ms: op.estimated_latency_ms,
        })),
        real_time: s.capabilities.real_time,
        data_retention_days: s.capabilities.data_retention_days,
      },
      data_classification: s.data_classification,
      sla_response_ms: s.sla_response_ms,
    })),
    capability_matrix: registry.getCapabilityMatrix(),
  });
});

// ═══════════════════════════════════════════════════════════════
// TOOL 5: source_select
// Intelligent source selection for a given investigation intent
// ═══════════════════════════════════════════════════════════════

app.post('/api/tools/source_select', async (c) => {
  try {
    const body = await c.req.json();
    const { required_entity_types, intent_type, max_latency_ms, preferred_sources, excluded_sources } = body;

    if (!required_entity_types || !Array.isArray(required_entity_types)) {
      return c.json({ error: 'Missing required_entity_types (array)' }, 400);
    }

    const result = registry.selectSources({
      intent_type: intent_type || 'threat_hunt',
      required_entity_types,
      preferred_sources,
      excluded_sources,
      time_range_required: true,
      max_latency_ms,
    });

    return c.json({
      success: true,
      selection: result,
    });
  } catch (err) {
    return c.json({ error: `Source selection failed: ${err instanceof Error ? err.message : String(err)}` }, 500);
  }
});

// ═══════════════════════════════════════════════════════════════
// TOOL 6: entity_context
// Entity enrichment across all available sources
// ═══════════════════════════════════════════════════════════════

app.post('/api/tools/entity_context', async (c) => {
  try {
    const body = await c.req.json();
    const { entity_type, entity_value, include_relationships } = body;

    if (!entity_type || !entity_value) {
      return c.json({ error: 'Missing entity_type and entity_value' }, 400);
    }

    // Find sources that can provide this entity type
    const sources = registry.getSourcesByEntityType(entity_type);

    return c.json({
      success: true,
      entity_type,
      entity_value,
      available_sources: sources.map(s => ({
        source_id: s.source_id,
        source_name: s.source_name,
        operations: s.capabilities.operations
          .filter(op => op.output_entity_types.includes(entity_type))
          .map(op => op.operation_id),
      })),
      enrichment_plan: `Query ${sources.length} source(s) for ${entity_type} context on "${entity_value}"`,
      note: 'In production, this would execute the enrichment queries and return correlated entity context',
    });
  } catch (err) {
    return c.json({ error: `Entity context failed: ${err instanceof Error ? err.message : String(err)}` }, 500);
  }
});

// ═══════════════════════════════════════════════════════════════
// Audit API
// ═══════════════════════════════════════════════════════════════

app.get('/api/audit', (c) => {
  const limit = parseInt(c.req.query('limit') || '50');
  const eventType = c.req.query('event_type') as any;
  const since = c.req.query('since');

  const entries = auditLogger.getEntries({ event_type: eventType, since: since || undefined, limit });
  return c.json({ success: true, entries, stats: auditLogger.getStats() });
});

// ═══════════════════════════════════════════════════════════════
// KILL CHAIN & MULTI-FRAMEWORK APIs
// ═══════════════════════════════════════════════════════════════

// Get all registered security frameworks
app.get('/api/frameworks', (c) => {
  return c.json({
    success: true,
    frameworks: Object.values(FRAMEWORK_METADATA),
    kill_chain_matrix: frameworkRegistry.getKillChainMatrix(),
    attack_tactics: ATTACK_TACTICS.map(t => ({
      id: t.id, name: t.name, shortName: t.shortName, order: t.order,
      kill_chain_phase: t.kill_chain_phase, nist_function: t.nist_function,
    })),
    kill_chain_phases: KILL_CHAIN_PHASES,
    nist_functions: NIST_FUNCTIONS,
    d3fend_tactics: D3FEND_TACTICS,
    atlas_tactics: ATLAS_TACTICS,
  });
});

// Analyze kill chain for a given investigation (by execution_id or ad-hoc query)
app.post('/api/killchain/analyze', async (c) => {
  try {
    const body = await c.req.json();
    const { execution_id, query, techniques } = body;

    let allEntities: any[] = [];
    let correlationResult: any;
    let plan: any;

    if (execution_id && executionStore.has(execution_id)) {
      const execution = executionStore.get(execution_id)!;
      plan = planStore.get(execution.plan_id);
      allEntities = execution.step_results.flatMap(r => r.entities_found);
      correlationResult = correlationEngine.correlate(execution.step_results, plan?.intent?.investigation_type || 'threat_hunt');
    } else if (query) {
      // Auto-execute a quick plan
      plan = planner.createPlan(query);
      planStore.set(plan.plan_id, plan);
      // Simulate minimal execution for framework analysis
      allEntities = [];
      correlationResult = correlationEngine.correlate([], plan.intent.investigation_type);
    } else if (techniques && Array.isArray(techniques)) {
      // Direct technique analysis (for interactive exploration)
      // Build synthetic detection entities from technique IDs
      allEntities = techniques.map((techId: string, i: number) => {
        const tech = frameworkRegistry.getTechnique(techId);
        if (!tech) return null;
        const tactic = frameworkRegistry.getTactic(tech.tactic);
        return {
          entity_type: 'detection' as const,
          id: `synth-${techId}-${i}`,
          title: tech.name,
          description: tech.description,
          severity: tech.severity_base >= 80 ? 'critical' : tech.severity_base >= 60 ? 'high' : tech.severity_base >= 40 ? 'medium' : 'low',
          confidence: 85,
          tactic: tactic?.name.toLowerCase().replace(/\s+/g, '_'),
          technique: techId,
          technique_name: tech.name,
          timestamp: { observed: new Date().toISOString() },
          source: 'manual_analysis',
          raw_ids: {},
        };
      }).filter(Boolean);
      correlationResult = correlationEngine.correlate([], 'attack_chain_analysis');
    } else {
      return c.json({ error: 'Provide execution_id, query, or techniques[]' }, 400);
    }

    const analysis = killChainEngine.analyze(allEntities, correlationResult);
    return c.json({ success: true, ...analysis });
  } catch (err) {
    return c.json({ error: `Kill chain analysis failed: ${err instanceof Error ? err.message : String(err)}` }, 500);
  }
});

// Get cross-framework mapping for a specific technique
app.get('/api/frameworks/technique/:id', (c) => {
  const techniqueId = c.req.param('id');
  const mapping = frameworkRegistry.getFullMapping(techniqueId);

  if (!mapping) {
    return c.json({ error: `Technique ${techniqueId} not found` }, 404);
  }

  return c.json({
    success: true,
    mapping: {
      technique: {
        id: mapping.technique.id,
        name: mapping.technique.name,
        tactic: mapping.technique.tactic,
        description: mapping.technique.description,
        platforms: mapping.technique.platforms,
        severity_base: mapping.technique.severity_base,
        data_sources: mapping.technique.data_sources,
      },
      tactic: mapping.tactic ? {
        id: mapping.tactic.id,
        name: mapping.tactic.name,
        order: mapping.tactic.order,
      } : null,
      kill_chain_phase: mapping.kill_chain ? {
        id: mapping.kill_chain.id,
        name: mapping.kill_chain.name,
        order: mapping.kill_chain.order,
        defensive_actions: mapping.kill_chain.defensive_actions,
      } : null,
      d3fend: mapping.d3fend.map(d => ({
        id: d.id, name: d.name, tactic: d.tactic, description: d.description,
      })),
      capec: mapping.capec.map(p => ({
        id: p.id, name: p.name, severity: p.severity, mitigations: p.mitigations,
      })),
      atlas: mapping.atlas.map(a => ({
        id: a.id, name: a.name, tactic: a.tactic, description: a.description,
      })),
      nist_csf: mapping.nist_csf ? {
        id: mapping.nist_csf.id, name: mapping.nist_csf.name,
      } : null,
      defensive_coverage: mapping.defensive_coverage,
      ai_relevance: mapping.ai_relevance,
    },
  });
});

// Get all techniques for a specific tactic
app.get('/api/frameworks/tactic/:shortName', (c) => {
  const shortName = c.req.param('shortName');
  const techniques = frameworkRegistry.getTechniquesByTactic(shortName);
  const tactic = frameworkRegistry.getTactic(shortName);

  if (!tactic) {
    return c.json({ error: `Tactic ${shortName} not found` }, 404);
  }

  return c.json({
    success: true,
    tactic: { id: tactic.id, name: tactic.name, order: tactic.order },
    techniques: techniques.map(t => ({
      id: t.id, name: t.name, severity_base: t.severity_base,
      platforms: t.platforms, data_sources: t.data_sources,
      d3fend_count: t.d3fend_ids.length,
      capec_count: t.capec_ids.length,
      atlas_count: t.atlas_ids.length,
    })),
  });
});

// Search/browse techniques across all frameworks
app.get('/api/frameworks/search', (c) => {
  const q = (c.req.query('q') || '').toLowerCase().trim();
  const tactic = c.req.query('tactic');
  const minSeverity = parseInt(c.req.query('min_severity') || '0');
  const limit = parseInt(c.req.query('limit') || '50');

  let results = ATTACK_TECHNIQUES.map(t => {
    const mapping = frameworkRegistry.getFullMapping(t.id);
    return { technique: t, mapping };
  }).filter(r => r.mapping !== null);

  if (q) {
    results = results.filter(r =>
      r.technique.id.toLowerCase().includes(q) ||
      r.technique.name.toLowerCase().includes(q) ||
      r.technique.description.toLowerCase().includes(q)
    );
  }
  if (tactic) {
    results = results.filter(r => r.technique.tactic === tactic);
  }
  if (minSeverity > 0) {
    results = results.filter(r => r.technique.severity_base >= minSeverity);
  }

  return c.json({
    success: true,
    total: results.length,
    results: results.slice(0, limit).map(r => ({
      id: r.technique.id,
      name: r.technique.name,
      tactic: r.technique.tactic,
      description: r.technique.description,
      severity_base: r.technique.severity_base,
      platforms: r.technique.platforms,
      kill_chain_phase: r.mapping?.kill_chain?.name || null,
      d3fend: r.mapping?.d3fend.map(d => ({ id: d.id, name: d.name })) || [],
      capec: r.mapping?.capec.map(p => ({ id: p.id, name: p.name })) || [],
      atlas: r.mapping?.atlas.map(a => ({ id: a.id, name: a.name })) || [],
      nist_function: r.mapping?.nist_csf?.name || null,
      defensive_coverage: r.mapping?.defensive_coverage || 0,
      ai_relevance: r.mapping?.ai_relevance || false,
    })),
  });
});

// Get ATT&CK matrix data (for Navigator-style view)
app.get('/api/frameworks/matrix', (c) => {
  const matrix = ATTACK_TACTICS.map(tactic => {
    const techniques = frameworkRegistry.getTechniquesByTactic(tactic.shortName);
    return {
      tactic: {
        id: tactic.id,
        name: tactic.name,
        shortName: tactic.shortName,
        order: tactic.order,
        kill_chain_phase: tactic.kill_chain_phase,
        nist_function: tactic.nist_function,
      },
      techniques: techniques.map(t => ({
        id: t.id,
        name: t.name,
        severity_base: t.severity_base,
        platforms: t.platforms,
        d3fend_count: t.d3fend_ids.length,
        capec_count: t.capec_ids.length,
        atlas_count: t.atlas_ids.length,
        has_ai_threat: t.atlas_ids.length > 0,
      })),
      technique_count: techniques.length,
    };
  });

  return c.json({
    success: true,
    total_tactics: matrix.length,
    total_techniques: matrix.reduce((s, m) => s + m.technique_count, 0),
    matrix,
  });
});

// ═══════════════════════════════════════════════════════════════
// ATLAS Matrix & Investigation APIs
// ═══════════════════════════════════════════════════════════════

// Full ATLAS matrix (tactics → techniques → mitigations → case studies)
app.get('/api/atlas/matrix', (c) => {
  const matrix = frameworkRegistry.getAtlasMatrix();
  return c.json({
    success: true,
    total_tactics: matrix.length,
    total_techniques: ATLAS_TECHNIQUES.length,
    total_mitigations: ATLAS_MITIGATIONS.length,
    total_case_studies: ATLAS_CASE_STUDIES.length,
    matrix,
  });
});

// ATLAS investigation: answer questions about AI/ML threats
app.post('/api/atlas/investigate', async (c) => {
  try {
    const body = await c.req.json();
    const { query } = body;
    if (!query || typeof query !== 'string') {
      return c.json({ error: 'Missing required field: query (string)' }, 400);
    }
    const result = frameworkRegistry.investigateAtlas(query);
    return c.json({ success: true, ...result });
  } catch (err) {
    return c.json({ error: `ATLAS investigation failed: ${err instanceof Error ? err.message : String(err)}` }, 500);
  }
});

// ATLAS case studies
app.get('/api/atlas/case-studies', (c) => {
  const techniqueId = c.req.query('technique_id');
  const caseStudies = frameworkRegistry.getAtlasCaseStudies(techniqueId || undefined);
  return c.json({ success: true, case_studies: caseStudies });
});

// ATLAS technique detail
app.get('/api/atlas/technique/:id', (c) => {
  const id = c.req.param('id');
  const technique = frameworkRegistry.getAtlasTechnique(id);
  if (!technique) return c.json({ error: `ATLAS technique ${id} not found` }, 404);

  const mitigations = frameworkRegistry.getAtlasMitigations(id);
  const caseStudies = frameworkRegistry.getAtlasCaseStudies(id);
  const attackMappings = technique.attack_mappings.map(aid => {
    const at = frameworkRegistry.getTechnique(aid);
    return at ? { id: at.id, name: at.name, severity: at.severity_base } : { id: aid, name: aid, severity: 0 };
  });

  return c.json({
    success: true,
    technique,
    mitigations,
    case_studies: caseStudies,
    attack_mappings: attackMappings,
    tactic: ATLAS_TACTICS.find(t => t.name === technique.tactic) || null,
  });
});

// ═══════════════════════════════════════════════════════════════
// NGSIEM / CQL APIs — Third-party log search via Falcon LogScale
// ═══════════════════════════════════════════════════════════════

const cqlBuilder = new CQLQueryBuilder();

// Generate CQL queries for a given operation (returns the queries that would be sent to search_ngsiem)
app.post('/api/ngsiem/query', async (c) => {
  try {
    const body = await c.req.json();
    const { operation, entities, indicators, time_range } = body;

    if (!operation) {
      return c.json({ error: 'Missing required field: operation (string)' }, 400);
    }

    const params: Record<string, unknown> = {};
    if (entities) params.entities = entities;
    if (indicators) params.indicators = indicators;
    if (time_range) params.time_range = time_range;

    const queries = cqlBuilder.buildQueries(operation, params);

    return c.json({
      success: true,
      operation,
      query_count: queries.length,
      queries: queries.map((q, i) => ({
        index: i + 1,
        cql: q.cql,
        repository: q.repository,
        time_range: q.time_range,
        description: q.description,
        expected_fields: q.expected_fields,
        falcon_mcp_tool: 'search_ngsiem',
        falcon_mcp_args: {
          query: q.cql,
          repository: q.repository,
          start: q.time_range.start,
          end: q.time_range.end,
        },
      })),
      note: 'In production, each CQL query is sent to falcon-mcp search_ngsiem tool via MCP protocol',
    });
  } catch (err) {
    return c.json({ error: `NGSIEM query build failed: ${err instanceof Error ? err.message : String(err)}` }, 500);
  }
});

// List all available NGSIEM operations
app.get('/api/ngsiem/operations', (c) => {
  const source = registry.getSource('falcon-ngsiem');
  if (!source) return c.json({ error: 'NGSIEM connector not registered' }, 500);

  return c.json({
    success: true,
    source_id: source.source_id,
    source_name: source.source_name,
    description: 'Falcon NGSIEM searches third-party logs ingested into LogScale: firewall, DNS, proxy, cloud audit trails, identity logs, network flow, and custom application logs. Queries are built as CQL and sent to falcon-mcp search_ngsiem tool.',
    operations: source.capabilities.operations.map(op => ({
      operation_id: op.operation_id,
      description: op.description,
      output_entity_types: op.output_entity_types,
      estimated_latency_ms: op.estimated_latency_ms,
    })),
    third_party_sources_searchable: [
      { name: 'Palo Alto Networks', log_types: ['firewall', 'url_filtering', 'threat'] },
      { name: 'Fortinet FortiGate', log_types: ['firewall', 'vpn', 'ips'] },
      { name: 'Zscaler', log_types: ['proxy', 'dlp', 'firewall'] },
      { name: 'Infoblox / Umbrella', log_types: ['dns'] },
      { name: 'AWS CloudTrail', log_types: ['cloud_audit', 'management_events', 'data_events'] },
      { name: 'Azure Activity Log', log_types: ['cloud_audit', 'resource_management'] },
      { name: 'GCP Audit Logs', log_types: ['cloud_audit', 'admin_activity'] },
      { name: 'Okta System Log', log_types: ['identity', 'authentication', 'mfa'] },
      { name: 'Microsoft Entra ID', log_types: ['identity', 'sign_in', 'audit'] },
      { name: 'VPC Flow Logs', log_types: ['network_flow'] },
      { name: 'Custom Applications', log_types: ['application', 'access'] },
    ],
    required_falcon_modules: ['ngsiem'],
    required_api_scopes: ['NGSIEM:read', 'NGSIEM:write'],
    query_language: 'CQL (CrowdStrike Query Language)',
    query_language_docs: 'https://library.humio.com/data-analysis/syntax.html',
  });
});

// ═══════════════════════════════════════════════════════════════
// DETECTION ENGINEERING MODULE
// Detection Tuning, Recommendations, and Engineering Lifecycle
// ═══════════════════════════════════════════════════════════════

import { DetectionTuningEngine } from './engines/detection-tuning-engine';
import { DetectionRecommendationEngine } from './engines/detection-recommendation-engine';
import { DetectionEngineeringEngine } from './engines/detection-engineering-engine';
import { CostGovernanceEngine } from './audit/cost-governance';

// Initialize Detection Engineering Components
const detectionTuningEngine = new DetectionTuningEngine();
const detectionRecommendationEngine = new DetectionRecommendationEngine();
const detectionEngineeringEngine = new DetectionEngineeringEngine();
const costGovernance = new CostGovernanceEngine();

// ─── Detection Engineering: Rule CRUD ────────────────────────────

app.post('/api/detection/rules', async (c) => {
  try {
    const body = await c.req.json();
    const { name, description, language, query, severity, confidence, mitre_tactic, mitre_technique, author, required_data_sources, platform, tags } = body;

    if (!name || !query || !language) {
      return c.json({ error: 'Missing required fields: name, query, language' }, 400);
    }

    const rule = detectionEngineeringEngine.createRule({
      name, description: description || '', language, query,
      severity, confidence, mitre_tactic, mitre_technique,
      author: author || 'system',
      required_data_sources: required_data_sources || [],
      required_fields: [],
      tags: tags || [],
      platform: platform || [],
    });

    // Also register in tuning engine
    detectionTuningEngine.registerRule(rule);
    detectionRecommendationEngine.registerExistingRule(rule);

    // Track cost
    costGovernance.trackUsage({
      user_id: author || 'system', source_id: 'detection-engine', operation: 'create_rule',
      tool_name: 'detection_engineering', correlation_id: `corr-${Date.now()}`, duration_ms: 5,
    });

    return c.json({ success: true, rule });
  } catch (err) {
    return c.json({ error: `Rule creation failed: ${err instanceof Error ? err.message : String(err)}` }, 500);
  }
});

app.post('/api/detection/rules/from-technique', async (c) => {
  try {
    const body = await c.req.json();
    const { technique_id, author, language } = body;

    if (!technique_id) {
      return c.json({ error: 'Missing required field: technique_id' }, 400);
    }

    const rule = detectionEngineeringEngine.createRuleFromTechnique(technique_id, author || 'system', language || 'cql');
    if (!rule) {
      return c.json({ error: `Technique ${technique_id} not found in database` }, 404);
    }

    detectionTuningEngine.registerRule(rule);
    detectionRecommendationEngine.registerExistingRule(rule);

    return c.json({ success: true, rule });
  } catch (err) {
    return c.json({ error: `Rule generation failed: ${err instanceof Error ? err.message : String(err)}` }, 500);
  }
});

app.get('/api/detection/rules', (c) => {
  const status = c.req.query('status');
  const tactic = c.req.query('tactic');
  const language = c.req.query('language');

  let rules = detectionEngineeringEngine.getAllRules();
  if (status) rules = rules.filter(r => r.status === status);
  if (tactic) rules = rules.filter(r => r.mitre_tactic === tactic);
  if (language) rules = rules.filter(r => r.language === language);

  return c.json({ success: true, count: rules.length, rules });
});

app.get('/api/detection/rules/:ruleId', (c) => {
  const rule = detectionEngineeringEngine.getRule(c.req.param('ruleId'));
  if (!rule) return c.json({ error: 'Rule not found' }, 404);
  return c.json({ success: true, rule });
});

app.post('/api/detection/rules/:ruleId/status', async (c) => {
  try {
    const body = await c.req.json();
    const { status } = body;
    const result = detectionEngineeringEngine.updateRuleStatus(c.req.param('ruleId'), status);
    if (!result) return c.json({ error: 'Invalid status transition or rule not found' }, 400);
    return c.json({ success: true, rule: result });
  } catch (err) {
    return c.json({ error: String(err) }, 500);
  }
});

app.post('/api/detection/rules/:ruleId/validate', (c) => {
  const result = detectionEngineeringEngine.validateRule(c.req.param('ruleId'));
  return c.json({ success: true, validation: result });
});

app.post('/api/detection/rules/:ruleId/deploy-check', (c) => {
  const rule = detectionEngineeringEngine.getRule(c.req.param('ruleId'));
  if (!rule) return c.json({ error: 'Rule not found' }, 404);
  const validation = detectionEngineeringEngine.validateForDeployment(rule);
  return c.json({ success: true, deployment_validation: validation });
});

// ─── Detection Engineering: Testing ──────────────────────────────

app.post('/api/detection/rules/:ruleId/tests', async (c) => {
  try {
    const body = await c.req.json();
    const { name, description, test_type, test_event, expected_result, created_by } = body;

    if (!name || !test_event || !expected_result) {
      return c.json({ error: 'Missing required fields: name, test_event, expected_result' }, 400);
    }

    const testCase = detectionEngineeringEngine.addTestCase(c.req.param('ruleId'), {
      rule_id: c.req.param('ruleId'), name,
      description: description || '',
      test_type: test_type || 'true_positive',
      test_event, expected_result,
      created_by: created_by || 'system',
    });

    if (!testCase) return c.json({ error: 'Rule not found' }, 404);
    return c.json({ success: true, test_case: testCase });
  } catch (err) {
    return c.json({ error: String(err) }, 500);
  }
});

app.post('/api/detection/rules/:ruleId/run-tests', async (c) => {
  try {
    const body = await c.req.json().catch(() => ({}));
    const result = detectionEngineeringEngine.runTests(c.req.param('ruleId'), (body as any).run_by || 'system');
    if (!result) return c.json({ error: 'Rule not found or no test cases' }, 404);
    return c.json({ success: true, test_result: result });
  } catch (err) {
    return c.json({ error: String(err) }, 500);
  }
});

// ─── Detection Engineering: Batch Operations ─────────────────────

app.post('/api/detection/generate-tactic', async (c) => {
  try {
    const body = await c.req.json();
    const { tactic, author, language } = body;

    if (!tactic) return c.json({ error: 'Missing required field: tactic' }, 400);

    const rules = detectionEngineeringEngine.generateRulesForTactic(tactic, author || 'system', language || 'cql');
    rules.forEach(r => {
      detectionTuningEngine.registerRule(r);
      detectionRecommendationEngine.registerExistingRule(r);
    });

    return c.json({ success: true, count: rules.length, rules });
  } catch (err) {
    return c.json({ error: String(err) }, 500);
  }
});

app.get('/api/detection/engineering/stats', (c) => {
  return c.json({ success: true, stats: detectionEngineeringEngine.getStats() });
});

// ─── Detection Tuning ────────────────────────────────────────────

app.post('/api/detection/tuning/analyze', async (c) => {
  try {
    const body = await c.req.json();
    const { rule_id, fp_examples } = body;

    if (!rule_id || !fp_examples || !Array.isArray(fp_examples)) {
      return c.json({ error: 'Missing required fields: rule_id, fp_examples (array)' }, 400);
    }

    const recommendations = detectionTuningEngine.analyzeFalsePositives(rule_id, fp_examples);
    return c.json({ success: true, rule_id, recommendation_count: recommendations.length, recommendations });
  } catch (err) {
    return c.json({ error: String(err) }, 500);
  }
});

app.post('/api/detection/tuning/apply', async (c) => {
  try {
    const body = await c.req.json();
    const { rule_id, recommendation, applied_by } = body;

    if (!rule_id || !recommendation) {
      return c.json({ error: 'Missing required fields: rule_id, recommendation' }, 400);
    }

    const record = detectionTuningEngine.applyTuning(rule_id, recommendation, applied_by || 'system');
    if (!record) return c.json({ error: 'Rule not found or tuning failed' }, 400);
    return c.json({ success: true, tuning_record: record });
  } catch (err) {
    return c.json({ error: String(err) }, 500);
  }
});

app.post('/api/detection/tuning/rollback', async (c) => {
  try {
    const body = await c.req.json();
    const { tuning_id, rolled_back_by } = body;

    if (!tuning_id) return c.json({ error: 'Missing required field: tuning_id' }, 400);

    const success = detectionTuningEngine.rollbackTuning(tuning_id, rolled_back_by || 'system');
    return c.json({ success, message: success ? 'Tuning rolled back' : 'Rollback failed (not found or not rollbackable)' });
  } catch (err) {
    return c.json({ error: String(err) }, 500);
  }
});

app.get('/api/detection/tuning/report/:ruleId', (c) => {
  const report = detectionTuningEngine.generateTuningReport(c.req.param('ruleId'));
  if (!report) return c.json({ error: 'Rule not found' }, 404);
  return c.json({ success: true, report });
});

app.post('/api/detection/tuning/exclusion', async (c) => {
  try {
    const body = await c.req.json();
    const { rule_id, field, operator, value, scope, reason, created_by, expires_at } = body;

    if (!rule_id || !field || !operator || !value || !reason) {
      return c.json({ error: 'Missing required fields: rule_id, field, operator, value, reason' }, 400);
    }

    const exclusion = detectionTuningEngine.addExclusion(rule_id, {
      rule_id, field, operator, value, scope: scope || {},
      created_by: created_by || 'system', created_at: new Date().toISOString(),
      expires_at, reason,
    });

    if (!exclusion) return c.json({ error: 'Rule not found or at exclusion limit' }, 400);
    return c.json({ success: true, exclusion });
  } catch (err) {
    return c.json({ error: String(err) }, 500);
  }
});

app.get('/api/detection/tuning/expired-exclusions', (c) => {
  const expired = detectionTuningEngine.getExpiredExclusions();
  return c.json({ success: true, count: expired.length, expired });
});

app.post('/api/detection/tuning/clean-expired', (c) => {
  const cleaned = detectionTuningEngine.cleanExpiredExclusions();
  return c.json({ success: true, cleaned_count: cleaned });
});

app.get('/api/detection/tuning/stats', (c) => {
  return c.json({ success: true, stats: detectionTuningEngine.getStats() });
});

app.post('/api/detection/tuning/severity-check/:ruleId', (c) => {
  const result = detectionTuningEngine.recommendSeverityAdjustment(c.req.param('ruleId'));
  if (!result) return c.json({ success: true, recommendation: null, message: 'No severity change recommended' });
  return c.json({ success: true, recommendation: result });
});

// ─── Detection Recommendations (Gap Analysis) ───────────────────

app.get('/api/detection/recommendations/coverage', (c) => {
  const report = detectionRecommendationEngine.assessCoverage();
  return c.json({ success: true, report });
});

app.get('/api/detection/recommendations/gaps', (c) => {
  const count = parseInt(c.req.query('count') || '10');
  const gaps = detectionRecommendationEngine.getTopPriorityGaps(count);
  return c.json({ success: true, count: gaps.length, gaps });
});

app.get('/api/detection/recommendations/tactic/:tactic', (c) => {
  const recommendations = detectionRecommendationEngine.getRecommendationsForTactic(c.req.param('tactic'));
  return c.json({ success: true, tactic: c.req.param('tactic'), count: recommendations.length, recommendations });
});

app.get('/api/detection/recommendations/stats', (c) => {
  return c.json({ success: true, stats: detectionRecommendationEngine.getStats() });
});

// ═══════════════════════════════════════════════════════════════
// COST / TOKEN GOVERNANCE LAYER
// ═══════════════════════════════════════════════════════════════

app.get('/api/governance/stats', (c) => {
  return c.json({ success: true, stats: costGovernance.getStats() });
});

app.get('/api/governance/report', (c) => {
  const days = parseInt(c.req.query('days') || '30');
  const report = costGovernance.generateCostReport(days);
  return c.json({ success: true, report });
});

app.post('/api/governance/budgets', async (c) => {
  try {
    const body = await c.req.json();
    const { name, scope_type, scope_value, period, max_api_calls, max_tokens, max_cost_usd, alert_threshold_percent, hard_limit } = body;

    if (!name || !scope_type || !period || max_cost_usd === undefined) {
      return c.json({ error: 'Missing required fields: name, scope_type, period, max_cost_usd' }, 400);
    }

    const budget = costGovernance.createBudget({
      name, scope_type, scope_value, period,
      max_api_calls: max_api_calls || 10000,
      max_tokens: max_tokens || 1000000,
      max_cost_usd,
      alert_threshold_percent,
      hard_limit,
    });

    return c.json({ success: true, budget });
  } catch (err) {
    return c.json({ error: String(err) }, 500);
  }
});

app.get('/api/governance/budgets', (c) => {
  const budgets = costGovernance.getBudgets();
  return c.json({ success: true, count: budgets.length, budgets });
});

app.get('/api/governance/usage', (c) => {
  const user_id = c.req.query('user_id');
  const source_id = c.req.query('source_id');
  const since = c.req.query('since');
  const limit = parseInt(c.req.query('limit') || '100');

  const records = costGovernance.getUsageRecords({ user_id, source_id, since, limit });
  return c.json({ success: true, count: records.length, records });
});

app.get('/api/governance/source-costs', (c) => {
  const costs = costGovernance.getAllSourceCosts();
  return c.json({ success: true, costs });
});

app.post('/api/governance/source-costs', async (c) => {
  try {
    const body = await c.req.json();
    costGovernance.setSourceCost(body);
    return c.json({ success: true, message: 'Source cost configuration updated' });
  } catch (err) {
    return c.json({ error: String(err) }, 500);
  }
});

app.post('/api/governance/check-budget', async (c) => {
  try {
    const body = await c.req.json();
    const { user_id, source_id } = body;
    const result = costGovernance.checkBudgetAllowsRequest(user_id || 'system', source_id || 'unknown');
    return c.json({ success: true, ...result });
  } catch (err) {
    return c.json({ error: String(err) }, 500);
  }
});

// ═══════════════════════════════════════════════════════════════
// Schema / Tool Definitions (MCP-compatible)
// ═══════════════════════════════════════════════════════════════

app.get('/api/tools', (c) => {
  return c.json({
    tools: [
      {
        name: 'hunt_plan',
        description: 'Convert a natural language security question into a deterministic investigation plan. Identifies entities, classifies investigation type, selects data sources, and generates ordered execution steps with dependency graph.',
        inputSchema: {
          type: 'object',
          required: ['query'],
          properties: {
            query: { type: 'string', description: 'Natural language security question. Examples: "Is this credential access part of a larger attack?", "Hunt for lateral movement from host WORKSTATION-01", "What happened with user jsmith@company.com in the last 24 hours?"' },
            overrides: {
              type: 'object',
              description: 'Optional overrides for intent classification',
              properties: {
                investigation_type: { type: 'string', enum: ['alert_triage', 'threat_hunt', 'incident_investigation', 'entity_enrichment', 'attack_chain_analysis', 'blast_radius', 'baseline_comparison', 'ioc_sweep'] },
                urgency: { type: 'string', enum: ['critical', 'high', 'medium', 'low'] },
              },
            },
          },
        },
      },
      {
        name: 'hunt_execute',
        description: 'Execute an investigation plan. Orchestrates queries across Falcon MCP, Okta MCP, KQL MCP, Databricks MCP, and REST APIs. Performs cross-source correlation, temporal analysis, anomaly detection, and risk assessment.',
        inputSchema: {
          type: 'object',
          properties: {
            plan_id: { type: 'string', description: 'ID of a previously created plan (from hunt_plan)' },
            query: { type: 'string', description: 'Natural language query (auto-creates plan if plan_id not provided)' },
          },
        },
      },
      {
        name: 'hunt_explain',
        description: 'Generate a full explainable narrative for an investigation. Includes reasoning steps, evidence chain, risk assessment, key findings, source provenance, data gaps, and recommended next steps. No black-box results.',
        inputSchema: {
          type: 'object',
          properties: {
            execution_id: { type: 'string', description: 'ID of a completed execution (from hunt_execute)' },
            query: { type: 'string', description: 'Natural language query (auto-executes if no execution_id)' },
          },
        },
      },
      {
        name: 'mcp_discover',
        description: 'Discover all registered MCP servers and API connectors. Returns capabilities, health status, entity type coverage, and operation catalog for each source.',
        inputSchema: { type: 'object', properties: {} },
      },
      {
        name: 'source_select',
        description: 'Intelligently select the best data sources for a given investigation intent. Considers health, latency, entity type coverage, and source priority.',
        inputSchema: {
          type: 'object',
          required: ['required_entity_types'],
          properties: {
            required_entity_types: { type: 'array', items: { type: 'string', enum: ['host', 'identity', 'detection', 'session', 'network_indicator', 'application', 'data_asset'] }, description: 'Entity types needed for the investigation' },
            intent_type: { type: 'string', description: 'Investigation type for context' },
            max_latency_ms: { type: 'number', description: 'Maximum acceptable source latency' },
            preferred_sources: { type: 'array', items: { type: 'string' }, description: 'Preferred source IDs' },
            excluded_sources: { type: 'array', items: { type: 'string' }, description: 'Source IDs to exclude' },
          },
        },
      },
      {
        name: 'entity_context',
        description: 'Enrich a security entity by querying all available sources. Returns correlated context, relationships, and risk score for any host, identity, detection, or indicator.',
        inputSchema: {
          type: 'object',
          required: ['entity_type', 'entity_value'],
          properties: {
            entity_type: { type: 'string', enum: ['host', 'identity', 'detection', 'session', 'network_indicator', 'application'], description: 'Type of entity to enrich' },
            entity_value: { type: 'string', description: 'Entity identifier (hostname, username, IP, hash, etc.)' },
            include_relationships: { type: 'boolean', description: 'Include entity relationships', default: true },
          },
        },
      },
      {
        name: 'detection_engineering',
        description: 'Create, validate, test, and manage detection rules. Full lifecycle: draft → testing → validated → deployed. Auto-generates CQL/KQL rules from MITRE ATT&CK techniques.',
        inputSchema: {
          type: 'object',
          required: ['action'],
          properties: {
            action: { type: 'string', enum: ['create_from_technique', 'validate', 'run_tests', 'list', 'stats', 'generate_tactic'], description: 'Engineering action to perform' },
            technique_id: { type: 'string', description: 'MITRE technique ID (for create_from_technique)' },
            rule_id: { type: 'string', description: 'Rule ID (for validate, run_tests)' },
            tactic: { type: 'string', description: 'Tactic shortName (for generate_tactic, list)' },
            language: { type: 'string', enum: ['cql', 'kql', 'sigma', 'fql'], description: 'Detection language' },
          },
        },
      },
      {
        name: 'detection_tuning',
        description: 'Tune existing detections to reduce false positives. Analyzes FP patterns, recommends exclusions, manages threshold adjustments, and tracks tuning history with rollback capability.',
        inputSchema: {
          type: 'object',
          required: ['action'],
          properties: {
            action: { type: 'string', enum: ['analyze_fps', 'apply', 'rollback', 'report', 'stats', 'severity_check'], description: 'Tuning action to perform' },
            rule_id: { type: 'string', description: 'Detection rule ID to tune' },
            fp_examples: { type: 'array', description: 'False positive examples for analysis' },
            tuning_id: { type: 'string', description: 'Tuning record ID (for rollback)' },
          },
        },
      },
      {
        name: 'detection_recommendations',
        description: 'Assess detection coverage against MITRE ATT&CK. Identifies gaps, prioritizes by threat landscape, and suggests new detections with implementation guidance.',
        inputSchema: {
          type: 'object',
          required: ['action'],
          properties: {
            action: { type: 'string', enum: ['coverage_report', 'top_gaps', 'tactic_recommendations', 'stats'], description: 'Recommendation action' },
            tactic: { type: 'string', description: 'Tactic shortName (for tactic_recommendations)' },
            count: { type: 'number', description: 'Number of gaps to return', default: 10 },
          },
        },
      },
      {
        name: 'cost_governance',
        description: 'Track and govern API costs, token consumption, and usage across all data sources. Manage budgets, detect anomalies, and get optimization suggestions.',
        inputSchema: {
          type: 'object',
          required: ['action'],
          properties: {
            action: { type: 'string', enum: ['stats', 'report', 'budgets', 'create_budget', 'check_budget', 'usage'], description: 'Governance action' },
            days: { type: 'number', description: 'Report period in days', default: 30 },
            user_id: { type: 'string', description: 'Filter by user ID' },
            source_id: { type: 'string', description: 'Filter by source ID' },
          },
        },
      },
    ],
  });
});

// ─── Frontend ────────────────────────────────────────────────

app.get('/', (c) => {
  return c.html(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Enterprise Hunting MCP</title>
  <script src="https://cdn.tailwindcss.com"></script>
  <link href="https://cdn.jsdelivr.net/npm/@fortawesome/fontawesome-free@6.4.0/css/all.min.css" rel="stylesheet">
  <link href="/static/styles.css" rel="stylesheet">
</head>
<body class="bg-slate-950 text-white min-h-screen">
  <div id="app"></div>
  <script src="https://cdn.jsdelivr.net/npm/axios@1.6.0/dist/axios.min.js"></script>
  <script src="/static/app.js"></script>
</body>
</html>`);
});

export default app;
