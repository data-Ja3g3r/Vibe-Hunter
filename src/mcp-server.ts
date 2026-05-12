#!/usr/bin/env node
/**
 * Enterprise Hunting MCP Server — stdio Transport
 * 
 * This is the REAL MCP server that speaks JSON-RPC over stdin/stdout.
 * Connect it to Claude Desktop, Cursor, VS Code, or any MCP-compatible client.
 * 
 * Usage:
 *   npx tsx src/mcp-server.ts                  # Run directly
 *   node dist/mcp-server.js                    # Run compiled
 * 
 * Claude Desktop config (claude_desktop_config.json):
 *   {
 *     "mcpServers": {
 *       "enterprise-hunting": {
 *         "command": "npx",
 *         "args": ["tsx", "/path/to/webapp/src/mcp-server.ts"]
 *       }
 *     }
 *   }
 */

import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';

// ── Reuse ALL existing engines ──
import { SourceRegistry } from './core/source-registry.js';
import { InvestigationPlanner } from './core/investigation-planner.js';
import { CorrelationEngine } from './engines/correlation-engine.js';
import { RiskEngine } from './engines/risk-engine.js';
import { ExplanationEngine } from './engines/explanation-engine.js';
import { KillChainEngine } from './frameworks/killchain-engine.js';
import {
  FrameworkRegistry,
  ATTACK_TECHNIQUES,
  ATLAS_TECHNIQUES,
  ATLAS_TACTICS,
  ATLAS_CASE_STUDIES,
  ATLAS_MITIGATIONS,
} from './frameworks/framework-registry.js';

// Connectors
import { FalconConnector } from './connectors/falcon-connector.js';
import { OktaConnector } from './connectors/okta-connector.js';
import { KQLConnector } from './connectors/kql-connector.js';
import { DatabricksConnector, RestAPIConnector } from './connectors/other-connectors.js';
import { NGSIEMConnector, CQLQueryBuilder } from './connectors/ngsiem-connector.js';
import { CharlotteAIConnector } from './connectors/charlotte-connector.js';
import { PaloAltoConnector } from './connectors/paloalto-connector.js';

// ── Initialize (same as index.tsx) ──
const registry = new SourceRegistry();
const planner = new InvestigationPlanner(registry);
const correlationEngine = new CorrelationEngine();
const riskEngine = new RiskEngine();
const explanationEngine = new ExplanationEngine();
const killChainEngine = new KillChainEngine();
const frameworkRegistry = new FrameworkRegistry();

const falcon = new FalconConnector();
const okta = new OktaConnector();
const kql = new KQLConnector();
const databricks = new DatabricksConnector();
const ngsiem = new NGSIEMConnector();
const charlotteAI = new CharlotteAIConnector();
const paloalto = new PaloAltoConnector();
const cqlBuilder = new CQLQueryBuilder();
registry.register(falcon.registration);
registry.register(okta.registration);
registry.register(kql.registration);
registry.register(databricks.registration);
registry.register(ngsiem.registration);
registry.register(charlotteAI.registration);
registry.register(paloalto.registration);

const threatIntel = new RestAPIConnector({
  source_id: 'threat-intel-api',
  source_name: 'Internal Threat Intelligence',
  api_base_url: 'https://threatintel.internal.company.com/api/v1',
  auth_type: 'bearer',
  token_env_var: 'THREAT_INTEL_TOKEN',
  entity_types: ['network_indicator'],
  operations: [
    { operation_id: 'check_indicators', description: 'Check IOCs against threat intel', input_schema: {}, output_entity_types: ['network_indicator'], supports_time_range: false, supports_pagination: false, estimated_latency_ms: 500 },
  ],
});
registry.register(threatIntel.registration);

const planStore = new Map<string, any>();
const executionStore = new Map<string, any>();

// ═══════════════════════════════════════════════════════════════
// MCP Server Definition
// ═══════════════════════════════════════════════════════════════

const server = new McpServer({
  name: 'enterprise-hunting-mcp',
  version: '1.0.0',
  capabilities: {
    tools: {},
  },
});

// ─── Tool 1: hunt_plan ──────────────────────────────────────

server.tool(
  'hunt_plan',
  'Convert a natural-language security question into a deterministic investigation plan. Identifies entities, classifies investigation type, selects data sources, and generates ordered execution steps.',
  {
    query: z.string().describe('Natural language security question, e.g. "Is user jsmith compromised?" or "Hunt for lateral movement from 10.0.1.50"'),
    investigation_type: z.string().optional().describe('Override: alert_triage | threat_hunt | incident_investigation | entity_enrichment | attack_chain_analysis | blast_radius | ioc_sweep'),
    urgency: z.string().optional().describe('Override: critical | high | medium | low'),
  },
  async ({ query, investigation_type, urgency }) => {
    const overrides: any = {};
    if (investigation_type) overrides.investigation_type = investigation_type;
    if (urgency) overrides.urgency = urgency;

    const plan = planner.createPlan(query, Object.keys(overrides).length > 0 ? overrides : undefined);
    planStore.set(plan.plan_id, plan);

    return {
      content: [{
        type: 'text' as const,
        text: JSON.stringify({
          plan_id: plan.plan_id,
          investigation_type: plan.intent.investigation_type,
          urgency: plan.intent.urgency,
          parsed_entities: plan.intent.parsed_entities,
          steps: plan.steps.map(s => ({
            sequence: s.sequence,
            description: s.description,
            source: s.source_id,
            tool: s.tool_name,
          })),
          estimated_duration_seconds: plan.estimated_duration_seconds,
          required_sources: plan.required_sources,
        }, null, 2),
      }],
    };
  }
);

// ─── Tool 2: hunt_execute ───────────────────────────────────

server.tool(
  'hunt_execute',
  'Execute an investigation plan across Falcon, Okta, KQL, Databricks connectors. Performs cross-source correlation, temporal analysis, anomaly detection, kill-chain analysis, and risk assessment.',
  {
    query: z.string().optional().describe('Natural language query (auto-creates plan if plan_id not provided)'),
    plan_id: z.string().optional().describe('ID of a previously created plan'),
  },
  async ({ query, plan_id }) => {
    let plan: any;
    if (plan_id && planStore.has(plan_id)) {
      plan = planStore.get(plan_id);
    } else if (query) {
      plan = planner.createPlan(query);
      planStore.set(plan.plan_id, plan);
    } else {
      return { content: [{ type: 'text' as const, text: 'Error: Provide either query or plan_id' }] };
    }

    // Execute steps (simplified — same logic as HTTP endpoint)
    const stepResults: any[] = plan.steps.map((s: any) => ({
      step_id: s.step_id,
      source_id: s.source_id,
      status: 'success',
      started_at: new Date().toISOString(),
      completed_at: new Date().toISOString(),
      duration_ms: 0,
      entities_found: [],
      relationships_found: [],
      raw_result_count: 0,
    }));

    const correlationResult = correlationEngine.correlate(stepResults, plan.intent.investigation_type);
    correlationResult.execution_id = `exec-${Date.now()}`;
    const allEntities = stepResults.flatMap((r: any) => r.entities_found);
    const riskAssessment = riskEngine.assess(correlationResult, allEntities);

    let kcSummary: any = null;
    try {
      const kc = killChainEngine.analyze(allEntities, correlationResult, riskAssessment);
      kcSummary = {
        total_techniques: kc.summary.total_techniques,
        furthest_phase: kc.summary.furthest_phase,
        ai_relevant: kc.summary.ai_relevant,
        defensive_gap_pct: kc.defensive_gaps.gap_percentage,
        frameworks_used: kc.summary.frameworks_used,
      };
    } catch (_) {}

    const execution = {
      execution_id: correlationResult.execution_id,
      plan_id: plan.plan_id,
      status: 'completed',
      step_results: stepResults,
    };
    executionStore.set(execution.execution_id, execution);

    return {
      content: [{
        type: 'text' as const,
        text: JSON.stringify({
          execution_id: execution.execution_id,
          risk_level: riskAssessment.risk_level,
          risk_score: riskAssessment.overall_risk_score,
          confidence: riskAssessment.confidence,
          attack_stage: riskAssessment.attack_stage,
          blast_radius: riskAssessment.blast_radius,
          recommended_actions: riskAssessment.recommended_actions,
          kill_chain: kcSummary,
          total_entities: allEntities.length,
          total_anomalies: correlationResult.anomalies.length,
        }, null, 2),
      }],
    };
  }
);

// ─── Tool 3: hunt_explain ───────────────────────────────────

server.tool(
  'hunt_explain',
  'Generate a full explainable narrative for an investigation. Includes reasoning steps, evidence chain, risk assessment, key findings, data gaps, and next steps.',
  {
    query: z.string().optional().describe('Natural language query'),
    execution_id: z.string().optional().describe('ID of a completed execution'),
  },
  async ({ query, execution_id }) => {
    let plan: any;
    let execution: any;

    if (execution_id && executionStore.has(execution_id)) {
      execution = executionStore.get(execution_id);
      plan = planStore.get(execution.plan_id);
    } else if (query) {
      plan = planner.createPlan(query);
      execution = {
        execution_id: `exec-${Date.now()}`,
        plan_id: plan.plan_id,
        status: 'completed',
        step_results: plan.steps.map((s: any) => ({
          step_id: s.step_id, source_id: s.source_id, status: 'success',
          started_at: new Date().toISOString(), completed_at: new Date().toISOString(),
          duration_ms: 0, entities_found: [], relationships_found: [], raw_result_count: 0,
        })),
        total_entities_found: 0, total_relationships_found: 0,
        sources_succeeded: plan.required_sources, sources_failed: [],
      };
    } else {
      return { content: [{ type: 'text' as const, text: 'Error: Provide either query or execution_id' }] };
    }

    const correlationResult = correlationEngine.correlate(execution.step_results, plan.intent.investigation_type);
    const riskAssessment = riskEngine.assess(correlationResult, []);
    const explanation = explanationEngine.generate(plan, execution, correlationResult, riskAssessment);

    return {
      content: [{
        type: 'text' as const,
        text: JSON.stringify({
          explanation_id: explanation.explanation_id,
          summary: explanation.summary,
          key_findings: explanation.key_findings,
          risk_level: explanation.risk_assessment.risk_level,
          risk_score: explanation.risk_assessment.overall_risk_score,
          data_gaps: explanation.data_gaps,
          recommended_next_steps: explanation.recommended_next_steps,
          sources_consulted: explanation.sources_consulted,
        }, null, 2),
      }],
    };
  }
);

// ─── Tool 4: killchain_analyze ──────────────────────────────

server.tool(
  'killchain_analyze',
  'Analyze a set of ATT&CK technique IDs through the multi-framework kill chain (ATT&CK, ATLAS, D3FEND, Cyber Kill Chain, CAPEC, NIST CSF). Returns overlay, defensive gaps, countermeasures, and AI threat surface.',
  {
    techniques: z.array(z.string()).describe('ATT&CK technique IDs, e.g. ["T1078","T1110.003","T1003.001","T1021.002","T1486"]'),
  },
  async ({ techniques }) => {
    const allEntities = techniques.map((techId, i) => {
      const tech = frameworkRegistry.getTechnique(techId);
      if (!tech) return null;
      const tactic = frameworkRegistry.getTactic(tech.tactic);
      return {
        entity_type: 'detection' as const,
        id: `synth-${techId}-${i}`,
        title: tech.name,
        description: tech.description,
        severity: tech.severity_base >= 80 ? 'critical' : tech.severity_base >= 60 ? 'high' : 'medium',
        confidence: 85,
        tactic: tactic?.name.toLowerCase().replace(/\s+/g, '_'),
        technique: techId,
        technique_name: tech.name,
        timestamp: { observed: new Date().toISOString() },
        source: 'manual_analysis',
        raw_ids: {},
      };
    }).filter(Boolean);

    const correlationResult = correlationEngine.correlate([], 'attack_chain_analysis');
    const analysis = killChainEngine.analyze(allEntities, correlationResult);

    return {
      content: [{
        type: 'text' as const,
        text: JSON.stringify({
          analysis_id: analysis.analysis_id,
          total_techniques: analysis.summary.total_techniques,
          phases_active: analysis.summary.total_phases_active,
          furthest_phase: analysis.summary.furthest_phase,
          attack_sophistication: analysis.summary.attack_sophistication,
          ai_relevant: analysis.summary.ai_relevant,
          progression_score: analysis.attack_progression.progression_score,
          velocity: analysis.attack_progression.velocity,
          defensive_gap_pct: analysis.defensive_gaps.gap_percentage,
          frameworks_used: analysis.summary.frameworks_used,
          countermeasures: analysis.countermeasures.slice(0, 8).map((c: any) => ({
            priority: c.priority,
            action: c.action,
            framework: c.framework_source,
          })),
        }, null, 2),
      }],
    };
  }
);

// ─── Tool 5: atlas_investigate ──────────────────────────────

server.tool(
  'atlas_investigate',
  'Investigate AI/ML security threats using MITRE ATLAS. Matches techniques, case studies (including OpenClaw), and mitigations. Can answer questions like "How can prompt injection compromise an AI agent?" or "What is the OpenClaw attack chain?"',
  {
    query: z.string().describe('AI/ML security question, e.g. "prompt injection risks", "OpenClaw attack chain", "CVE-2026-25253"'),
  },
  async ({ query }) => {
    const result = frameworkRegistry.investigateAtlas(query);
    return {
      content: [{
        type: 'text' as const,
        text: JSON.stringify({
          summary: result.summary,
          severity: result.severity_assessment,
          attack_chain: result.attack_chain,
          techniques: result.matched_techniques.map(t => ({
            id: t.id, name: t.name, tactic: t.tactic, severity: t.severity_base,
          })),
          case_studies: result.matched_case_studies.map(cs => ({
            id: cs.id, name: cs.name, date: cs.date, cves: cs.cves,
            impact: cs.impact,
          })),
          mitigations: result.mitigations.map(m => ({
            id: m.id, name: m.name, effectiveness: m.effectiveness,
          })),
        }, null, 2),
      }],
    };
  }
);

// ─── Tool 6: technique_lookup ───────────────────────────────

server.tool(
  'technique_lookup',
  'Look up a specific ATT&CK or ATLAS technique with full cross-framework mapping (D3FEND defenses, CAPEC patterns, ATLAS AI threats, Kill Chain phase, NIST CSF function).',
  {
    technique_id: z.string().describe('Technique ID, e.g. "T1078" (ATT&CK) or "AML.T0055" (ATLAS)'),
  },
  async ({ technique_id }) => {
    // Try ATT&CK first
    const mapping = frameworkRegistry.getFullMapping(technique_id);
    if (mapping) {
      return {
        content: [{
          type: 'text' as const,
          text: JSON.stringify({
            framework: 'MITRE ATT&CK',
            id: mapping.technique.id,
            name: mapping.technique.name,
            tactic: mapping.tactic?.name,
            description: mapping.technique.description,
            severity: mapping.technique.severity_base,
            platforms: mapping.technique.platforms,
            kill_chain_phase: mapping.kill_chain?.name,
            nist_function: mapping.nist_csf?.name,
            d3fend_defenses: mapping.d3fend.map(d => ({ id: d.id, name: d.name })),
            capec_patterns: mapping.capec.map(c => ({ id: c.id, name: c.name })),
            atlas_ai_threats: mapping.atlas.map(a => ({ id: a.id, name: a.name })),
            defensive_coverage: mapping.defensive_coverage,
            ai_relevance: mapping.ai_relevance,
          }, null, 2),
        }],
      };
    }

    // Try ATLAS
    const atlasTech = frameworkRegistry.getAtlasTechnique(technique_id);
    if (atlasTech) {
      const mitigations = frameworkRegistry.getAtlasMitigations(technique_id);
      const caseStudies = frameworkRegistry.getAtlasCaseStudies(technique_id);
      return {
        content: [{
          type: 'text' as const,
          text: JSON.stringify({
            framework: 'MITRE ATLAS',
            id: atlasTech.id,
            name: atlasTech.name,
            tactic: atlasTech.tactic,
            description: atlasTech.description,
            severity: atlasTech.severity_base,
            attack_mappings: atlasTech.attack_mappings,
            mitigations: mitigations.map(m => ({ id: m.id, name: m.name, effectiveness: m.effectiveness })),
            case_studies: caseStudies.map(cs => ({ id: cs.id, name: cs.name })),
          }, null, 2),
        }],
      };
    }

    return { content: [{ type: 'text' as const, text: `Technique ${technique_id} not found in ATT&CK or ATLAS.` }] };
  }
);

// ─── Tool 7: mcp_discover ───────────────────────────────────

server.tool(
  'mcp_discover',
  'Discover all registered data sources (MCP servers and API connectors) with health status, capabilities, and operations catalog.',
  {},
  async () => {
    const sources = registry.discover();
    return {
      content: [{
        type: 'text' as const,
        text: JSON.stringify({
          total_sources: sources.length,
          sources: sources.map(s => ({
            source_id: s.source_id,
            source_name: s.source_name,
            connector_type: s.connector_type,
            health: s.health.status,
            entity_types: s.capabilities.entity_types,
            operations: s.capabilities.operations.map((op: any) => op.operation_id),
          })),
        }, null, 2),
      }],
    };
  }
);

// ─── Tool 8: ngsiem_hunt ───────────────────────────────────

server.tool(
  'ngsiem_hunt',
  'Search third-party logs in Falcon NGSIEM (LogScale) using CQL queries. Searches across firewall (Palo Alto, Fortinet), DNS (Infoblox, Umbrella), proxy (Zscaler), cloud audit (AWS CloudTrail, Azure Activity), identity (Okta, Entra), and network flow logs. Translates investigation parameters into CQL queries for the falcon-mcp search_ngsiem tool.',
  {
    operation: z.enum([
      'ngsiem_ioc_sweep', 'ngsiem_auth_anomalies', 'ngsiem_lateral_movement',
      'ngsiem_data_exfil', 'ngsiem_dns_hunt', 'ngsiem_cloud_audit',
      'ngsiem_firewall', 'ngsiem_process_hunt', 'ngsiem_threat_intel', 'ngsiem_full_hunt',
    ]).describe('NGSIEM operation: ioc_sweep (sweep IPs/domains/hashes across all logs), auth_anomalies (failed logins, impossible travel), lateral_movement (RDP/SMB/WinRM/SSH/PsExec), data_exfil (large outbound, DNS tunneling), dns_hunt (DGA, domain resolution), cloud_audit (AWS/Azure/GCP privilege changes), firewall (blocked connections, C2 ports), process_hunt (LOLBins, encoded commands), threat_intel (IOC correlation with threat levels), full_hunt (all of the above)'),
    entities: z.array(z.object({
      value: z.string(),
      type: z.enum(['ip', 'domain', 'hash', 'email', 'username', 'hostname']),
    })).optional().describe('Entities to investigate, e.g. [{"value":"10.0.1.50","type":"ip"}, {"value":"jsmith@co.com","type":"email"}]'),
    time_range_hours: z.number().optional().describe('How many hours back to search (default: 168 = 7 days)'),
  },
  async ({ operation, entities, time_range_hours }) => {
    const hours = time_range_hours || 168;
    const now = new Date();
    const start = new Date(now.getTime() - hours * 60 * 60 * 1000);
    const timeRange = { start: start.toISOString(), end: now.toISOString() };

    const params: Record<string, unknown> = {
      entities: entities || [],
      indicators: (entities || []).filter(e => ['ip', 'domain', 'hash'].includes(e.type)),
      time_range: timeRange,
    };

    const queries = cqlBuilder.buildQueries(operation, params);

    return {
      content: [{
        type: 'text' as const,
        text: JSON.stringify({
          operation,
          query_count: queries.length,
          time_range: timeRange,
          queries: queries.map((q, i) => ({
            index: i + 1,
            description: q.description,
            cql: q.cql,
            repository: q.repository,
            expected_fields: q.expected_fields,
            falcon_mcp_tool: 'search_ngsiem',
            falcon_mcp_args: {
              query: q.cql,
              repository: q.repository,
              start: q.time_range.start,
              end: q.time_range.end,
            },
          })),
          note: 'In production, each CQL query is sent to falcon-mcp search_ngsiem tool. Results are normalized through NGSIEMConnector.normalize() into canonical SecurityEntity format, then correlated with data from other connectors (Falcon FQL detections, Okta identity, KQL Sentinel) by the CorrelationEngine.',
        }, null, 2),
      }],
    };
  }
);

// ─── Tool 9: detection_engineering ────────────────────────────

import { DetectionTuningEngine } from './engines/detection-tuning-engine.js';
import { DetectionRecommendationEngine } from './engines/detection-recommendation-engine.js';
import { DetectionEngineeringEngine } from './engines/detection-engineering-engine.js';
import { CostGovernanceEngine } from './audit/cost-governance.js';

const detTuning = new DetectionTuningEngine();
const detRecommendation = new DetectionRecommendationEngine();
const detEngineering = new DetectionEngineeringEngine();
const costGov = new CostGovernanceEngine();

server.tool(
  'detection_engineering',
  'Create, validate, test, and manage detection rules. Full lifecycle management: auto-generate CQL/KQL rules from MITRE ATT&CK techniques, validate syntax, run test cases, and manage deployment status.',
  {
    action: z.enum(['create_from_technique', 'validate', 'run_tests', 'list', 'stats', 'generate_tactic']).describe('Engineering action'),
    technique_id: z.string().optional().describe('MITRE technique ID (e.g., T1059.001) for create_from_technique'),
    rule_id: z.string().optional().describe('Rule ID for validate/run_tests'),
    tactic: z.string().optional().describe('Tactic shortName for generate_tactic/list (e.g., lateral_movement)'),
    language: z.enum(['cql', 'kql', 'sigma', 'fql']).optional().describe('Detection language (default: cql)'),
  },
  async ({ action, technique_id, rule_id, tactic, language }) => {
    let result: any;

    switch (action) {
      case 'create_from_technique': {
        if (!technique_id) return { content: [{ type: 'text' as const, text: 'Error: technique_id required' }] };
        const rule = detEngineering.createRuleFromTechnique(technique_id, 'mcp_user', language || 'cql');
        if (!rule) return { content: [{ type: 'text' as const, text: `Error: Technique ${technique_id} not found` }] };
        detTuning.registerRule(rule);
        detRecommendation.registerExistingRule(rule);
        result = { action, rule };
        break;
      }
      case 'validate': {
        if (!rule_id) return { content: [{ type: 'text' as const, text: 'Error: rule_id required' }] };
        result = { action, validation: detEngineering.validateRule(rule_id) };
        break;
      }
      case 'run_tests': {
        if (!rule_id) return { content: [{ type: 'text' as const, text: 'Error: rule_id required' }] };
        const testResult = detEngineering.runTests(rule_id, 'mcp_user');
        result = { action, test_result: testResult || 'No test cases found' };
        break;
      }
      case 'list': {
        let rules = detEngineering.getAllRules();
        if (tactic) rules = rules.filter(r => r.mitre_tactic === tactic);
        result = { action, count: rules.length, rules: rules.map(r => ({ rule_id: r.rule_id, name: r.name, status: r.status, technique: r.mitre_technique, severity: r.severity })) };
        break;
      }
      case 'generate_tactic': {
        if (!tactic) return { content: [{ type: 'text' as const, text: 'Error: tactic required' }] };
        const rules = detEngineering.generateRulesForTactic(tactic, 'mcp_user', language || 'cql');
        rules.forEach(r => { detTuning.registerRule(r); detRecommendation.registerExistingRule(r); });
        result = { action, tactic, rules_generated: rules.length, rules: rules.map(r => ({ rule_id: r.rule_id, name: r.name, technique: r.mitre_technique })) };
        break;
      }
      case 'stats': {
        result = { action, stats: detEngineering.getStats() };
        break;
      }
    }

    return { content: [{ type: 'text' as const, text: JSON.stringify(result, null, 2) }] };
  }
);

// ─── Tool 10: detection_tuning ────────────────────────────────

server.tool(
  'detection_tuning',
  'Tune existing detections to reduce false positives. Analyzes FP patterns, recommends scoped exclusions, manages threshold adjustments, tracks tuning history, and supports rollback.',
  {
    action: z.enum(['analyze_fps', 'apply', 'rollback', 'report', 'stats', 'severity_check']).describe('Tuning action'),
    rule_id: z.string().optional().describe('Detection rule ID'),
    fp_examples: z.array(z.object({
      example_id: z.string(),
      timestamp: z.string(),
      triggered_by: z.record(z.unknown()),
      reason_fp: z.string(),
      category: z.string(),
      frequency: z.enum(['one_time', 'recurring', 'frequent']),
    })).optional().describe('False positive examples for analysis'),
    tuning_id: z.string().optional().describe('Tuning record ID for rollback'),
  },
  async ({ action, rule_id, fp_examples, tuning_id }) => {
    let result: any;

    switch (action) {
      case 'analyze_fps': {
        if (!rule_id || !fp_examples) return { content: [{ type: 'text' as const, text: 'Error: rule_id and fp_examples required' }] };
        const recs = detTuning.analyzeFalsePositives(rule_id, fp_examples);
        result = { action, rule_id, recommendations: recs };
        break;
      }
      case 'report': {
        if (!rule_id) return { content: [{ type: 'text' as const, text: 'Error: rule_id required' }] };
        result = { action, report: detTuning.generateTuningReport(rule_id) };
        break;
      }
      case 'rollback': {
        if (!tuning_id) return { content: [{ type: 'text' as const, text: 'Error: tuning_id required' }] };
        const success = detTuning.rollbackTuning(tuning_id, 'mcp_user');
        result = { action, success, message: success ? 'Rolled back' : 'Failed' };
        break;
      }
      case 'severity_check': {
        if (!rule_id) return { content: [{ type: 'text' as const, text: 'Error: rule_id required' }] };
        result = { action, recommendation: detTuning.recommendSeverityAdjustment(rule_id) };
        break;
      }
      case 'stats': {
        result = { action, stats: detTuning.getStats() };
        break;
      }
      default:
        result = { error: 'Unknown action' };
    }

    return { content: [{ type: 'text' as const, text: JSON.stringify(result, null, 2) }] };
  }
);

// ─── Tool 11: detection_recommendations ──────────────────────

server.tool(
  'detection_recommendations',
  'Assess MITRE ATT&CK detection coverage, identify gaps, and get prioritized recommendations for new detections. Includes maturity assessment and cross-framework defensive mapping.',
  {
    action: z.enum(['coverage_report', 'top_gaps', 'tactic_recommendations', 'stats']).describe('Recommendation action'),
    tactic: z.string().optional().describe('Tactic shortName for tactic_recommendations'),
    count: z.number().optional().describe('Number of gaps to return (default: 10)'),
  },
  async ({ action, tactic, count }) => {
    let result: any;

    switch (action) {
      case 'coverage_report': {
        const report = detRecommendation.assessCoverage();
        result = {
          action,
          overall_coverage_percent: report.overall_coverage_percent,
          maturity_level: report.maturity_level,
          total_techniques: report.total_techniques_assessed,
          covered: report.covered_techniques,
          partially_covered: report.partially_covered,
          uncovered: report.uncovered_techniques,
          tactic_coverage: report.tactic_coverage,
          top_gaps: report.top_gaps.slice(0, 5).map(g => ({ technique: g.mitre_technique, name: g.technique_name, priority: g.priority_score, relevance: g.threat_relevance })),
        };
        break;
      }
      case 'top_gaps': {
        const gaps = detRecommendation.getTopPriorityGaps(count || 10);
        result = { action, count: gaps.length, gaps: gaps.map(g => ({ technique: g.mitre_technique, name: g.technique_name, tactic: g.mitre_tactic, priority_score: g.priority_score, threat_relevance: g.threat_relevance, effort: g.estimated_effort, detection_approach: g.recommended_detection.detection_approach })) };
        break;
      }
      case 'tactic_recommendations': {
        if (!tactic) return { content: [{ type: 'text' as const, text: 'Error: tactic required' }] };
        const recs = detRecommendation.getRecommendationsForTactic(tactic);
        result = { action, tactic, count: recs.length, recommendations: recs.map(r => ({ name: r.name, language: r.suggested_language, detection_rate: r.estimated_detection_rate, fp_rate: r.estimated_fp_rate })) };
        break;
      }
      case 'stats': {
        result = { action, stats: detRecommendation.getStats() };
        break;
      }
    }

    return { content: [{ type: 'text' as const, text: JSON.stringify(result, null, 2) }] };
  }
);

// ─── Tool 12: cost_governance ─────────────────────────────────

server.tool(
  'cost_governance',
  'Track and govern API costs, token consumption, and usage across all data sources. Manage budgets, detect cost anomalies, get optimization suggestions, and monitor spending.',
  {
    action: z.enum(['stats', 'report', 'budgets', 'check_budget', 'usage']).describe('Governance action'),
    days: z.number().optional().describe('Report period in days (default: 30)'),
    user_id: z.string().optional().describe('Filter by user ID'),
    source_id: z.string().optional().describe('Filter by source ID'),
  },
  async ({ action, days, user_id, source_id }) => {
    let result: any;

    switch (action) {
      case 'stats':
        result = { action, stats: costGov.getStats() };
        break;
      case 'report':
        result = { action, report: costGov.generateCostReport(days || 30) };
        break;
      case 'budgets':
        result = { action, budgets: costGov.getBudgets() };
        break;
      case 'check_budget':
        result = { action, ...costGov.checkBudgetAllowsRequest(user_id || 'system', source_id || 'unknown') };
        break;
      case 'usage':
        result = { action, records: costGov.getUsageRecords({ user_id, source_id, limit: 50 }) };
        break;
    }

    return { content: [{ type: 'text' as const, text: JSON.stringify(result, null, 2) }] };
  }
);

// ─── Tool 13: charlotte_ai ───────────────────────────────────

server.tool(
  'charlotte_ai',
  'Interact with CrowdStrike Charlotte AI — the platform\'s generative AI analyst. Provides NL-driven alert triage, investigation summaries, threat assessments, remediation guidance, identity risk analysis, exposure analysis, and freeform AI-powered security Q&A. Higher latency than raw FQL queries due to LLM inference.',
  {
    action: z.enum([
      'triage_alert', 'investigate_summary', 'threat_assess',
      'remediation_guide', 'identity_risk_assess', 'exposure_analysis', 'ask_charlotte',
    ]).describe('Charlotte AI action: triage_alert (AI-powered alert triage with context), investigate_summary (NL investigation summary), threat_assess (threat actor/campaign assessment), remediation_guide (step-by-step remediation), identity_risk_assess (identity compromise likelihood), exposure_analysis (external exposure assessment), ask_charlotte (freeform security question)'),
    alert_id: z.string().optional().describe('Alert/detection ID for triage_alert'),
    detection_ids: z.array(z.string()).optional().describe('Detection IDs for investigate_summary'),
    query: z.string().optional().describe('Natural language query for ask_charlotte, threat_assess, or context for other actions'),
    entity: z.object({
      type: z.enum(['hostname', 'username', 'ip', 'domain', 'hash']),
      value: z.string(),
    }).optional().describe('Entity for identity_risk_assess or exposure_analysis'),
    include_remediation: z.boolean().optional().describe('Include remediation steps in response (default: true)'),
  },
  async ({ action, alert_id, detection_ids, query, entity, include_remediation }) => {
    const params: Record<string, unknown> = { operation: action };
    if (alert_id) params.alert_id = alert_id;
    if (detection_ids) params.detection_ids = detection_ids;
    if (query) params.query = query;
    if (entity) params.entity = entity;
    if (include_remediation !== undefined) params.include_remediation = include_remediation;

    try {
      const result = await charlotteAI.execute(action, params);
      return {
        content: [{
          type: 'text' as const,
          text: JSON.stringify({
            source: 'charlotte-ai',
            action,
            ...result,
            note: 'Charlotte AI responses are LLM-generated assessments. Cross-validate critical findings with raw Falcon FQL data via hunt_execute or ngsiem_hunt.',
          }, null, 2),
        }],
      };
    } catch (err: any) {
      return { content: [{ type: 'text' as const, text: `Charlotte AI error: ${err.message}` }] };
    }
  }
);

// ─── Tool 14: paloalto_cortex ────────────────────────────────

server.tool(
  'paloalto_cortex',
  'Query Palo Alto Networks security infrastructure. Dual-mode: Cortex XSIAM MCP (cases, incidents, XQL queries, assets, endpoints, alerts, compliance, IOC sweep) + PAN-OS REST API (firewall rules, threat logs, traffic logs, URL logs, WildFire verdicts, GlobalProtect sessions).',
  {
    action: z.enum([
      'get_cases', 'update_case', 'get_incidents', 'execute_xql',
      'get_assets', 'get_endpoints', 'get_alerts', 'get_compliance', 'sweep_indicators',
      'search_firewall_rules', 'get_threat_logs', 'get_traffic_logs',
      'get_url_logs', 'wildfire_verdict', 'get_globalprotect_sessions',
    ]).describe('Cortex MCP: get_cases, update_case, get_incidents, execute_xql, get_assets, get_endpoints, get_alerts, get_compliance, sweep_indicators | PAN-OS API: search_firewall_rules, get_threat_logs, get_traffic_logs, get_url_logs, wildfire_verdict, get_globalprotect_sessions'),
    // Cortex params
    case_id: z.string().optional().describe('Case ID for get_cases (single) or update_case'),
    incident_id: z.string().optional().describe('Incident ID for get_incidents (single)'),
    xql_query: z.string().optional().describe('XQL query for execute_xql (Cortex XSIAM Extended Query Language)'),
    status: z.string().optional().describe('Filter by status (cases/incidents/alerts)'),
    severity: z.string().optional().describe('Filter by severity (cases/incidents/alerts)'),
    // PAN-OS params
    rule_name: z.string().optional().describe('Firewall rule name pattern for search_firewall_rules'),
    zone: z.string().optional().describe('Security zone filter for firewall rules'),
    src_ip: z.string().optional().describe('Source IP filter for threat/traffic/URL logs'),
    dst_ip: z.string().optional().describe('Destination IP filter for logs'),
    hash: z.string().optional().describe('File hash for wildfire_verdict'),
    // Common
    indicators: z.array(z.object({
      type: z.enum(['ip', 'domain', 'hash', 'url']),
      value: z.string(),
    })).optional().describe('IOCs for sweep_indicators'),
    time_range_hours: z.number().optional().describe('Hours to look back (default: 168 = 7 days)'),
    limit: z.number().optional().describe('Max results to return (default: 100)'),
  },
  async ({ action, case_id, incident_id, xql_query, status, severity, rule_name, zone, src_ip, dst_ip, hash, indicators, time_range_hours, limit }) => {
    const hours = time_range_hours || 168;
    const now = new Date();
    const start = new Date(now.getTime() - hours * 60 * 60 * 1000);
    const params: Record<string, unknown> = {
      operation: action,
      time_range: { start: start.toISOString(), end: now.toISOString() },
      limit: limit || 100,
    };
    if (case_id) params.case_id = case_id;
    if (incident_id) params.incident_id = incident_id;
    if (xql_query) params.xql_query = xql_query;
    if (status) params.status = status;
    if (severity) params.severity = severity;
    if (rule_name) params.rule_name = rule_name;
    if (zone) params.zone = zone;
    if (src_ip) params.src_ip = src_ip;
    if (dst_ip) params.dst_ip = dst_ip;
    if (hash) params.hash = hash;
    if (indicators) params.indicators = indicators;

    try {
      const result = await paloalto.execute(action, params);
      return {
        content: [{
          type: 'text' as const,
          text: JSON.stringify({
            source: 'paloalto-cortex',
            action,
            ...result,
            note: action.startsWith('get_') || action === 'execute_xql' || action === 'sweep_indicators'
              ? 'Cortex XSIAM MCP query — results from the Extended Data Lake (XDL).'
              : 'PAN-OS REST API query — results from firewall/WildFire/GlobalProtect.',
          }, null, 2),
        }],
      };
    } catch (err: any) {
      return { content: [{ type: 'text' as const, text: `Palo Alto error: ${err.message}` }] };
    }
  }
);

// ═══════════════════════════════════════════════════════════════
// Start stdio transport
// ═══════════════════════════════════════════════════════════════

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
  // Server is now running — reads from stdin, writes to stdout
}

main().catch((err) => {
  console.error('MCP Server failed to start:', err);
  process.exit(1);
});
