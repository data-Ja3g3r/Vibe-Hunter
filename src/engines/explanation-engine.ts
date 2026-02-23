/**
 * Explanation Engine - Generates Human-Readable Investigation Narratives
 * 
 * Every output must be explainable. No black boxes.
 * This engine converts structured investigation results into
 * analyst-readable explanations with full evidence provenance.
 */

import {
  HuntExplanation,
  ReasoningStep,
  KeyFinding,
  SourceProvenance,
  DataGap,
  InvestigationPlan,
  InvestigationExecution,
  CorrelationResult,
  RiskAssessment,
  StepResult,
} from '../models/investigation';

export class ExplanationEngine {

  generate(
    plan: InvestigationPlan,
    execution: InvestigationExecution,
    correlation: CorrelationResult,
    riskAssessment: RiskAssessment
  ): HuntExplanation {
    const startTime = Date.now();

    // Build reasoning steps from execution trace
    const reasoningSteps = this.buildReasoningSteps(plan, execution);

    // Extract key findings
    const keyFindings = this.extractKeyFindings(correlation, riskAssessment);

    // Build source provenance
    const sourcesConsulted = this.buildSourceProvenance(execution);

    // Identify data gaps
    const dataGaps = this.identifyDataGaps(plan, execution);

    // Generate narrative
    const summary = this.generateSummary(plan, riskAssessment, correlation);
    const detailed = this.generateDetailedNarrative(plan, execution, correlation, riskAssessment);

    // Generate next steps
    const nextSteps = this.generateNextSteps(riskAssessment, dataGaps);

    return {
      explanation_id: `explain-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
      investigation_id: plan.plan_id,
      summary,
      detailed_narrative: detailed,
      reasoning_steps: reasoningSteps,
      risk_assessment: riskAssessment,
      key_findings: keyFindings,
      sources_consulted: sourcesConsulted,
      data_gaps: dataGaps,
      recommended_next_steps: nextSteps,
      automated_actions_available: riskAssessment.recommended_actions,
      generated_at: new Date().toISOString(),
      generation_duration_ms: Date.now() - startTime,
    };
  }

  // ─── Reasoning Steps ─────────────────────────────────────

  private buildReasoningSteps(plan: InvestigationPlan, execution: InvestigationExecution): ReasoningStep[] {
    return execution.step_results.map((result, index) => {
      const planStep = plan.steps.find(s => s.step_id === result.step_id);

      return {
        step_number: index + 1,
        action: planStep?.description || `Executed step ${result.step_id}`,
        result_summary: this.summarizeStepResult(result),
        entities_involved: result.entities_found.map(e => `${e.entity_type}:${e.id}`).slice(0, 10),
        source: result.source_id,
        confidence: result.status === 'success' ? 90 : result.status === 'partial' ? 60 : 0,
        led_to: this.determineLedTo(result, index, execution.step_results),
      };
    });
  }

  private summarizeStepResult(result: StepResult): string {
    if (result.status === 'success') {
      return `Found ${result.entities_found.length} entities and ${result.relationships_found.length} relationships in ${result.duration_ms}ms`;
    }
    if (result.status === 'partial') {
      return `Partially completed: ${result.entities_found.length} entities found with warnings: ${result.warnings?.join('; ')}`;
    }
    if (result.status === 'failed') {
      return `Step failed: ${result.error}`;
    }
    if (result.status === 'timeout') {
      return `Step timed out after ${result.duration_ms}ms`;
    }
    return `Step was ${result.status}`;
  }

  private determineLedTo(result: StepResult, index: number, allResults: StepResult[]): string {
    if (result.status === 'failed' || result.status === 'timeout') {
      return 'This step failed, reducing investigation completeness.';
    }

    const nextResult = allResults[index + 1];
    if (!nextResult) return 'Final data gathering step - proceeding to correlation.';

    if (result.entities_found.length > 0) {
      return `Entities from this step were fed into: ${nextResult.step_id}`;
    }
    return 'No entities found - proceeding with remaining steps.';
  }

  // ─── Key Findings ────────────────────────────────────────

  private extractKeyFindings(correlation: CorrelationResult, risk: RiskAssessment): KeyFinding[] {
    const findings: KeyFinding[] = [];

    // From anomalies
    for (const anomaly of correlation.anomalies) {
      findings.push({
        finding_id: `finding-${anomaly.anomaly_id}`,
        severity: anomaly.deviation_score > 75 ? 'high' : anomaly.deviation_score > 50 ? 'medium' : 'low',
        title: `${anomaly.type.charAt(0).toUpperCase() + anomaly.type.slice(1)} Anomaly Detected`,
        description: anomaly.description,
        evidence: [
          anomaly.observed_value ? `Observed: ${anomaly.observed_value}` : '',
          anomaly.baseline_value ? `Baseline: ${anomaly.baseline_value}` : '',
          `Deviation score: ${anomaly.deviation_score}/100`,
        ].filter(Boolean),
        affected_entities: anomaly.affected_entities,
      });
    }

    // From temporal chains
    for (const chain of correlation.temporal_chains) {
      if (chain.events.length >= 3) {
        findings.push({
          finding_id: `finding-chain-${chain.chain_id}`,
          severity: chain.events.length > 5 ? 'high' : 'medium',
          title: `Attack Progression Chain Detected`,
          description: `${chain.events.length}-step chain: ${chain.pattern}`,
          evidence: chain.events.map(e => `[${e.timestamp}] ${e.description}`),
          affected_entities: chain.events.map(e => e.entity_id),
        });
      }
    }

    // From cross-source links
    if (correlation.cross_source_links.length > 0) {
      findings.push({
        finding_id: 'finding-cross-source',
        severity: 'medium',
        title: `Cross-Source Entity Correlation Confirmed`,
        description: `${correlation.cross_source_links.length} entity link(s) confirmed across independent data sources`,
        evidence: correlation.cross_source_links.map(l => 
          `${l.entity_a_source} <-> ${l.entity_b_source}: ${l.link_type} (confidence: ${l.confidence}%)`
        ),
        affected_entities: correlation.cross_source_links.flatMap(l => [l.entity_a_id, l.entity_b_id]),
      });
    }

    // From risk factors
    for (const factor of risk.risk_factors) {
      if (factor.score >= 70) {
        findings.push({
          finding_id: `finding-risk-${factor.factor_id}`,
          severity: factor.score >= 85 ? 'critical' : 'high',
          title: `High Risk: ${factor.description}`,
          description: factor.description,
          evidence: factor.evidence,
          affected_entities: [],
        });
      }
    }

    // Sort by severity
    const severityOrder = { 'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'informational': 4 };
    findings.sort((a, b) => severityOrder[a.severity] - severityOrder[b.severity]);

    return findings;
  }

  // ─── Source Provenance ───────────────────────────────────

  private buildSourceProvenance(execution: InvestigationExecution): SourceProvenance[] {
    const sourceMap = new Map<string, { queries: number; entities: number; latency: number[]; }>();

    for (const result of execution.step_results) {
      const existing = sourceMap.get(result.source_id) || { queries: 0, entities: 0, latency: [] };
      existing.queries++;
      existing.entities += result.entities_found.length;
      existing.latency.push(result.duration_ms);
      sourceMap.set(result.source_id, existing);
    }

    return Array.from(sourceMap.entries()).map(([sourceId, data]) => ({
      source_id: sourceId,
      source_name: sourceId.replace(/-/g, ' ').replace(/_/g, ' '),
      query_count: data.queries,
      entities_returned: data.entities,
      latency_ms: Math.round(data.latency.reduce((a, b) => a + b, 0) / data.latency.length),
      data_freshness: sourceId.startsWith('internal:') ? 'real-time' : 'near-real-time',
      coverage: data.entities > 0 ? 'full' : 'none',
    }));
  }

  // ─── Data Gaps ───────────────────────────────────────────

  private identifyDataGaps(plan: InvestigationPlan, execution: InvestigationExecution): DataGap[] {
    const gaps: DataGap[] = [];

    // Failed steps
    const failedSteps = execution.step_results.filter(r => r.status === 'failed' || r.status === 'timeout');
    for (const step of failedSteps) {
      const planStep = plan.steps.find(s => s.step_id === step.step_id);
      gaps.push({
        gap_description: `Step "${planStep?.description || step.step_id}" failed: ${step.error}`,
        missing_source: step.source_id,
        impact_on_confidence: planStep?.required ? 25 : 10,
        mitigation: planStep?.fallback_step_id 
          ? `Fallback step ${planStep.fallback_step_id} was attempted`
          : 'No fallback available - investigation may be incomplete for this data dimension',
      });
    }

    // Sources that returned no data
    const emptySteps = execution.step_results.filter(r => r.status === 'success' && r.entities_found.length === 0);
    for (const step of emptySteps) {
      const planStep = plan.steps.find(s => s.step_id === step.step_id);
      gaps.push({
        gap_description: `Step "${planStep?.description || step.step_id}" returned no entities`,
        missing_source: step.source_id,
        impact_on_confidence: 5,
        mitigation: 'Step succeeded but found no relevant data - this may indicate clean activity or insufficient visibility',
      });
    }

    // Optional sources that were not included
    for (const optSource of plan.optional_sources) {
      if (!execution.sources_succeeded.includes(optSource) && !execution.sources_failed.includes(optSource)) {
        gaps.push({
          gap_description: `Optional source ${optSource} was not queried`,
          missing_source: optSource,
          impact_on_confidence: 5,
          mitigation: 'Source was optional - investigation core results are unaffected',
        });
      }
    }

    return gaps;
  }

  // ─── Narrative Generation ────────────────────────────────

  private generateSummary(plan: InvestigationPlan, risk: RiskAssessment, correlation: CorrelationResult): string {
    const parts: string[] = [];

    parts.push(`Investigation "${plan.intent.investigation_type.replace(/_/g, ' ')}" completed.`);
    parts.push(`Risk Level: ${risk.risk_level.toUpperCase()} (score: ${risk.overall_risk_score}/100, confidence: ${risk.confidence}%).`);

    if (risk.attack_stage) {
      parts.push(`Inferred attack stage: ${risk.attack_stage.replace(/_/g, ' ')}.`);
    }

    const entityCount = correlation.entity_graph.length;
    parts.push(`Analyzed ${entityCount} entities across ${new Set(correlation.entity_graph.flatMap(n => n.sources)).size} source(s).`);

    if (correlation.anomalies.length > 0) {
      parts.push(`${correlation.anomalies.length} anomaly(ies) detected.`);
    }

    if (risk.blast_radius.critical_assets_at_risk.length > 0) {
      parts.push(`${risk.blast_radius.critical_assets_at_risk.length} critical asset(s) at risk.`);
    }

    return parts.join(' ');
  }

  private generateDetailedNarrative(
    plan: InvestigationPlan,
    execution: InvestigationExecution,
    correlation: CorrelationResult,
    risk: RiskAssessment
  ): string {
    const sections: string[] = [];

    // 1. Investigation context
    sections.push(`## Investigation Context\n\n`);
    sections.push(`**Original Query:** "${plan.intent.raw_query}"\n`);
    sections.push(`**Type:** ${plan.intent.investigation_type.replace(/_/g, ' ')}\n`);
    sections.push(`**Urgency:** ${plan.intent.urgency}\n`);
    sections.push(`**Time Range:** ${plan.intent.scope.time_range.start} to ${plan.intent.scope.time_range.end}\n\n`);

    // 2. Data collection summary
    sections.push(`## Data Collection\n\n`);
    sections.push(`Executed ${execution.step_results.length} investigation steps:\n`);
    for (const result of execution.step_results) {
      const icon = result.status === 'success' ? 'OK' : result.status === 'partial' ? 'PARTIAL' : 'FAILED';
      sections.push(`- [${icon}] ${result.source_id}: ${result.entities_found.length} entities (${result.duration_ms}ms)\n`);
    }
    sections.push(`\n`);

    // 3. Correlation findings
    sections.push(`## Correlation Analysis\n\n`);
    if (correlation.cross_source_links.length > 0) {
      sections.push(`**Cross-Source Links:** ${correlation.cross_source_links.length} entity connections confirmed\n`);
    }
    if (correlation.temporal_chains.length > 0) {
      sections.push(`**Temporal Patterns:** ${correlation.temporal_chains.length} event chain(s) detected\n`);
      for (const chain of correlation.temporal_chains) {
        sections.push(`  - ${chain.pattern} (${chain.events.length} events)\n`);
      }
    }
    if (correlation.anomalies.length > 0) {
      sections.push(`\n**Anomalies:**\n`);
      for (const anomaly of correlation.anomalies) {
        sections.push(`  - [${anomaly.type.toUpperCase()}] ${anomaly.description}\n`);
      }
    }
    sections.push(`\n`);

    // 4. Risk assessment
    sections.push(`## Risk Assessment\n\n`);
    sections.push(`**Overall Risk:** ${risk.risk_level.toUpperCase()} (${risk.overall_risk_score}/100)\n`);
    sections.push(`**Confidence:** ${risk.confidence}%\n`);
    if (risk.attack_stage) {
      sections.push(`**Attack Stage:** ${risk.attack_stage.replace(/_/g, ' ')}\n`);
    }
    sections.push(`\n**Risk Factors:**\n`);
    for (const factor of risk.risk_factors) {
      sections.push(`- ${factor.description} (weight: ${(factor.weight * 100).toFixed(0)}%, score: ${factor.score}/100)\n`);
    }
    sections.push(`\n`);

    // 5. Blast radius
    sections.push(`## Blast Radius\n\n`);
    sections.push(`- Affected Hosts: ${risk.blast_radius.affected_hosts}\n`);
    sections.push(`- Affected Identities: ${risk.blast_radius.affected_identities}\n`);
    sections.push(`- Affected Applications: ${risk.blast_radius.affected_applications}\n`);
    sections.push(`- Estimated Scope: ${risk.blast_radius.estimated_scope.replace(/_/g, ' ')}\n`);

    return sections.join('');
  }

  // ─── Next Steps ──────────────────────────────────────────

  private generateNextSteps(risk: RiskAssessment, gaps: DataGap[]): string[] {
    const steps: string[] = [...risk.recommended_actions];

    // Add gap-specific recommendations
    for (const gap of gaps.filter(g => g.impact_on_confidence > 15)) {
      steps.push(`Address data gap: ${gap.gap_description}`);
    }

    return steps;
  }
}
