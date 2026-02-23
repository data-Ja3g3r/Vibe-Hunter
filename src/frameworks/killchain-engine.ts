/**
 * Kill Chain Engine
 * 
 * Takes investigation results (entities, correlations, detections) and produces:
 *   1. Kill chain overlay — observed techniques plotted on multi-framework phases
 *   2. Defensive gap analysis — where D3FEND countermeasures are missing
 *   3. Attack progression timeline — temporal movement through kill chain
 *   4. AI threat surface — ATLAS technique relevance assessment
 *   5. NIST CSF compliance mapping — which functions are exercised
 *   6. CAPEC pattern attribution — root-cause attack patterns
 *   7. Countermeasure recommendations — prioritized by gap severity
 */

import {
  FrameworkRegistry,
  FrameworkMapping,
  ATTACK_TACTICS,
  ATTACK_TECHNIQUES,
  KILL_CHAIN_PHASES,
  NIST_FUNCTIONS,
  D3FEND_TACTICS,
  ATLAS_TACTICS,
  ATLAS_TECHNIQUES,
  D3FEND_TECHNIQUES,
  type AttackTactic,
  type AttackTechnique,
  type KillChainPhase,
  type D3fendTechnique,
  type CapecPattern,
  type AtlasTechnique,
  type NistFunction,
} from './framework-registry';

import type { SecurityEntity, DetectionEntity } from '../models/entities';
import type { CorrelationResult, TemporalChain, RiskAssessment } from '../models/investigation';

// ─── Output Types ───────────────────────────────────────────────

export interface KillChainAnalysis {
  analysis_id: string;
  generated_at: string;
  
  // Core kill chain overlay
  kill_chain_overlay: KillChainOverlay;
  
  // Multi-framework views
  attack_coverage: AttackCoverageView;
  defensive_gaps: DefensiveGapAnalysis;
  ai_threat_surface: AIThreatAssessment;
  nist_mapping: NistCsfMapping;
  capec_attribution: CapecAttribution;
  
  // Attack progression
  attack_progression: AttackProgression;
  
  // Recommendations
  countermeasures: CountermeasureRecommendation[];
  
  // Summary stats
  summary: KillChainSummary;
}

export interface KillChainOverlay {
  phases: KillChainPhaseOverlay[];
  total_techniques_observed: number;
  furthest_phase: KillChainPhase;
  phase_coverage_percent: number; // How many phases have activity
}

export interface KillChainPhaseOverlay {
  phase: KillChainPhase;
  active: boolean;               // Was this phase observed?
  techniques_observed: ObservedTechnique[];
  attack_tactics: AttackTactic[];
  entity_count: number;
  detection_count: number;
  severity_max: number;          // Highest severity technique in this phase
  confidence: number;            // How confident we are in this phase assignment
  timestamp_earliest?: string;
  timestamp_latest?: string;
}

export interface ObservedTechnique {
  technique: AttackTechnique;
  observed_count: number;
  sources: string[];
  severity_adjusted: number;     // Adjusted by context
  confidence: number;
  evidence: string[];
  detection_ids: string[];
  // Cross-framework enrichment
  defenses: D3fendTechnique[];
  defense_gap: boolean;          // True if NO D3FEND countermeasure deployed
  attack_patterns: CapecPattern[];
  ai_threats: AtlasTechnique[];
  nist_function: NistFunction | null;
  timestamp?: string;
}

export interface AttackCoverageView {
  tactics_observed: { tactic: AttackTactic; technique_count: number; severity_max: number }[];
  tactics_total: number;
  coverage_percent: number;
  most_active_tactic: string;
  technique_heatmap: { id: string; name: string; tactic: string; count: number; severity: number }[];
}

export interface DefensiveGapAnalysis {
  total_techniques_observed: number;
  techniques_with_defense: number;
  techniques_without_defense: number;
  gap_percentage: number;
  gaps: DefensiveGap[];
  d3fend_coverage_by_tactic: { tactic: string; defended: number; undefended: number }[];
  recommended_d3fend: D3fendTechnique[];
}

export interface DefensiveGap {
  technique: AttackTechnique;
  severity: number;
  missing_defenses: string[];   // D3FEND technique names that SHOULD be here
  available_defenses: D3fendTechnique[];
  priority: 'critical' | 'high' | 'medium' | 'low';
}

export interface AIThreatAssessment {
  relevant: boolean;
  atlas_techniques: { technique: AtlasTechnique; related_attack_techniques: string[]; evidence: string[] }[];
  ai_surface_score: number;      // 0-100 how exposed the AI surface is
  recommendations: string[];
}

export interface NistCsfMapping {
  functions_activated: { func: NistFunction; techniques_count: number; coverage_percent: number }[];
  dominant_function: string;
  weakest_function: string;
  overall_posture: 'strong' | 'moderate' | 'weak' | 'unknown';
}

export interface CapecAttribution {
  patterns_matched: { pattern: CapecPattern; techniques_involved: string[]; confidence: number }[];
  dominant_pattern: string;
  attack_complexity: 'simple' | 'moderate' | 'complex' | 'sophisticated';
}

export interface AttackProgression {
  stages: AttackStage[];
  progression_score: number;      // 0-100 how far through the kill chain
  velocity: 'slow' | 'moderate' | 'fast' | 'rapid';
  estimated_dwell_time?: string;
  predicted_next_phases: string[];
}

export interface AttackStage {
  phase: KillChainPhase;
  timestamp_first: string;
  timestamp_last: string;
  techniques: string[];
  confidence: number;
}

export interface CountermeasureRecommendation {
  priority: 'critical' | 'high' | 'medium' | 'low';
  category: 'immediate' | 'short_term' | 'long_term';
  action: string;
  framework_source: string;      // Which framework recommends this
  addresses_techniques: string[];
  d3fend_reference?: string;
  nist_function?: string;
}

export interface KillChainSummary {
  frameworks_used: string[];
  total_techniques: number;
  total_tactics: number;
  total_phases_active: number;
  total_defenses_mapped: number;
  total_gaps: number;
  ai_relevant: boolean;
  attack_sophistication: string;
  furthest_phase: string;
  risk_amplifier: number;        // How much the kill chain analysis amplifies risk
}

// ─── Kill Chain Engine ──────────────────────────────────────────

export class KillChainEngine {
  private registry: FrameworkRegistry;

  constructor() {
    this.registry = new FrameworkRegistry();
  }

  // ─── Main Analysis ──────────────────────────────────────────

  analyze(
    entities: SecurityEntity[],
    correlation: CorrelationResult,
    riskAssessment?: RiskAssessment
  ): KillChainAnalysis {
    const detections = entities.filter(e => e.entity_type === 'detection') as DetectionEntity[];

    // Step 1: Extract observed techniques from detections
    const observedTechniques = this.extractObservedTechniques(detections, entities);

    // Step 2: Build kill chain overlay
    const killChainOverlay = this.buildKillChainOverlay(observedTechniques, detections, entities);

    // Step 3: Build ATT&CK coverage view
    const attackCoverage = this.buildAttackCoverage(observedTechniques);

    // Step 4: Analyze defensive gaps (D3FEND)
    const defensiveGaps = this.analyzeDefensiveGaps(observedTechniques);

    // Step 5: Assess AI threat surface (ATLAS)
    const aiThreatSurface = this.assessAIThreatSurface(observedTechniques, entities);

    // Step 6: Map to NIST CSF
    const nistMapping = this.mapToNistCsf(observedTechniques);

    // Step 7: Attribute CAPEC patterns
    const capecAttribution = this.attributeCapecPatterns(observedTechniques);

    // Step 8: Analyze attack progression
    const attackProgression = this.analyzeAttackProgression(
      observedTechniques,
      correlation.temporal_chains,
      killChainOverlay
    );

    // Step 9: Generate countermeasure recommendations
    const countermeasures = this.generateCountermeasures(
      defensiveGaps,
      killChainOverlay,
      attackProgression,
      aiThreatSurface
    );

    // Step 10: Build summary
    const summary = this.buildSummary(
      observedTechniques,
      killChainOverlay,
      defensiveGaps,
      aiThreatSurface,
      attackProgression
    );

    return {
      analysis_id: `kca-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
      generated_at: new Date().toISOString(),
      kill_chain_overlay: killChainOverlay,
      attack_coverage: attackCoverage,
      defensive_gaps: defensiveGaps,
      ai_threat_surface: aiThreatSurface,
      nist_mapping: nistMapping,
      capec_attribution: capecAttribution,
      attack_progression: attackProgression,
      countermeasures,
      summary,
    };
  }

  // ─── Technique Extraction ─────────────────────────────────────

  private extractObservedTechniques(
    detections: DetectionEntity[],
    allEntities: SecurityEntity[]
  ): ObservedTechnique[] {
    const techniqueMap = new Map<string, ObservedTechnique>();

    for (const detection of detections) {
      if (!detection.technique) continue;

      const techId = detection.technique;
      const technique = this.registry.getTechnique(techId);
      if (!technique) continue;

      const existing = techniqueMap.get(techId);
      const mapping = this.registry.getFullMapping(techId);

      if (existing) {
        existing.observed_count++;
        if (!existing.sources.includes(detection.source)) {
          existing.sources.push(detection.source);
        }
        existing.evidence.push(`[${detection.severity}] ${detection.title}`);
        existing.detection_ids.push(detection.id);
        existing.confidence = Math.min(100, existing.confidence + 5);
        if (detection.timestamp?.observed && (!existing.timestamp || detection.timestamp.observed > existing.timestamp)) {
          existing.timestamp = detection.timestamp.observed;
        }
      } else {
        techniqueMap.set(techId, {
          technique,
          observed_count: 1,
          sources: [detection.source],
          severity_adjusted: this.adjustSeverity(technique.severity_base, detection, allEntities),
          confidence: detection.confidence || 75,
          evidence: [`[${detection.severity}] ${detection.title}`],
          detection_ids: [detection.id],
          defenses: mapping?.d3fend || [],
          defense_gap: (mapping?.d3fend.length || 0) === 0,
          attack_patterns: mapping?.capec || [],
          ai_threats: mapping?.atlas || [],
          nist_function: mapping?.nist_csf || null,
          timestamp: detection.timestamp?.observed,
        });
      }
    }

    return Array.from(techniqueMap.values());
  }

  private adjustSeverity(
    baseSeverity: number,
    detection: DetectionEntity,
    allEntities: SecurityEntity[]
  ): number {
    let adjusted = baseSeverity;

    // Boost if detection severity is high/critical
    const severityBoost: Record<string, number> = { critical: 15, high: 10, medium: 0, low: -5, informational: -10 };
    adjusted += severityBoost[detection.severity] || 0;

    // Boost if privileged hosts/identities are involved
    const privilegedIdentities = allEntities.filter(
      e => e.entity_type === 'identity' && (e as any).privileged
    );
    if (privilegedIdentities.length > 0) adjusted += 10;

    const criticalHosts = allEntities.filter(
      e => e.entity_type === 'host' && ((e as any).asset_criticality === 'critical')
    );
    if (criticalHosts.length > 0) adjusted += 10;

    return Math.max(0, Math.min(100, adjusted));
  }

  // ─── Kill Chain Overlay Builder ───────────────────────────────

  private buildKillChainOverlay(
    techniques: ObservedTechnique[],
    detections: DetectionEntity[],
    entities: SecurityEntity[]
  ): KillChainOverlay {
    const phases: KillChainPhaseOverlay[] = KILL_CHAIN_PHASES.map(phase => {
      // Find techniques that belong to this phase
      const phaseTechniques = techniques.filter(t => {
        const kcPhase = this.registry.getKillChainPhase(t.technique.tactic);
        return kcPhase?.id === phase.id;
      });

      const phaseTactics = ATTACK_TACTICS.filter(t => phase.attack_tactics.includes(t.shortName));

      // Count entities related to this phase
      const relatedDetections = detections.filter(d => {
        if (!d.technique) return false;
        const tech = this.registry.getTechnique(d.technique);
        if (!tech) return false;
        const kcPhase = this.registry.getKillChainPhase(tech.tactic);
        return kcPhase?.id === phase.id;
      });

      const timestamps = phaseTechniques
        .map(t => t.timestamp)
        .filter(Boolean)
        .sort() as string[];

      return {
        phase,
        active: phaseTechniques.length > 0,
        techniques_observed: phaseTechniques,
        attack_tactics: phaseTactics,
        entity_count: relatedDetections.length,
        detection_count: relatedDetections.length,
        severity_max: phaseTechniques.length > 0
          ? Math.max(...phaseTechniques.map(t => t.severity_adjusted))
          : 0,
        confidence: phaseTechniques.length > 0
          ? Math.round(phaseTechniques.reduce((s, t) => s + t.confidence, 0) / phaseTechniques.length)
          : 0,
        timestamp_earliest: timestamps[0],
        timestamp_latest: timestamps[timestamps.length - 1],
      };
    });

    const activePhases = phases.filter(p => p.active);
    const furthestPhase = activePhases.length > 0
      ? activePhases[activePhases.length - 1].phase
      : KILL_CHAIN_PHASES[0];

    return {
      phases,
      total_techniques_observed: techniques.length,
      furthest_phase: furthestPhase,
      phase_coverage_percent: Math.round((activePhases.length / KILL_CHAIN_PHASES.length) * 100),
    };
  }

  // ─── ATT&CK Coverage View ────────────────────────────────────

  private buildAttackCoverage(techniques: ObservedTechnique[]): AttackCoverageView {
    const tacticCounts = new Map<string, { tactic: AttackTactic; count: number; maxSev: number }>();

    for (const tech of techniques) {
      const tactic = this.registry.getTactic(tech.technique.tactic);
      if (!tactic) continue;

      const existing = tacticCounts.get(tactic.shortName);
      if (existing) {
        existing.count++;
        existing.maxSev = Math.max(existing.maxSev, tech.severity_adjusted);
      } else {
        tacticCounts.set(tactic.shortName, { tactic, count: 1, maxSev: tech.severity_adjusted });
      }
    }

    const tacticsObserved = Array.from(tacticCounts.values())
      .map(v => ({ tactic: v.tactic, technique_count: v.count, severity_max: v.maxSev }))
      .sort((a, b) => a.tactic.order - b.tactic.order);

    const mostActive = tacticsObserved.length > 0
      ? tacticsObserved.reduce((max, t) => t.technique_count > max.technique_count ? t : max).tactic.name
      : 'None';

    const heatmap = techniques.map(t => ({
      id: t.technique.id,
      name: t.technique.name,
      tactic: t.technique.tactic,
      count: t.observed_count,
      severity: t.severity_adjusted,
    })).sort((a, b) => b.severity - a.severity);

    return {
      tactics_observed: tacticsObserved,
      tactics_total: ATTACK_TACTICS.length,
      coverage_percent: Math.round((tacticCounts.size / ATTACK_TACTICS.length) * 100),
      most_active_tactic: mostActive,
      technique_heatmap: heatmap,
    };
  }

  // ─── Defensive Gap Analysis (D3FEND) ─────────────────────────

  private analyzeDefensiveGaps(techniques: ObservedTechnique[]): DefensiveGapAnalysis {
    const withDefense = techniques.filter(t => t.defenses.length > 0);
    const withoutDefense = techniques.filter(t => t.defenses.length === 0);

    const gaps: DefensiveGap[] = techniques.map(t => {
      const allPossibleDefenses = this.registry.getDefenses(t.technique.id);
      return {
        technique: t.technique,
        severity: t.severity_adjusted,
        missing_defenses: allPossibleDefenses.map(d => d.name),
        available_defenses: allPossibleDefenses,
        priority: t.severity_adjusted >= 85 ? 'critical' as const
          : t.severity_adjusted >= 65 ? 'high' as const
          : t.severity_adjusted >= 40 ? 'medium' as const
          : 'low' as const,
      };
    }).filter(g => g.available_defenses.length > 0)
      .sort((a, b) => b.severity - a.severity);

    // Coverage by tactic
    const tacticCoverage = new Map<string, { defended: number; undefended: number }>();
    for (const tech of techniques) {
      const key = tech.technique.tactic;
      const existing = tacticCoverage.get(key) || { defended: 0, undefended: 0 };
      if (tech.defenses.length > 0) existing.defended++;
      else existing.undefended++;
      tacticCoverage.set(key, existing);
    }

    // Recommended D3FEND techniques (most commonly needed)
    const d3fendCounts = new Map<string, { technique: D3fendTechnique; count: number }>();
    for (const tech of techniques) {
      const defenses = this.registry.getDefenses(tech.technique.id);
      for (const defense of defenses) {
        const existing = d3fendCounts.get(defense.id);
        if (existing) existing.count++;
        else d3fendCounts.set(defense.id, { technique: defense, count: 1 });
      }
    }
    const recommendedD3fend = Array.from(d3fendCounts.values())
      .sort((a, b) => b.count - a.count)
      .slice(0, 10)
      .map(v => v.technique);

    return {
      total_techniques_observed: techniques.length,
      techniques_with_defense: withDefense.length,
      techniques_without_defense: withoutDefense.length,
      gap_percentage: techniques.length > 0
        ? Math.round((withoutDefense.length / techniques.length) * 100)
        : 0,
      gaps,
      d3fend_coverage_by_tactic: Array.from(tacticCoverage.entries())
        .map(([tactic, data]) => ({ tactic, ...data })),
      recommended_d3fend: recommendedD3fend,
    };
  }

  // ─── AI Threat Surface (ATLAS) ────────────────────────────────

  private assessAIThreatSurface(
    techniques: ObservedTechnique[],
    entities: SecurityEntity[]
  ): AIThreatAssessment {
    const aiRelatedTechniques: { technique: AtlasTechnique; related_attack_techniques: string[]; evidence: string[] }[] = [];

    for (const tech of techniques) {
      const aiThreats = this.registry.getAIThreats(tech.technique.id);
      for (const aiThreat of aiThreats) {
        const existing = aiRelatedTechniques.find(a => a.technique.id === aiThreat.id);
        if (existing) {
          if (!existing.related_attack_techniques.includes(tech.technique.id)) {
            existing.related_attack_techniques.push(tech.technique.id);
          }
          existing.evidence.push(...tech.evidence);
        } else {
          aiRelatedTechniques.push({
            technique: aiThreat,
            related_attack_techniques: [tech.technique.id],
            evidence: [...tech.evidence],
          });
        }
      }
    }

    // Check for ML/AI-specific indicators in entity data
    const hasMLIndicators = entities.some(e => {
      if (e.entity_type === 'application') {
        const app = e as any;
        return app.name?.match(/ml|ai|model|inference|tensorflow|pytorch|openai|anthropic/i);
      }
      return false;
    });

    const surfaceScore = Math.min(100, 
      aiRelatedTechniques.length * 20 + (hasMLIndicators ? 30 : 0)
    );

    const recommendations: string[] = [];
    if (aiRelatedTechniques.length > 0) {
      recommendations.push('Review AI/ML model access controls and API authentication');
      recommendations.push('Implement input validation on all ML model endpoints');
      recommendations.push('Monitor for model extraction attempts (unusual query patterns)');
    }
    if (aiRelatedTechniques.some(a => a.technique.id === 'AML.T0047')) {
      recommendations.push('URGENT: Deploy prompt injection detection on LLM endpoints');
    }
    if (aiRelatedTechniques.some(a => a.technique.id === 'AML.T0004')) {
      recommendations.push('Validate training data integrity and implement data provenance tracking');
    }

    return {
      relevant: aiRelatedTechniques.length > 0 || hasMLIndicators,
      atlas_techniques: aiRelatedTechniques,
      ai_surface_score: surfaceScore,
      recommendations,
    };
  }

  // ─── NIST CSF Mapping ────────────────────────────────────────

  private mapToNistCsf(techniques: ObservedTechnique[]): NistCsfMapping {
    const functionCounts = new Map<string, number>();

    for (const tech of techniques) {
      for (const nistFunc of tech.technique.nist_functions) {
        functionCounts.set(nistFunc, (functionCounts.get(nistFunc) || 0) + 1);
      }
    }

    const functionsActivated = NIST_FUNCTIONS.map(func => ({
      func,
      techniques_count: functionCounts.get(func.id) || 0,
      coverage_percent: techniques.length > 0
        ? Math.round(((functionCounts.get(func.id) || 0) / techniques.length) * 100)
        : 0,
    })).sort((a, b) => b.techniques_count - a.techniques_count);

    const dominant = functionsActivated[0]?.func.name || 'Unknown';
    const weakest = functionsActivated.filter(f => f.techniques_count === 0)[0]?.func.name
      || functionsActivated[functionsActivated.length - 1]?.func.name || 'Unknown';

    const activatedCount = functionsActivated.filter(f => f.techniques_count > 0).length;
    const posture = activatedCount >= 4 ? 'strong' as const
      : activatedCount >= 2 ? 'moderate' as const
      : activatedCount >= 1 ? 'weak' as const
      : 'unknown' as const;

    return {
      functions_activated: functionsActivated,
      dominant_function: dominant,
      weakest_function: weakest,
      overall_posture: posture,
    };
  }

  // ─── CAPEC Pattern Attribution ────────────────────────────────

  private attributeCapecPatterns(techniques: ObservedTechnique[]): CapecAttribution {
    const patternMap = new Map<string, { pattern: CapecPattern; techniques: Set<string>; confidence: number }>();

    for (const tech of techniques) {
      for (const pattern of tech.attack_patterns) {
        const existing = patternMap.get(pattern.id);
        if (existing) {
          existing.techniques.add(tech.technique.id);
          existing.confidence = Math.min(100, existing.confidence + 10);
        } else {
          patternMap.set(pattern.id, {
            pattern,
            techniques: new Set([tech.technique.id]),
            confidence: 60 + (tech.confidence > 80 ? 20 : 0),
          });
        }
      }
    }

    const patternsMatched = Array.from(patternMap.values())
      .map(v => ({
        pattern: v.pattern,
        techniques_involved: Array.from(v.techniques),
        confidence: v.confidence,
      }))
      .sort((a, b) => b.confidence - a.confidence);

    const dominantPattern = patternsMatched[0]?.pattern.name || 'None';

    // Assess attack complexity
    const uniqueTactics = new Set(techniques.map(t => t.technique.tactic));
    const complexity = uniqueTactics.size >= 6 ? 'sophisticated' as const
      : uniqueTactics.size >= 4 ? 'complex' as const
      : uniqueTactics.size >= 2 ? 'moderate' as const
      : 'simple' as const;

    return {
      patterns_matched: patternsMatched,
      dominant_pattern: dominantPattern,
      attack_complexity: complexity,
    };
  }

  // ─── Attack Progression Analysis ──────────────────────────────

  private analyzeAttackProgression(
    techniques: ObservedTechnique[],
    temporalChains: TemporalChain[],
    overlay: KillChainOverlay
  ): AttackProgression {
    const activePhases = overlay.phases.filter(p => p.active);

    const stages: AttackStage[] = activePhases.map(p => ({
      phase: p.phase,
      timestamp_first: p.timestamp_earliest || new Date().toISOString(),
      timestamp_last: p.timestamp_latest || new Date().toISOString(),
      techniques: p.techniques_observed.map(t => t.technique.id),
      confidence: p.confidence,
    }));

    // Calculate progression score: later phases = higher score
    const furthestOrder = activePhases.length > 0
      ? Math.max(...activePhases.map(p => p.phase.order))
      : 0;
    const progressionScore = Math.round((furthestOrder / (KILL_CHAIN_PHASES.length - 1)) * 100);

    // Estimate velocity from temporal data
    let velocity: AttackProgression['velocity'] = 'slow';
    if (stages.length >= 2) {
      const firstTime = new Date(stages[0].timestamp_first).getTime();
      const lastTime = new Date(stages[stages.length - 1].timestamp_last).getTime();
      const spanHours = (lastTime - firstTime) / (1000 * 60 * 60);
      
      if (spanHours < 1) velocity = 'rapid';
      else if (spanHours < 4) velocity = 'fast';
      else if (spanHours < 24) velocity = 'moderate';
      else velocity = 'slow';
    }

    // Predict next phases
    const predictedNext: string[] = [];
    if (activePhases.length > 0) {
      const lastPhaseOrder = furthestOrder;
      const nextPhases = KILL_CHAIN_PHASES.filter(p => p.order > lastPhaseOrder);
      predictedNext.push(...nextPhases.slice(0, 2).map(p => p.name));
    }

    return {
      stages,
      progression_score: progressionScore,
      velocity,
      predicted_next_phases: predictedNext,
    };
  }

  // ─── Countermeasure Generation ────────────────────────────────

  private generateCountermeasures(
    gaps: DefensiveGapAnalysis,
    overlay: KillChainOverlay,
    progression: AttackProgression,
    aiSurface: AIThreatAssessment
  ): CountermeasureRecommendation[] {
    const recommendations: CountermeasureRecommendation[] = [];

    // From defensive gaps - most critical first
    for (const gap of gaps.gaps.slice(0, 8)) {
      const isImmediate = gap.priority === 'critical' || gap.priority === 'high';
      
      for (const defense of gap.available_defenses.slice(0, 2)) {
        recommendations.push({
          priority: gap.priority,
          category: isImmediate ? 'immediate' : 'short_term',
          action: `Deploy ${defense.name}: ${defense.description}`,
          framework_source: 'MITRE D3FEND',
          addresses_techniques: [gap.technique.id],
          d3fend_reference: defense.id,
          nist_function: defense.tactic === 'Harden' ? 'protect' : 'detect',
        });
      }
    }

    // Phase-specific countermeasures
    const activePhases = overlay.phases.filter(p => p.active);
    for (const phase of activePhases) {
      for (const action of phase.phase.defensive_actions.slice(0, 2)) {
        recommendations.push({
          priority: phase.severity_max >= 80 ? 'critical' : 'high',
          category: 'immediate',
          action: `${phase.phase.name} phase active: ${action}`,
          framework_source: 'Cyber Kill Chain',
          addresses_techniques: phase.techniques_observed.map(t => t.technique.id),
        });
      }
    }

    // Attack progression alerts
    if (progression.progression_score >= 60) {
      recommendations.push({
        priority: 'critical',
        category: 'immediate',
        action: `ALERT: Attack has reached ${overlay.furthest_phase.name} phase (${progression.progression_score}% progression). Initiate incident response.`,
        framework_source: 'Cyber Kill Chain',
        addresses_techniques: [],
        nist_function: 'respond',
      });
    }

    if (progression.velocity === 'rapid' || progression.velocity === 'fast') {
      recommendations.push({
        priority: 'critical',
        category: 'immediate',
        action: `High-velocity attack detected (${progression.velocity}). Consider network isolation of affected assets.`,
        framework_source: 'Cyber Kill Chain',
        addresses_techniques: [],
        nist_function: 'respond',
      });
    }

    // AI-specific
    for (const rec of aiSurface.recommendations) {
      recommendations.push({
        priority: 'high',
        category: 'short_term',
        action: rec,
        framework_source: 'MITRE ATLAS',
        addresses_techniques: aiSurface.atlas_techniques.flatMap(a => a.related_attack_techniques),
      });
    }

    // Predicted next phases
    for (const nextPhase of progression.predicted_next_phases) {
      const phase = KILL_CHAIN_PHASES.find(p => p.name === nextPhase);
      if (phase) {
        recommendations.push({
          priority: 'high',
          category: 'short_term',
          action: `Prepare for "${nextPhase}" phase: ${phase.defensive_actions.join(', ')}`,
          framework_source: 'Cyber Kill Chain',
          addresses_techniques: [],
          nist_function: 'protect',
        });
      }
    }

    // Deduplicate and sort by priority
    const priorityOrder = { critical: 0, high: 1, medium: 2, low: 3 };
    return recommendations
      .sort((a, b) => priorityOrder[a.priority] - priorityOrder[b.priority])
      .slice(0, 20);
  }

  // ─── Summary Builder ──────────────────────────────────────────

  private buildSummary(
    techniques: ObservedTechnique[],
    overlay: KillChainOverlay,
    gaps: DefensiveGapAnalysis,
    aiSurface: AIThreatAssessment,
    progression: AttackProgression
  ): KillChainSummary {
    const frameworks = ['MITRE ATT&CK', 'Cyber Kill Chain'];
    if (gaps.recommended_d3fend.length > 0) frameworks.push('MITRE D3FEND');
    if (aiSurface.relevant) frameworks.push('MITRE ATLAS');
    frameworks.push('CAPEC', 'NIST CSF');

    const uniqueTactics = new Set(techniques.map(t => t.technique.tactic));

    // Calculate risk amplifier based on kill chain analysis
    let amplifier = 1.0;
    if (progression.progression_score >= 70) amplifier += 0.3;
    if (progression.velocity === 'rapid') amplifier += 0.2;
    if (gaps.gap_percentage > 50) amplifier += 0.15;
    if (aiSurface.relevant) amplifier += 0.1;
    if (overlay.phase_coverage_percent > 50) amplifier += 0.15;

    const sophistication = uniqueTactics.size >= 6 ? 'APT-level'
      : uniqueTactics.size >= 4 ? 'Organized'
      : uniqueTactics.size >= 2 ? 'Moderate'
      : techniques.length > 0 ? 'Basic'
      : 'None observed';

    return {
      frameworks_used: frameworks,
      total_techniques: techniques.length,
      total_tactics: uniqueTactics.size,
      total_phases_active: overlay.phases.filter(p => p.active).length,
      total_defenses_mapped: gaps.recommended_d3fend.length,
      total_gaps: gaps.gaps.length,
      ai_relevant: aiSurface.relevant,
      attack_sophistication: sophistication,
      furthest_phase: overlay.furthest_phase.name,
      risk_amplifier: Math.round(amplifier * 100) / 100,
    };
  }

  // ─── Static API for Framework Data ────────────────────────────

  getRegistry(): FrameworkRegistry {
    return this.registry;
  }
}
