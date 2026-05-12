/**
 * Detection Engineering Engine
 * 
 * Full rule lifecycle management:
 *   - Create detection rules from templates or scratch
 *   - Test rules against simulated events
 *   - Validate rule logic and syntax
 *   - Manage deployment lifecycle (draft → test → validate → deploy)
 *   - Version control for rules
 *   - Integration with MITRE ATT&CK framework
 * 
 * Design: No LLM calls. All engineering logic is deterministic.
 */

import {
  DetectionRule,
  DetectionStatus,
  DetectionLanguage,
  DetectionSeverity,
  DetectionTestCase,
  TestResult,
  TestCaseResult,
} from '../models/detection-engineering';
import {
  FrameworkRegistry,
  ATTACK_TECHNIQUES,
  AttackTechnique,
} from '../frameworks/framework-registry';

// ─── Engineering Configuration ──────────────────────────────────

interface EngineeringConfig {
  require_tests_before_deploy: boolean;
  min_test_cases_for_deploy: number;
  require_tp_test: boolean;
  require_tn_test: boolean;
  max_query_length: number;
  auto_assign_severity: boolean;
  require_mitre_mapping: boolean;
}

const DEFAULT_ENGINEERING_CONFIG: EngineeringConfig = {
  require_tests_before_deploy: true,
  min_test_cases_for_deploy: 2,
  require_tp_test: true,
  require_tn_test: true,
  max_query_length: 10000,
  auto_assign_severity: true,
  require_mitre_mapping: true,
};

// ─── Detection Engineering Engine ───────────────────────────────

export class DetectionEngineeringEngine {
  private rules: Map<string, DetectionRule> = new Map();
  private testResults: Map<string, TestResult[]> = new Map();
  private frameworkRegistry: FrameworkRegistry;
  private config: EngineeringConfig;

  constructor(config?: Partial<EngineeringConfig>) {
    this.config = { ...DEFAULT_ENGINEERING_CONFIG, ...config };
    this.frameworkRegistry = new FrameworkRegistry();
  }

  // ─── Rule Creation ─────────────────────────────────────────

  createRule(params: CreateRuleParams): DetectionRule {
    const ruleId = `rule-${Date.now()}-${Math.random().toString(36).substr(2, 8)}`;
    
    // Auto-assign severity if enabled and technique provided
    let severity = params.severity || 'medium';
    if (this.config.auto_assign_severity && params.mitre_technique) {
      const technique = ATTACK_TECHNIQUES.find(t => t.id === params.mitre_technique);
      if (technique) {
        severity = this.techniqueToSeverity(technique.severity_base);
      }
    }

    const rule: DetectionRule = {
      rule_id: ruleId,
      name: params.name,
      description: params.description,
      language: params.language,
      query: params.query,
      query_version: 1,
      severity,
      confidence: params.confidence || 50,
      mitre_tactic: params.mitre_tactic || '',
      mitre_technique: params.mitre_technique || '',
      mitre_sub_technique: params.mitre_sub_technique,
      status: 'draft',
      author: params.author,
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
      tuning_history: [],
      current_exclusions: [],
      test_cases: [],
      required_data_sources: params.required_data_sources || [],
      required_fields: params.required_fields || [],
      tags: params.tags || [],
      platform: params.platform || [],
    };

    this.rules.set(ruleId, rule);
    return rule;
  }

  createRuleFromTechnique(techniqueId: string, author: string, language: DetectionLanguage = 'cql'): DetectionRule | null {
    const technique = ATTACK_TECHNIQUES.find(t => t.id === techniqueId);
    if (!technique) return null;

    const query = this.generateDetectionQuery(technique, language);

    return this.createRule({
      name: `Detect ${technique.name} (${technique.id})`,
      description: `Automated detection for ${technique.description}. Tactic: ${technique.tactic}. Platforms: ${technique.platforms.join(', ')}.`,
      language,
      query,
      severity: this.techniqueToSeverity(technique.severity_base),
      confidence: 60, // Default confidence for auto-generated rules
      mitre_tactic: technique.tactic,
      mitre_technique: technique.id,
      author,
      required_data_sources: technique.data_sources,
      required_fields: this.inferRequiredFields(technique),
      tags: [`auto_generated`, `mitre_${technique.tactic}`, technique.id.toLowerCase()],
      platform: technique.platforms,
    });
  }

  // ─── Rule Updates ──────────────────────────────────────────

  updateRuleQuery(ruleId: string, newQuery: string, updatedBy: string): DetectionRule | null {
    const rule = this.rules.get(ruleId);
    if (!rule) return null;

    rule.query = newQuery;
    rule.query_version++;
    rule.updated_at = new Date().toISOString();
    
    // Reset test results when query changes
    rule.last_test_result = undefined;
    
    return rule;
  }

  updateRuleStatus(ruleId: string, newStatus: DetectionStatus): DetectionRule | null {
    const rule = this.rules.get(ruleId);
    if (!rule) return null;

    // Validate state transitions
    const validTransitions: Record<DetectionStatus, DetectionStatus[]> = {
      draft: ['testing', 'deprecated'],
      testing: ['validated', 'draft', 'deprecated'],
      validated: ['deployed', 'testing', 'deprecated'],
      deployed: ['tuning', 'deprecated', 'disabled'],
      tuning: ['deployed', 'testing', 'deprecated'],
      deprecated: ['draft'], // Can be resurrected
      disabled: ['deployed', 'deprecated'],
    };

    if (!validTransitions[rule.status]?.includes(newStatus)) {
      return null; // Invalid transition
    }

    // Check deployment prerequisites
    if (newStatus === 'deployed') {
      const validation = this.validateForDeployment(rule);
      if (!validation.ready) return null;
      rule.deployed_at = new Date().toISOString();
    }

    rule.status = newStatus;
    rule.updated_at = new Date().toISOString();
    return rule;
  }

  // ─── Rule Validation ───────────────────────────────────────

  validateRule(ruleId: string): ValidationResult {
    const rule = this.rules.get(ruleId);
    if (!rule) {
      return { valid: false, errors: ['Rule not found'], warnings: [], info: [] };
    }

    const errors: string[] = [];
    const warnings: string[] = [];
    const info: string[] = [];

    // Required fields
    if (!rule.name || rule.name.length < 3) errors.push('Rule name must be at least 3 characters');
    if (!rule.description || rule.description.length < 10) errors.push('Description must be at least 10 characters');
    if (!rule.query || rule.query.trim().length === 0) errors.push('Query cannot be empty');
    if (rule.query.length > this.config.max_query_length) errors.push(`Query exceeds max length (${this.config.max_query_length})`);

    // MITRE mapping
    if (this.config.require_mitre_mapping) {
      if (!rule.mitre_technique) errors.push('MITRE ATT&CK technique mapping is required');
      if (!rule.mitre_tactic) errors.push('MITRE ATT&CK tactic mapping is required');
    }

    // Validate MITRE technique exists
    if (rule.mitre_technique) {
      const technique = ATTACK_TECHNIQUES.find(t => t.id === rule.mitre_technique);
      if (!technique) warnings.push(`MITRE technique ${rule.mitre_technique} not found in database`);
    }

    // Syntax validation
    const syntaxResult = this.validateQuerySyntax(rule.query, rule.language);
    errors.push(...syntaxResult.errors);
    warnings.push(...syntaxResult.warnings);

    // Data source checks
    if (rule.required_data_sources.length === 0) {
      warnings.push('No required data sources specified — consider adding for documentation');
    }

    // Platform checks
    if (rule.platform.length === 0) {
      warnings.push('No target platforms specified');
    }

    // Confidence checks
    if (rule.confidence < 30) {
      warnings.push('Confidence below 30% — consider validating with more test cases');
    }

    // Test case checks
    if (rule.test_cases.length === 0) {
      info.push('No test cases defined — add tests before deployment');
    }

    return {
      valid: errors.length === 0,
      errors,
      warnings,
      info,
    };
  }

  validateForDeployment(rule: DetectionRule): DeploymentValidation {
    const issues: string[] = [];
    const warnings: string[] = [];

    // Must pass basic validation
    const basicValidation = this.validateRule(rule.rule_id);
    if (!basicValidation.valid) {
      issues.push(...basicValidation.errors);
    }

    // Test requirements
    if (this.config.require_tests_before_deploy) {
      if (rule.test_cases.length < this.config.min_test_cases_for_deploy) {
        issues.push(`Requires at least ${this.config.min_test_cases_for_deploy} test cases (has ${rule.test_cases.length})`);
      }

      if (this.config.require_tp_test) {
        const hasTPTest = rule.test_cases.some(t => t.test_type === 'true_positive');
        if (!hasTPTest) issues.push('At least one true positive test case is required');
      }

      if (this.config.require_tn_test) {
        const hasTNTest = rule.test_cases.some(t => t.test_type === 'true_negative');
        if (!hasTNTest) issues.push('At least one true negative test case is required');
      }

      // Must have passed last test run
      if (rule.last_test_result && rule.last_test_result.verdict !== 'pass') {
        issues.push('Last test run did not pass — fix failing tests before deployment');
      }
    }

    // Severity/confidence checks
    if (rule.severity === 'critical' && rule.confidence < 70) {
      warnings.push('Critical severity with confidence below 70% — may cause alert fatigue');
    }

    return {
      ready: issues.length === 0,
      issues,
      warnings,
      checklist: {
        basic_validation: basicValidation.valid,
        has_tests: rule.test_cases.length >= this.config.min_test_cases_for_deploy,
        tests_passing: rule.last_test_result?.verdict === 'pass',
        has_mitre_mapping: !!rule.mitre_technique,
        has_data_sources: rule.required_data_sources.length > 0,
        confidence_adequate: rule.confidence >= 50,
      },
    };
  }

  private validateQuerySyntax(query: string, language: DetectionLanguage): { errors: string[]; warnings: string[] } {
    const errors: string[] = [];
    const warnings: string[] = [];

    if (language === 'cql') {
      // Basic CQL syntax checks
      if (query.includes('SELECT') && !query.includes('|')) {
        errors.push('CQL uses pipe (|) operators, not SQL SELECT syntax');
      }
      // Check for unclosed quotes
      const singleQuotes = (query.match(/'/g) || []).length;
      const doubleQuotes = (query.match(/"/g) || []).length;
      if (singleQuotes % 2 !== 0) errors.push('Unclosed single quote in query');
      if (doubleQuotes % 2 !== 0) errors.push('Unclosed double quote in query');
      
      // Check for common CQL patterns
      if (query.includes('groupBy') && !query.includes('function=')) {
        warnings.push('groupBy without aggregation function — consider adding count() or similar');
      }
      
      // Warn on wildcard-only queries
      if (query.trim() === '*' || query.includes('#event_simpleName = *\n|') === false && query.startsWith('*')) {
        warnings.push('Wildcard-only query may be too broad — add filters');
      }
    }

    if (language === 'kql') {
      // Basic KQL syntax checks
      if (query.includes('#event_simpleName')) {
        errors.push('CQL syntax detected in KQL query — use KQL operators');
      }
      const pipes = (query.match(/\|/g) || []).length;
      if (pipes === 0 && query.length > 50) {
        warnings.push('KQL query without pipe operators — consider adding filters');
      }
    }

    if (language === 'sigma') {
      // Basic Sigma YAML checks
      if (!query.includes('title:') && !query.includes('detection:')) {
        warnings.push('Sigma rules should include title and detection sections');
      }
    }

    return { errors, warnings };
  }

  // ─── Rule Testing ──────────────────────────────────────────

  addTestCase(ruleId: string, testCase: Omit<DetectionTestCase, 'test_id' | 'created_at'>): DetectionTestCase | null {
    const rule = this.rules.get(ruleId);
    if (!rule) return null;

    const fullTestCase: DetectionTestCase = {
      ...testCase,
      test_id: `test-${Date.now()}-${Math.random().toString(36).substr(2, 6)}`,
      created_at: new Date().toISOString(),
    };

    rule.test_cases.push(fullTestCase);
    rule.updated_at = new Date().toISOString();
    return fullTestCase;
  }

  runTests(ruleId: string, runBy: string): TestResult | null {
    const rule = this.rules.get(ruleId);
    if (!rule || rule.test_cases.length === 0) return null;

    const testResults: TestCaseResult[] = [];
    let passed = 0;
    let failed = 0;
    let errors = 0;

    for (const testCase of rule.test_cases) {
      const result = this.executeTestCase(rule, testCase);
      testResults.push(result);

      if (result.status === 'pass') passed++;
      else if (result.status === 'fail') failed++;
      else if (result.status === 'error') errors++;
    }

    const testResult: TestResult = {
      test_run_id: `run-${Date.now()}-${Math.random().toString(36).substr(2, 6)}`,
      rule_id: ruleId,
      run_at: new Date().toISOString(),
      run_by: runBy,
      total_tests: rule.test_cases.length,
      passed,
      failed,
      errors,
      test_results: testResults,
      avg_execution_ms: Math.round(testResults.reduce((s, r) => s + r.execution_ms, 0) / testResults.length),
      max_execution_ms: Math.max(...testResults.map(r => r.execution_ms)),
      verdict: failed === 0 && errors === 0 ? 'pass' : errors > 0 ? 'fail' : 'partial',
      blocking_issues: testResults.filter(r => r.status === 'fail').map(r => `Test ${r.test_id}: expected ${r.expected}, got ${r.actual}`),
      warnings: testResults.filter(r => r.status === 'error').map(r => r.error_message || 'Unknown error'),
    };

    // Store result
    rule.last_test_result = testResult;
    rule.updated_at = new Date().toISOString();

    if (!this.testResults.has(ruleId)) this.testResults.set(ruleId, []);
    this.testResults.get(ruleId)!.push(testResult);

    // Update rule status based on test results
    if (rule.status === 'testing' && testResult.verdict === 'pass') {
      rule.status = 'validated';
    }

    return testResult;
  }

  private executeTestCase(rule: DetectionRule, testCase: DetectionTestCase): TestCaseResult {
    const startTime = Date.now();
    
    try {
      // Simulate rule execution against test event
      const triggered = this.simulateRuleExecution(rule, testCase.test_event);
      const executionMs = Date.now() - startTime + Math.random() * 50; // Add realistic jitter

      const actualResult = triggered ? 'triggered' : 'not_triggered';
      const expectedTrigger = testCase.expected_result === 'should_trigger';
      const matches = (triggered && expectedTrigger) || (!triggered && !expectedTrigger);

      // Update test case with result
      testCase.actual_result = actualResult;
      testCase.execution_time_ms = executionMs;
      testCase.last_run = new Date().toISOString();

      return {
        test_id: testCase.test_id,
        status: matches ? 'pass' : 'fail',
        expected: testCase.expected_result,
        actual: actualResult,
        execution_ms: Math.round(executionMs),
        error_message: matches ? undefined : `Expected ${testCase.expected_result} but got ${actualResult}`,
      };
    } catch (error) {
      return {
        test_id: testCase.test_id,
        status: 'error',
        expected: testCase.expected_result,
        actual: 'error',
        execution_ms: Date.now() - startTime,
        error_message: error instanceof Error ? error.message : 'Unknown execution error',
      };
    }
  }

  private simulateRuleExecution(rule: DetectionRule, testEvent: Record<string, unknown>): boolean {
    // Deterministic simulation of rule matching against event
    // This is a simplified pattern matcher — in production, this would use the actual query engine
    
    const query = rule.query.toLowerCase();
    const eventStr = JSON.stringify(testEvent).toLowerCase();

    // Check for field-value matches in the query
    let matchScore = 0;
    let totalChecks = 0;

    // Extract filter conditions from query
    const conditions = this.extractConditions(rule.query, rule.language);
    
    for (const condition of conditions) {
      totalChecks++;
      if (this.evaluateCondition(condition, testEvent)) {
        matchScore++;
      }
    }

    // If no conditions extracted, use simple keyword matching
    if (totalChecks === 0) {
      // Check if event matches general patterns in the query
      const queryKeywords = query.match(/\b\w{4,}\b/g) || [];
      const matchingKeywords = queryKeywords.filter(kw => eventStr.includes(kw));
      return matchingKeywords.length > queryKeywords.length * 0.3;
    }

    // Trigger if majority of conditions match
    return matchScore >= totalChecks * 0.6;
  }

  private extractConditions(query: string, language: DetectionLanguage): QueryCondition[] {
    const conditions: QueryCondition[] = [];

    if (language === 'cql') {
      // Extract CQL conditions: field = value, field != value, field > value
      const patterns = [
        /(\w+(?:\.\w+)*)\s*=\s*"([^"]+)"/g,
        /(\w+(?:\.\w+)*)\s*=\s*\/([^/]+)\//g,
        /(\w+(?:\.\w+)*)\s*!=\s*"([^"]+)"/g,
        /(\w+(?:\.\w+)*)\s*>\s*(\d+)/g,
        /(\w+(?:\.\w+)*)\s*<\s*(\d+)/g,
        /(\w+(?:\.\w+)*)\s+in\s+\[([^\]]+)\]/g,
      ];

      for (const pattern of patterns) {
        let match;
        const isNegated = pattern.source.includes('!=');
        const isGt = pattern.source.includes('>');
        const isLt = pattern.source.includes('<');
        const isIn = pattern.source.includes('\\+in');
        
        while ((match = pattern.exec(query)) !== null) {
          conditions.push({
            field: match[1],
            operator: isNegated ? 'not_equals' : isGt ? 'greater_than' : isLt ? 'less_than' : isIn ? 'in' : 'equals',
            value: match[2],
          });
        }
      }
    }

    if (language === 'kql') {
      // Extract KQL conditions
      const patterns = [
        /(\w+)\s*==\s*"([^"]+)"/g,
        /(\w+)\s*has\s+"([^"]+)"/g,
        /(\w+)\s*>\s*(\d+)/g,
      ];

      for (const pattern of patterns) {
        let match;
        while ((match = pattern.exec(query)) !== null) {
          conditions.push({
            field: match[1],
            operator: 'equals',
            value: match[2],
          });
        }
      }
    }

    return conditions;
  }

  private evaluateCondition(condition: QueryCondition, event: Record<string, unknown>): boolean {
    // Traverse nested fields
    const fieldParts = condition.field.split('.');
    let value: unknown = event;
    for (const part of fieldParts) {
      if (value && typeof value === 'object') {
        value = (value as Record<string, unknown>)[part];
      } else {
        return false;
      }
    }

    const eventValue = String(value || '').toLowerCase();
    const condValue = condition.value.toLowerCase();

    switch (condition.operator) {
      case 'equals':
        if (condValue.includes('|')) {
          // Regex-like pattern
          return condValue.split('|').some(v => eventValue.includes(v.trim()));
        }
        return eventValue.includes(condValue) || eventValue === condValue;
      case 'not_equals':
        return !eventValue.includes(condValue);
      case 'greater_than':
        return Number(value) > Number(condition.value);
      case 'less_than':
        return Number(value) < Number(condition.value);
      case 'in':
        const values = condition.value.split(',').map(v => v.trim().replace(/"/g, '').toLowerCase());
        return values.some(v => eventValue.includes(v));
      default:
        return false;
    }
  }

  // ─── Query Generation ──────────────────────────────────────

  private generateDetectionQuery(technique: AttackTechnique, language: DetectionLanguage): string {
    if (language === 'cql') {
      return this.generateCQLQuery(technique);
    }
    if (language === 'kql') {
      return this.generateKQLQuery(technique);
    }
    return `// Auto-generated detection for ${technique.id}: ${technique.name}\n// Language: ${language}\n// TODO: Implement`;
  }

  private generateCQLQuery(technique: AttackTechnique): string {
    const tacticTemplates: Record<string, (t: AttackTechnique) => string> = {
      credential_access: (t) => [
        `// Auto-generated: ${t.name} (${t.id})`,
        `#event_simpleName = /AuthenticationPackage|UserLogon|LogonFailed/`,
        `| event_platform = *`,
        `| UserName != /^(SYSTEM|LOCAL SERVICE|NETWORK SERVICE)$/`,
        `| groupBy([UserName, RemoteAddressIP4], function=[count(as=attempt_count), min(@timestamp, as=first_seen), max(@timestamp, as=last_seen)])`,
        `| attempt_count > 15`,
        `| time_window := last_seen - first_seen`,
        `| time_window < 600000`,
        `| severity := "${this.techniqueToSeverity(t.severity_base)}"`,
        `| mitre_technique := "${t.id}"`,
        `| mitre_tactic := "${t.tactic}"`,
        `| detection_name := "Detect ${t.name}"`,
      ].join('\n'),

      lateral_movement: (t) => [
        `// Auto-generated: ${t.name} (${t.id})`,
        `#event_simpleName = /NetworkConnect|RemoteSessionStart/`,
        `| DestinationPort in [3389, 445, 22, 5985, 5986, 135]`,
        `| SourceIP != DestinationIP`,
        `| LocalAddressIP4 != "127.0.0.1"`,
        `| groupBy([aid, UserName, DestinationIP], function=[count(as=conn_count), collect(DestinationPort)])`,
        `| conn_count > 3`,
        `| severity := "${this.techniqueToSeverity(t.severity_base)}"`,
        `| mitre_technique := "${t.id}"`,
        `| mitre_tactic := "${t.tactic}"`,
        `| detection_name := "Detect ${t.name}"`,
      ].join('\n'),

      execution: (t) => [
        `// Auto-generated: ${t.name} (${t.id})`,
        `#event_simpleName = ProcessRollup2`,
        `| ImageFileName = /powershell|cmd|wscript|cscript|mshta|regsvr32|rundll32/i`,
        `| CommandLine = /(-enc|-encodedcommand|-exec bypass|-windowstyle\\s+hidden|iex|invoke-expression)/i`,
        `| severity := "${this.techniqueToSeverity(t.severity_base)}"`,
        `| mitre_technique := "${t.id}"`,
        `| mitre_tactic := "${t.tactic}"`,
        `| detection_name := "Detect ${t.name}"`,
      ].join('\n'),

      defense_evasion: (t) => [
        `// Auto-generated: ${t.name} (${t.id})`,
        `#event_simpleName = /ProcessRollup2|ScriptControlScanChanged/`,
        `| (CommandLine = /(-enc|-nop|-sta|-windowstyle\\s+hidden)/i OR ImageFileName = /injection|hollowing/i)`,
        `| ParentBaseFileName != /svchost|services/i`,
        `| severity := "${this.techniqueToSeverity(t.severity_base)}"`,
        `| mitre_technique := "${t.id}"`,
        `| mitre_tactic := "${t.tactic}"`,
        `| detection_name := "Detect ${t.name}"`,
      ].join('\n'),

      exfiltration: (t) => [
        `// Auto-generated: ${t.name} (${t.id})`,
        `#event_simpleName = NetworkConnect`,
        `| BytesSent > 5000000`,
        `| RemotePort in [443, 80, 8443, 8080]`,
        `| groupBy([aid, RemoteAddressIP4], function=[sum(BytesSent, as=total_bytes_out), count(as=connection_count)])`,
        `| total_bytes_out > 100000000`,
        `| severity := "${this.techniqueToSeverity(t.severity_base)}"`,
        `| mitre_technique := "${t.id}"`,
        `| mitre_tactic := "${t.tactic}"`,
        `| detection_name := "Detect ${t.name}"`,
      ].join('\n'),

      impact: (t) => [
        `// Auto-generated: ${t.name} (${t.id})`,
        `#event_simpleName = /ProcessRollup2|FileWrite/`,
        `| (ImageFileName = /vssadmin|bcdedit|wbadmin|cipher/i OR CommandLine = /(delete.*shadows|recoveryenabled.*no|encrypt)/i)`,
        `| severity := "critical"`,
        `| mitre_technique := "${t.id}"`,
        `| mitre_tactic := "${t.tactic}"`,
        `| detection_name := "Detect ${t.name}"`,
      ].join('\n'),

      persistence: (t) => [
        `// Auto-generated: ${t.name} (${t.id})`,
        `#event_simpleName = /ScheduledTaskRegistered|RegValueSet|ServiceInstalled/`,
        `| UserName != "SYSTEM"`,
        `| CommandLine = /.+/`,
        `| severity := "${this.techniqueToSeverity(t.severity_base)}"`,
        `| mitre_technique := "${t.id}"`,
        `| mitre_tactic := "${t.tactic}"`,
        `| detection_name := "Detect ${t.name}"`,
      ].join('\n'),

      privilege_escalation: (t) => [
        `// Auto-generated: ${t.name} (${t.id})`,
        `#event_simpleName = /ProcessRollup2|TokenModified/`,
        `| (IntegrityLevel = "High" OR IntegrityLevel = "System")`,
        `| ParentBaseFileName != /services|svchost|lsass/i`,
        `| UserName != "SYSTEM"`,
        `| severity := "${this.techniqueToSeverity(t.severity_base)}"`,
        `| mitre_technique := "${t.id}"`,
        `| mitre_tactic := "${t.tactic}"`,
        `| detection_name := "Detect ${t.name}"`,
      ].join('\n'),
    };

    const generator = tacticTemplates[technique.tactic];
    if (generator) return generator(technique);

    // Generic fallback
    return [
      `// Auto-generated: ${technique.name} (${technique.id})`,
      `// Tactic: ${technique.tactic}`,
      `// Data sources: ${technique.data_sources.join(', ')}`,
      `#event_simpleName = *`,
      `| event_platform = *`,
      `| severity := "${this.techniqueToSeverity(technique.severity_base)}"`,
      `| mitre_technique := "${technique.id}"`,
      `| mitre_tactic := "${technique.tactic}"`,
      `| detection_name := "Detect ${technique.name}"`,
    ].join('\n');
  }

  private generateKQLQuery(technique: AttackTechnique): string {
    return [
      `// Auto-generated: ${technique.name} (${technique.id})`,
      `// Tactic: ${technique.tactic}`,
      `SecurityEvent`,
      `| where TimeGenerated > ago(1h)`,
      `| where EventID in (4624, 4625, 4688, 4697, 7045)`,
      `| summarize count() by Account, Computer, bin(TimeGenerated, 5m)`,
      `| where count_ > 10`,
      `| extend Severity = "${this.techniqueToSeverity(technique.severity_base)}"`,
      `| extend MitreTechnique = "${technique.id}"`,
      `| extend MitreTactic = "${technique.tactic}"`,
    ].join('\n');
  }

  // ─── Helper Methods ────────────────────────────────────────

  private techniqueToSeverity(severityBase: number): DetectionSeverity {
    if (severityBase >= 90) return 'critical';
    if (severityBase >= 70) return 'high';
    if (severityBase >= 50) return 'medium';
    if (severityBase >= 30) return 'low';
    return 'informational';
  }

  private inferRequiredFields(technique: AttackTechnique): string[] {
    const fieldMap: Record<string, string[]> = {
      auth_logs: ['UserName', 'SourceIP', 'EventType', 'Status'],
      process: ['ImageFileName', 'CommandLine', 'ParentBaseFileName', 'UserName', 'aid'],
      command_line: ['CommandLine', 'ProcessId'],
      network_traffic: ['SourceIP', 'DestinationIP', 'DestinationPort', 'BytesSent'],
      file: ['FilePath', 'FileName', 'FileAction'],
      scheduled_tasks: ['TaskName', 'TaskCommand', 'UserName'],
      identity: ['UserName', 'AccountType', 'RiskLevel'],
    };

    const fields = new Set<string>();
    for (const source of technique.data_sources) {
      (fieldMap[source] || []).forEach(f => fields.add(f));
    }
    return Array.from(fields);
  }

  // ─── Rule Retrieval ────────────────────────────────────────

  getRule(ruleId: string): DetectionRule | undefined {
    return this.rules.get(ruleId);
  }

  getAllRules(): DetectionRule[] {
    return Array.from(this.rules.values());
  }

  getRulesByTactic(tactic: string): DetectionRule[] {
    return this.getAllRules().filter(r => r.mitre_tactic === tactic);
  }

  getRulesByStatus(status: DetectionStatus): DetectionRule[] {
    return this.getAllRules().filter(r => r.status === status);
  }

  getRulesByLanguage(language: DetectionLanguage): DetectionRule[] {
    return this.getAllRules().filter(r => r.language === language);
  }

  getTestHistory(ruleId: string): TestResult[] {
    return this.testResults.get(ruleId) || [];
  }

  // ─── Batch Operations ──────────────────────────────────────

  generateRulesForTactic(tactic: string, author: string, language: DetectionLanguage = 'cql'): DetectionRule[] {
    const techniques = ATTACK_TECHNIQUES.filter(t => t.tactic === tactic);
    const rules: DetectionRule[] = [];

    for (const technique of techniques) {
      const rule = this.createRuleFromTechnique(technique.id, author, language);
      if (rule) rules.push(rule);
    }

    return rules;
  }

  // ─── Stats ─────────────────────────────────────────────────

  getStats(): EngineeringStats {
    const rules = this.getAllRules();
    const statusCounts: Record<string, number> = {};
    const languageCounts: Record<string, number> = {};
    const tacticCounts: Record<string, number> = {};

    for (const rule of rules) {
      statusCounts[rule.status] = (statusCounts[rule.status] || 0) + 1;
      languageCounts[rule.language] = (languageCounts[rule.language] || 0) + 1;
      if (rule.mitre_tactic) tacticCounts[rule.mitre_tactic] = (tacticCounts[rule.mitre_tactic] || 0) + 1;
    }

    const totalTests = rules.reduce((s, r) => s + r.test_cases.length, 0);
    const passingRules = rules.filter(r => r.last_test_result?.verdict === 'pass').length;

    return {
      total_rules: rules.length,
      by_status: statusCounts,
      by_language: languageCounts,
      by_tactic: tacticCounts,
      total_test_cases: totalTests,
      rules_with_passing_tests: passingRules,
      deployed_rules: rules.filter(r => r.status === 'deployed').length,
      avg_confidence: rules.length > 0 
        ? Math.round(rules.reduce((s, r) => s + r.confidence, 0) / rules.length) 
        : 0,
    };
  }
}

// ─── Types ──────────────────────────────────────────────────────

interface CreateRuleParams {
  name: string;
  description: string;
  language: DetectionLanguage;
  query: string;
  severity?: DetectionSeverity;
  confidence?: number;
  mitre_tactic?: string;
  mitre_technique?: string;
  mitre_sub_technique?: string;
  author: string;
  required_data_sources?: string[];
  required_fields?: string[];
  tags?: string[];
  platform?: string[];
}

interface QueryCondition {
  field: string;
  operator: 'equals' | 'not_equals' | 'greater_than' | 'less_than' | 'in' | 'regex';
  value: string;
}

export interface ValidationResult {
  valid: boolean;
  errors: string[];
  warnings: string[];
  info: string[];
}

export interface DeploymentValidation {
  ready: boolean;
  issues: string[];
  warnings: string[];
  checklist: {
    basic_validation: boolean;
    has_tests: boolean;
    tests_passing: boolean;
    has_mitre_mapping: boolean;
    has_data_sources: boolean;
    confidence_adequate: boolean;
  };
}

export interface EngineeringStats {
  total_rules: number;
  by_status: Record<string, number>;
  by_language: Record<string, number>;
  by_tactic: Record<string, number>;
  total_test_cases: number;
  rules_with_passing_tests: number;
  deployed_rules: number;
  avg_confidence: number;
}
