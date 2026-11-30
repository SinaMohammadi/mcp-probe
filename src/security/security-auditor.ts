import type { SecurityPolicyConfig, SecuritySeverity, TransportConfig } from '../types/config.js';
import type { ConnectionDiagnostics } from '../types/connection.js';
import type { DiscoveryResult } from '../types/discovery.js';
import type {
  ObservedRuntimeSample,
  SecurityAuditContext,
  SecurityAuditReport,
  SecurityClassification,
  SecurityDomain,
  SecurityFinding,
  SecurityRule,
} from '../types/security.js';
import { roundMetric } from '../utils/stats.js';
import {
  SEVERITY_ORDER,
  SecurityRuleRegistry,
  severityMeetsThreshold,
} from './rule-registry.js';
import { BUILTIN_SECURITY_RULES } from './rules/index.js';

export interface SecurityAuditorOptions {
  policy?: SecurityPolicyConfig;
  rules?: readonly SecurityRule[];
  includeBuiltinRules?: boolean;
}

export interface SecurityAuditInput {
  transport: TransportConfig;
  rawConfig?: Record<string, unknown>;
  diagnostics?: ConnectionDiagnostics;
  discovery?: DiscoveryResult;
  runtimeSamples?: ObservedRuntimeSample[];
  policyOverride?: SecurityPolicyConfig;
}

const DEFAULT_POLICY: Required<SecurityPolicyConfig> = {
  enabled: true,
  severityThreshold: 'medium',
  failOnSeverity: 'high',
  requireAuthForRemote: true,
  requireTlsForRemote: true,
  disabledRules: [],
  allowDangerousTools: [],
  inspectRuntimeData: true,
};

export class SecurityAuditor {
  private readonly registry: SecurityRuleRegistry;
  private readonly basePolicy: Required<SecurityPolicyConfig>;

  constructor(options: SecurityAuditorOptions = {}) {
    const initialRules = options.includeBuiltinRules === false ? [] : [...BUILTIN_SECURITY_RULES];
    if (options.rules) {
      initialRules.push(...options.rules);
    }
    this.registry = new SecurityRuleRegistry(initialRules);
    this.basePolicy = {
      ...DEFAULT_POLICY,
      ...options.policy,
      disabledRules: options.policy?.disabledRules ?? [],
      allowDangerousTools: options.policy?.allowDangerousTools ?? [],
    };
  }

  public registerRule(rule: SecurityRule): void {
    this.registry.register(rule);
  }

  public unregisterRule(ruleId: string): boolean {
    return this.registry.unregister(ruleId);
  }

  public listRules(): SecurityRule[] {
    return this.registry.list();
  }

  public audit(input: SecurityAuditInput): SecurityAuditReport {
    const start = performance.now();
    const policy: Required<SecurityPolicyConfig> = {
      ...this.basePolicy,
      ...input.policyOverride,
      disabledRules: input.policyOverride?.disabledRules ?? this.basePolicy.disabledRules,
      allowDangerousTools:
        input.policyOverride?.allowDangerousTools ?? this.basePolicy.allowDangerousTools,
    };

    const disabledSet = new Set(policy.disabledRules);
    const rulesExecuted: string[] = [];
    const rulesSkipped: string[] = [];
    const findings: SecurityFinding[] = [];

    if (!policy.enabled) {
      return this.buildReport(start, rulesExecuted, this.registry.list().map((r) => r.id), findings, policy);
    }

    const context: SecurityAuditContext = {
      transport: input.transport,
      rawConfig: input.rawConfig,
      diagnostics: input.diagnostics,
      discovery: input.discovery,
      runtimeSamples: policy.inspectRuntimeData ? input.runtimeSamples : undefined,
      policy,
    };

    for (const rule of this.registry.list()) {
      if (disabledSet.has(rule.id)) {
        rulesSkipped.push(rule.id);
        continue;
      }

      rulesExecuted.push(rule.id);
      const ruleFindings = rule.evaluate(context);
      findings.push(...ruleFindings);
    }

    // Sort highest severity first, then ruleId
    findings.sort((a, b) => {
      const diff = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
      if (diff !== 0) return diff;
      return a.ruleId.localeCompare(b.ruleId);
    });

    return this.buildReport(start, rulesExecuted, rulesSkipped, findings, policy);
  }

  public shouldFailBuild(
    report: SecurityAuditReport,
    failOnSeverity: SecuritySeverity = this.basePolicy.failOnSeverity,
  ): boolean {
    return report.findings.some((finding) => {
      // Informational findings never fail builds by default unless explicitly requested as 'info'
      if (finding.severity === 'info' && failOnSeverity !== 'info') {
        return false;
      }
      return severityMeetsThreshold(finding.severity, failOnSeverity);
    });
  }

  private buildReport(
    startMs: number,
    rulesExecuted: string[],
    rulesSkipped: string[],
    findings: SecurityFinding[],
    policy: Required<SecurityPolicyConfig>,
  ): SecurityAuditReport {
    const bySeverity: Record<SecuritySeverity, number> = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0,
    };

    const byClassification: Record<SecurityClassification, number> = {
      confirmed_vulnerability: 0,
      suspicious_pattern: 0,
      configuration_warning: 0,
      informational: 0,
    };

    const byDomain: Record<SecurityDomain, number> = {
      configuration: 0,
      tool: 0,
      transport: 0,
      execution: 0,
      data: 0,
      reliability: 0,
    };

    let highestSeverity: SecuritySeverity | null = null;
    for (const finding of findings) {
      bySeverity[finding.severity] += 1;
      byClassification[finding.classification] += 1;
      byDomain[finding.domain] += 1;

      if (
        highestSeverity === null ||
        SEVERITY_ORDER[finding.severity] > SEVERITY_ORDER[highestSeverity]
      ) {
        highestSeverity = finding.severity;
      }
    }

    const threshold = policy.severityThreshold;
    const exceedsThreshold = findings.some(
      (f) => f.severity !== 'info' && severityMeetsThreshold(f.severity, threshold),
    );

    return {
      auditedAt: new Date().toISOString(),
      durationMs: roundMetric(performance.now() - startMs),
      rulesExecuted,
      rulesSkipped,
      summary: {
        totalFindings: findings.length,
        bySeverity,
        byClassification,
        byDomain,
        highestSeverity,
        exceedsThreshold,
        threshold,
      },
      findings,
    };
  }
}
