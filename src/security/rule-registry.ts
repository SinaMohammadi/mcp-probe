import type { SecuritySeverity } from '../types/config.js';
import type { SecurityRule } from '../types/security.js';

export const SEVERITY_ORDER: Record<SecuritySeverity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export const severityMeetsThreshold = (
  severity: SecuritySeverity,
  threshold: SecuritySeverity,
): boolean => SEVERITY_ORDER[severity] >= SEVERITY_ORDER[threshold];

export class SecurityRuleRegistry {
  private readonly rules = new Map<string, SecurityRule>();

  constructor(initialRules: readonly SecurityRule[] = []) {
    for (const rule of initialRules) {
      this.register(rule);
    }
  }

  public register(rule: SecurityRule): void {
    this.rules.set(rule.id, rule);
  }

  public unregister(ruleId: string): boolean {
    return this.rules.delete(ruleId);
  }

  public get(ruleId: string): SecurityRule | undefined {
    return this.rules.get(ruleId);
  }

  public list(): SecurityRule[] {
    return [...this.rules.values()];
  }
}
