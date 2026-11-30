import type { SecuritySeverity } from './config.js';
import type { ConnectionDiagnostics } from './connection.js';
import type { DiscoveryResult } from './discovery.js';
import type { TransportConfig, SecurityPolicyConfig } from './config.js';

export type SecurityConfidence = 'high' | 'medium' | 'low';

export type SecurityClassification =
  | 'confirmed_vulnerability'
  | 'suspicious_pattern'
  | 'configuration_warning'
  | 'informational';

export type SecurityDomain =
  | 'configuration'
  | 'tool'
  | 'transport'
  | 'execution'
  | 'data'
  | 'reliability';

export interface SecurityEvidence {
  source: string;
  location: string;
  snippet?: string;
  detail: string;
}

export interface SecurityFinding {
  id: string;
  ruleId: string;
  title: string;
  domain: SecurityDomain;
  severity: SecuritySeverity;
  confidence: SecurityConfidence;
  classification: SecurityClassification;
  description: string;
  evidence: SecurityEvidence[];
  remediation: string;
  falsePositiveNotes?: string;
  references?: string[];
  target?: string;
}

export interface ObservedRuntimeSample {
  toolName?: string;
  responseText?: string;
  errorMessage?: string;
  logOutput?: string;
}

export interface SecurityAuditContext {
  transport: TransportConfig;
  rawConfig?: Record<string, unknown>;
  diagnostics?: ConnectionDiagnostics;
  discovery?: DiscoveryResult;
  policy: Required<SecurityPolicyConfig>;
  runtimeSamples?: ObservedRuntimeSample[];
}

export interface SecurityRule {
  id: string;
  name: string;
  domain: SecurityDomain;
  description: string;
  defaultSeverity: SecuritySeverity;
  evaluate: (context: SecurityAuditContext) => SecurityFinding[];
}

export interface SecurityAuditSummary {
  totalFindings: number;
  bySeverity: Record<SecuritySeverity, number>;
  byClassification: Record<SecurityClassification, number>;
  byDomain: Record<SecurityDomain, number>;
  highestSeverity: SecuritySeverity | null;
  exceedsThreshold: boolean;
  threshold: SecuritySeverity;
}

export interface SecurityAuditReport {
  auditedAt: string;
  durationMs: number;
  rulesExecuted: string[];
  rulesSkipped: string[];
  summary: SecurityAuditSummary;
  findings: SecurityFinding[];
}
