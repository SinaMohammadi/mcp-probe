import type { TransportType } from './config.js';
import type { ConnectionDiagnostics } from './connection.js';
import type { DiscoveryResult } from './discovery.js';
import type { HealthReport } from './health.js';
import type { PerformanceReport } from './performance.js';
import type { SecurityAuditReport } from './security.js';
import type { ToolTestSuiteReport } from './testing.js';
import type { SchemaValidationReport } from './validation.js';

export interface Recommendation {
  id: string;
  priority: 'high' | 'medium' | 'low';
  category: 'protocol' | 'schema' | 'security' | 'performance' | 'reliability';
  title: string;
  description: string;
  action: string;
}

export interface ProbeReport {
  schemaVersion: '1.0.0';
  toolVersion: string;
  generatedAt: string;
  target: string;
  transportType: TransportType;
  connection?: ConnectionDiagnostics;
  discovery?: DiscoveryResult;
  validation?: SchemaValidationReport;
  security?: SecurityAuditReport;
  testing?: ToolTestSuiteReport;
  performance?: PerformanceReport;
  health?: HealthReport;
  recommendations: Recommendation[];
}
