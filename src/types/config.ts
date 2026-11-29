export type TransportType = 'stdio' | 'http';

export type SecuritySeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type ReportFormat = 'terminal' | 'json' | 'markdown' | 'html' | 'sarif';

export interface StdioTransportConfig {
  type: 'stdio';
  command: string;
  args?: string[];
  env?: Record<string, string>;
  cwd?: string;
  startupTimeoutMs?: number;
  inheritEnv?: boolean;
  stderr?: 'pipe' | 'ignore' | 'inherit';
}

export interface HttpTransportConfig {
  type: 'http';
  url: string;
  headers?: Record<string, string>;
  timeoutMs?: number;
  allowLocalhost?: boolean;
  allowPrivateNetwork?: boolean;
  allowInsecureHttp?: boolean;
  maxRetries?: number;
  retryDelayMs?: number;
}

export type TransportConfig = StdioTransportConfig | HttpTransportConfig;

export interface ServerConfigInput {
  transport: TransportType;
  command?: string;
  args?: string[];
  env?: Record<string, string>;
  cwd?: string;
  startupTimeoutMs?: number;
  inheritEnv?: boolean;
  url?: string;
  headers?: Record<string, string>;
  allowLocalhost?: boolean;
  allowPrivateNetwork?: boolean;
  allowInsecureHttp?: boolean;
}

export interface InspectionConfig {
  discoverTools?: boolean;
  discoverResources?: boolean;
  discoverPrompts?: boolean;
  validateSchemas?: boolean;
  includeProtocolInfo?: boolean;
}

export interface SecurityPolicyConfig {
  enabled?: boolean;
  severityThreshold?: SecuritySeverity;
  failOnSeverity?: SecuritySeverity;
  requireAuthForRemote?: boolean;
  requireTlsForRemote?: boolean;
  disabledRules?: string[];
  allowDangerousTools?: string[];
  inspectRuntimeData?: boolean;
}

export interface PerformanceConfig {
  enabled?: boolean;
  timeout?: number;
  iterations?: number;
  warmupIterations?: number;
  concurrency?: number;
  allowRemoteBenchmark?: boolean;
}

export interface HealthCheckConfig {
  timeoutMs?: number;
  checkTools?: boolean;
  checkResources?: boolean;
  checkPrompts?: boolean;
  stabilityPings?: number;
  maxAcceptableLatencyMs?: number;
}

export interface MCPProbeConfig {
  server: ServerConfigInput;
  clientInfo?: {
    name?: string;
    version?: string;
  };
  timeout?: number;
  inspection?: InspectionConfig;
  security?: SecurityPolicyConfig;
  performance?: PerformanceConfig;
  health?: HealthCheckConfig;
}

export interface MCPProbeOptions {
  transport: TransportConfig;
  clientInfo?: {
    name: string;
    version: string;
  };
  timeoutMs?: number;
  inspection?: InspectionConfig;
  security?: SecurityPolicyConfig;
  performance?: PerformanceConfig;
  health?: HealthCheckConfig;
  verbose?: boolean;
  quiet?: boolean;
}
