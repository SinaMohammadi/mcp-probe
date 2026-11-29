import type { Transport } from '@modelcontextprotocol/sdk/shared/transport.js';

export type TransportType = 'stdio' | 'http' | 'in-memory';

export type SecuritySeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type ReportFormat = 'terminal' | 'json' | 'markdown' | 'html' | 'sarif';

export interface ConnectableMcpServer {
  connect: (transport: Transport) => Promise<void>;
  close?: () => Promise<void>;
}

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

export interface InMemoryTransportConfig {
  type: 'in-memory';
  /** Direct MCP Server or McpServer instance, or factory returning one (no network or subprocess needed). */
  server?: ConnectableMcpServer | (() => ConnectableMcpServer | Promise<ConnectableMcpServer>);
  /** Optional path to a local JS/TS module exporting a server instance or createServer factory. */
  modulePath?: string;
  /** Optional named export to load from modulePath (defaults to checking default, server, mcpServer, createServer). */
  exportName?: string;
  /** Optional display label for reports. */
  label?: string;
}

export type TransportConfig =
  | StdioTransportConfig
  | HttpTransportConfig
  | InMemoryTransportConfig;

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
  modulePath?: string;
  exportName?: string;
  label?: string;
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
