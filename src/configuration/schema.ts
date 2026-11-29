import { z } from 'zod';
import type { MCPProbeConfig, TransportConfig } from '../types/config.js';
import type { ToolTestSuite } from '../types/testing.js';
import { ConfigurationError } from '../utils/errors.js';

export const SecuritySeveritySchema = z.enum(['critical', 'high', 'medium', 'low', 'info']);

export const ServerConfigSchema = z
  .object({
    transport: z.enum(['stdio', 'http', 'in-memory']),
    command: z.string().min(1).optional(),
    args: z.array(z.string()).optional(),
    env: z.record(z.string(), z.string()).optional(),
    cwd: z.string().min(1).optional(),
    startupTimeoutMs: z.number().int().positive().max(300_000).optional(),
    inheritEnv: z.boolean().optional(),
    url: z.url().optional(),
    headers: z.record(z.string(), z.string()).optional(),
    allowLocalhost: z.boolean().optional(),
    allowPrivateNetwork: z.boolean().optional(),
    allowInsecureHttp: z.boolean().optional(),
    modulePath: z.string().min(1).optional(),
    exportName: z.string().min(1).optional(),
    label: z.string().min(1).optional(),
  })
  .superRefine((data, ctx) => {
    if (data.transport === 'stdio' && !data.command) {
      ctx.addIssue({
        code: 'custom',
        path: ['command'],
        message: 'STDIO transport requires a "command" executable.',
      });
    }
    if (data.transport === 'http' && !data.url) {
      ctx.addIssue({
        code: 'custom',
        path: ['url'],
        message: 'HTTP transport requires a "url" endpoint.',
      });
    }
    if (data.transport === 'in-memory' && !data.modulePath) {
      ctx.addIssue({
        code: 'custom',
        path: ['modulePath'],
        message: 'In-memory config transport requires a "modulePath" to load locally.',
      });
    }
  });

export const McpClientServerEntrySchema = z
  .object({
    command: z.string().min(1).optional(),
    args: z.array(z.string()).optional(),
    env: z.record(z.string(), z.string()).optional(),
    cwd: z.string().min(1).optional(),
    url: z.url().optional(),
    headers: z.record(z.string(), z.string()).optional(),
  })
  .superRefine((data, ctx) => {
    if (!data.command && !data.url) {
      ctx.addIssue({
        code: 'custom',
        path: ['command'],
        message: 'Each mcpServers entry must define either "command" (stdio) or "url" (http).',
      });
    }
  });

export const McpClientConfigSchema = z.object({
  mcpServers: z.record(z.string(), McpClientServerEntrySchema),
});

export type McpClientServerEntry = z.infer<typeof McpClientServerEntrySchema>;
export type McpClientConfig = z.infer<typeof McpClientConfigSchema>;

export const InspectionConfigSchema = z
  .object({
    discoverTools: z.boolean().optional(),
    discoverResources: z.boolean().optional(),
    discoverPrompts: z.boolean().optional(),
    validateSchemas: z.boolean().optional(),
    includeProtocolInfo: z.boolean().optional(),
  })
  .strict();

export const SecurityPolicyConfigSchema = z
  .object({
    enabled: z.boolean().optional(),
    severityThreshold: SecuritySeveritySchema.optional(),
    failOnSeverity: SecuritySeveritySchema.optional(),
    requireAuthForRemote: z.boolean().optional(),
    requireTlsForRemote: z.boolean().optional(),
    disabledRules: z.array(z.string()).optional(),
    allowDangerousTools: z.array(z.string()).optional(),
    inspectRuntimeData: z.boolean().optional(),
  })
  .strict();

export const PerformanceConfigSchema = z
  .object({
    enabled: z.boolean().optional(),
    timeout: z.number().int().positive().max(600_000).optional(),
    iterations: z.number().int().positive().max(100_000).optional(),
    warmupIterations: z.number().int().nonnegative().max(1_000).optional(),
    concurrency: z.number().int().positive().max(128).optional(),
    allowRemoteBenchmark: z.boolean().optional(),
  })
  .strict();

export const HealthCheckConfigSchema = z
  .object({
    timeoutMs: z.number().int().positive().max(120_000).optional(),
    checkTools: z.boolean().optional(),
    checkResources: z.boolean().optional(),
    checkPrompts: z.boolean().optional(),
    stabilityPings: z.number().int().nonnegative().max(20).optional(),
    maxAcceptableLatencyMs: z.number().positive().max(120_000).optional(),
  })
  .strict();

export const MCPProbeConfigSchema = z.object({
  server: ServerConfigSchema,
  clientInfo: z
    .object({
      name: z.string().min(1).optional(),
      version: z.string().min(1).optional(),
    })
    .optional(),
  timeout: z.number().int().positive().max(600_000).optional(),
  inspection: InspectionConfigSchema.optional(),
  security: SecurityPolicyConfigSchema.optional(),
  performance: PerformanceConfigSchema.optional(),
  health: HealthCheckConfigSchema.optional(),
});

export const ToolTestExpectationSchema = z
  .object({
    success: z.boolean().optional(),
    isError: z.boolean().optional(),
    containsText: z.union([z.string(), z.array(z.string())]).optional(),
    notContainsText: z.union([z.string(), z.array(z.string())]).optional(),
    matchesRegex: z.string().optional(),
    equalsJson: z.unknown().optional(),
    structuredContentMatches: z.record(z.string(), z.unknown()).optional(),
    maxDurationMs: z.number().positive().optional(),
    errorContains: z.string().optional(),
    validateOutputSchema: z.boolean().optional(),
  })
  .strict();

export const ToolTestCaseSchema = z.object({
  id: z.string().min(1).optional(),
  name: z.string().min(1).optional(),
  description: z.string().optional(),
  tool: z.string().min(1),
  input: z.record(z.string(), z.unknown()).optional(),
  expect: ToolTestExpectationSchema.optional(),
  timeoutMs: z.number().int().positive().max(600_000).optional(),
  repeat: z.number().int().positive().max(1_000).optional(),
  allowDestructive: z.boolean().optional(),
  skip: z.boolean().optional(),
  tags: z.array(z.string()).optional(),
  baselineDurationMs: z.number().positive().optional(),
  maxRegressionFactor: z.number().min(1).max(100).optional(),
});

export const ToolTestSuiteSchema = z.object({
  name: z.string().optional(),
  description: z.string().optional(),
  safeMode: z.boolean().optional(),
  defaultTimeoutMs: z.number().int().positive().max(600_000).optional(),
  stopOnFailure: z.boolean().optional(),
  server: ServerConfigSchema.optional(),
  tests: z.array(ToolTestCaseSchema).min(1, 'Test configuration must define at least one test case.'),
});

export const validateProbeConfig = (input: unknown): MCPProbeConfig => {
  const parsed = MCPProbeConfigSchema.safeParse(input);
  if (!parsed.success) {
    const formatted = parsed.error.issues
      .map((issue) => `${issue.path.join('.') || '<root>'}: ${issue.message}`)
      .join('; ');
    throw new ConfigurationError(`Invalid mcp-probe configuration: ${formatted}`, {
      issues: parsed.error.issues,
    });
  }
  return parsed.data;
};

export const validateTestSuiteConfig = (
  input: unknown,
): ToolTestSuite & { server?: MCPProbeConfig['server'] } => {
  const parsed = ToolTestSuiteSchema.safeParse(input);
  if (!parsed.success) {
    const formatted = parsed.error.issues
      .map((issue) => `${issue.path.join('.') || '<root>'}: ${issue.message}`)
      .join('; ');
    throw new ConfigurationError(`Invalid MCP test suite configuration: ${formatted}`, {
      issues: parsed.error.issues,
    });
  }
  return parsed.data;
};

export const validateMcpClientConfig = (input: unknown): McpClientConfig => {
  const parsed = McpClientConfigSchema.safeParse(input);
  if (!parsed.success) {
    const formatted = parsed.error.issues
      .map((issue) => `${issue.path.join('.') || '<root>'}: ${issue.message}`)
      .join('; ');
    throw new ConfigurationError(`Invalid MCP client config (mcpServers): ${formatted}`, {
      issues: parsed.error.issues,
    });
  }
  return parsed.data;
};

export const serverConfigToTransport = (
  server: MCPProbeConfig['server'],
  defaultTimeoutMs?: number,
): TransportConfig => {
  if (server.transport === 'stdio') {
    if (!server.command) {
      throw new ConfigurationError('STDIO transport requires a "command" field.');
    }
    return {
      type: 'stdio',
      command: server.command,
      args: server.args ?? [],
      env: server.env,
      cwd: server.cwd,
      startupTimeoutMs: server.startupTimeoutMs ?? defaultTimeoutMs ?? 15_000,
      inheritEnv: server.inheritEnv ?? false,
      stderr: 'pipe',
    };
  }

  if (server.transport === 'in-memory') {
    if (!server.modulePath) {
      throw new ConfigurationError('In-memory transport requires a "modulePath" field.');
    }
    return {
      type: 'in-memory',
      modulePath: server.modulePath,
      exportName: server.exportName,
      label: server.label,
    };
  }

  if (!server.url) {
    throw new ConfigurationError('HTTP transport requires a "url" field.');
  }

  return {
    type: 'http',
    url: server.url,
    headers: server.headers,
    timeoutMs: defaultTimeoutMs ?? 15_000,
    allowLocalhost: server.allowLocalhost ?? true,
    allowPrivateNetwork: server.allowPrivateNetwork ?? false,
    allowInsecureHttp: server.allowInsecureHttp ?? true,
  };
};

export const mcpClientEntryToTransport = (
  entry: McpClientServerEntry,
  defaultTimeoutMs?: number,
): TransportConfig => {
  if (entry.command) {
    return {
      type: 'stdio',
      command: entry.command,
      args: entry.args ?? [],
      env: entry.env,
      cwd: entry.cwd,
      startupTimeoutMs: defaultTimeoutMs ?? 15_000,
      inheritEnv: false,
      stderr: 'pipe',
    };
  }

  if (!entry.url) {
    throw new ConfigurationError('MCP client server entry requires either "command" or "url".');
  }

  return {
    type: 'http',
    url: entry.url,
    headers: entry.headers,
    timeoutMs: defaultTimeoutMs ?? 15_000,
    allowLocalhost: true,
    allowPrivateNetwork: false,
    allowInsecureHttp: true,
  };
};
