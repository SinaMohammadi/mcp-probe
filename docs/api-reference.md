# Programmatic API Reference

Install the package:

```bash
npm i @sinamoohammadi/mcp-probe
```

## `MCPProbe`

High-level facade orchestrating all engines.

```ts
import { MCPProbe } from '@sinamoohammadi/mcp-probe';

const probe = new MCPProbe({
  transport: {
    type: 'stdio',
    command: 'node',
    args: ['server.js'],
  },
  timeoutMs: 15_000,
  security: {
    enabled: true,
    severityThreshold: 'medium',
    failOnSeverity: 'high',
  },
});

const report = await probe.inspect({ includeHealth: true });
await probe.close();
```

### In-Memory (Serverless) Local Inspection

```ts
import { MCPProbe } from '@sinamoohammadi/mcp-probe';
import { server } from './my-mcp-server.js';

const probe = new MCPProbe({
  transport: {
    type: 'in-memory',
    server,
  },
});

const report = await probe.inspect({ includeHealth: true });
await probe.close();
```

### Methods

- `probe.connect(): Promise<ConnectionDiagnostics>`
- `probe.discover(overrides?: InspectionConfig): Promise<DiscoveryResult>`
- `probe.validate(): Promise<{ discovery: DiscoveryResult; validation: SchemaValidationReport }>`
- `probe.auditSecurity(params?): Promise<SecurityAuditReport>`
- `probe.runTests(suite: ToolTestSuite): Promise<ToolTestSuiteReport>`
- `probe.benchmark(options: BenchmarkOptions): Promise<ToolBenchmarkResult>`
- `probe.checkHealth(config?: HealthCheckConfig): Promise<HealthReport>`
- `probe.inspect(options?: InspectRunOptions): Promise<ProbeReport>`
- `probe.registerSecurityRule(rule: SecurityRule): void`
- `probe.formatReport(report: ProbeReport, format: ReportFormat, color?: boolean): string`
- `probe.close(): Promise<void>`

## Individual Modules & Subpath Exports

All engines are exported both from `@sinamoohammadi/mcp-probe` and tree-shakeable subpaths:

- `@sinamoohammadi/mcp-probe/client` — `MCPClient`
- `@sinamoohammadi/mcp-probe/connection` — `ConnectionManager`, `createTransport`, `createStdioTransport`, `createHttpTransport`, `createInMemoryTransport`
- `@sinamoohammadi/mcp-probe/discovery` — `DiscoveryEngine`
- `@sinamoohammadi/mcp-probe/validation` — `SchemaValidator`, `validateJsonSchemaDefinition`, `validateValueAgainstJsonSchema`
- `@sinamoohammadi/mcp-probe/security` — `SecurityAuditor`, `SecurityRuleRegistry`, `BUILTIN_SECURITY_RULES`
- `@sinamoohammadi/mcp-probe/testing` — `MCPTestRunner`, `evaluateTestAssertions`, `isPotentiallyDestructiveTool`
- `@sinamoohammadi/mcp-probe/performance` — `PerformanceProfiler`
- `@sinamoohammadi/mcp-probe/health` — `HealthChecker`
- `@sinamoohammadi/mcp-probe/project` — `LocalProjectScanner`, `scaffoldProjectConfig`
- `@sinamoohammadi/mcp-probe/reporting` — `ReportGenerator`, `sanitizeReport`, `formatTerminalReport`, `formatJsonReport`, `formatMarkdownReport`, `formatHtmlReport`, `formatSarifReport`, `buildSarifLog`
- `@sinamoohammadi/mcp-probe/configuration` — `defineConfig`, `loadConfigFile`, `loadMcpClientConfigFile`, `loadTestSuiteFile`, `validateProbeConfig`, `validateTestSuiteConfig`
