# Programmatic API Reference

## `MCPProbe`

High-level facade orchestrating all engines.

```ts
import { MCPProbe } from 'mcp-probe';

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

All engines are exported both from `mcp-probe` and tree-shakeable subpaths:

- `mcp-probe/client` — `MCPClient`
- `mcp-probe/connection` — `ConnectionManager`, `createTransport`, `createStdioTransport`, `createHttpTransport`
- `mcp-probe/discovery` — `DiscoveryEngine`
- `mcp-probe/validation` — `SchemaValidator`, `validateJsonSchemaDefinition`, `validateValueAgainstJsonSchema`
- `mcp-probe/security` — `SecurityAuditor`, `SecurityRuleRegistry`, `BUILTIN_SECURITY_RULES`
- `mcp-probe/testing` — `MCPTestRunner`, `evaluateTestAssertions`, `isPotentiallyDestructiveTool`
- `mcp-probe/performance` — `PerformanceProfiler`
- `mcp-probe/health` — `HealthChecker`
- `mcp-probe/reporting` — `ReportGenerator`, `formatTerminalReport`, `formatJsonReport`, `formatMarkdownReport`, `formatHtmlReport`, `formatSarifReport`, `buildSarifLog`
- `mcp-probe/configuration` — `defineConfig`, `loadConfigFile`, `loadTestSuiteFile`, `validateProbeConfig`, `validateTestSuiteConfig`
