import { MCPClient } from './client/mcp-client.js';
import { DiscoveryEngine } from './discovery/discovery-engine.js';
import { HealthChecker } from './health/health-checker.js';
import { PerformanceProfiler } from './performance/profiler.js';
import { generateRecommendations } from './reporting/recommendations.js';
import { ReportGenerator } from './reporting/report-generator.js';
import { sanitizeReport } from './reporting/sanitize.js';
import { SecurityAuditor } from './security/security-auditor.js';
import { MCPTestRunner } from './testing/test-runner.js';
import type {
  HealthCheckConfig,
  InspectionConfig,
  MCPProbeOptions,
  ReportFormat,
  SecurityPolicyConfig,
} from './types/config.js';
import type { ConnectionDiagnostics } from './types/connection.js';
import type { DiscoveryResult } from './types/discovery.js';
import type { HealthReport } from './types/health.js';
import type { BenchmarkOptions, PerformanceReport, ToolBenchmarkResult } from './types/performance.js';
import type { ProbeReport } from './types/report.js';
import type { ObservedRuntimeSample, SecurityAuditReport, SecurityRule } from './types/security.js';
import type { ToolTestSuite, ToolTestSuiteReport } from './types/testing.js';
import type { SchemaValidationReport } from './types/validation.js';
import { createLogger } from './utils/logger.js';
import { PACKAGE_VERSION } from './utils/version.js';
import { SchemaValidator } from './validation/schema-validator.js';

export interface InspectRunOptions {
  inspection?: InspectionConfig;
  security?: SecurityPolicyConfig;
  includeHealth?: boolean;
  testSuite?: ToolTestSuite;
  benchmarks?: BenchmarkOptions[];
  rawConfig?: Record<string, unknown>;
}

export class MCPProbe {
  public readonly client: MCPClient;
  public readonly discovery: DiscoveryEngine;
  public readonly validator: SchemaValidator;
  public readonly security: SecurityAuditor;
  public readonly tester: MCPTestRunner;
  public readonly profiler: PerformanceProfiler;
  public readonly healthChecker: HealthChecker;
  public readonly reporter: ReportGenerator;

  private readonly options: MCPProbeOptions;

  constructor(options: MCPProbeOptions) {
    this.options = options;
    const logger = createLogger({ verbose: options.verbose, quiet: options.quiet });

    this.client = new MCPClient({
      transport: options.transport,
      clientInfo: options.clientInfo,
      timeoutMs: options.timeoutMs,
      requestTimeoutMs: options.timeoutMs,
      logger,
    });

    this.discovery = new DiscoveryEngine(this.client);
    this.validator = new SchemaValidator();
    this.security = new SecurityAuditor({ policy: options.security });
    this.tester = new MCPTestRunner(this.client, {
      defaultTimeoutMs: options.timeoutMs,
    });
    this.profiler = new PerformanceProfiler(this.client, {
      defaultTimeoutMs: options.performance?.timeout ?? options.timeoutMs,
      allowRemoteBenchmark: options.performance?.allowRemoteBenchmark ?? false,
    });
    this.healthChecker = new HealthChecker(this.client);
    this.reporter = new ReportGenerator();
  }

  public registerSecurityRule(rule: SecurityRule): void {
    this.security.registerRule(rule);
  }

  public async connect(): Promise<ConnectionDiagnostics> {
    return this.client.connect();
  }

  public async close(): Promise<void> {
    await this.client.close();
  }

  public async discover(overrides?: InspectionConfig): Promise<DiscoveryResult> {
    if (!this.client.isConnected()) {
      await this.client.connect();
    }
    return this.discovery.discover({
      ...this.options.inspection,
      ...overrides,
      timeoutMs: this.options.timeoutMs,
    });
  }

  public async validate(): Promise<{
    discovery: DiscoveryResult;
    validation: SchemaValidationReport;
  }> {
    const discovery = await this.discover({
      discoverTools: true,
      discoverResources: false,
      discoverPrompts: false,
    });
    const validation = this.validator.validateDiscovery(discovery);
    return { discovery, validation };
  }

  public async auditSecurity(params?: {
    rawConfig?: Record<string, unknown>;
    policyOverride?: SecurityPolicyConfig;
    runtimeSamples?: ObservedRuntimeSample[];
    discovery?: DiscoveryResult;
  }): Promise<SecurityAuditReport> {
    if (!this.client.isConnected()) {
      await this.client.connect();
    }
    const discovery = params?.discovery ?? (await this.discover());
    return this.security.audit({
      transport: this.options.transport,
      rawConfig: params?.rawConfig,
      diagnostics: this.client.getDiagnostics(),
      discovery,
      runtimeSamples: params?.runtimeSamples,
      policyOverride: params?.policyOverride,
    });
  }

  public async runTests(suite: ToolTestSuite): Promise<ToolTestSuiteReport> {
    if (!this.client.isConnected()) {
      await this.client.connect();
    }
    return this.tester.runSuite(suite);
  }

  public async benchmark(options: BenchmarkOptions): Promise<ToolBenchmarkResult> {
    if (!this.client.isConnected()) {
      await this.client.connect();
    }
    return this.profiler.benchmarkTool(options);
  }

  public async checkHealth(config?: HealthCheckConfig): Promise<HealthReport> {
    return this.healthChecker.check({
      ...this.options.health,
      ...config,
    });
  }

  public async inspect(runOptions: InspectRunOptions = {}): Promise<ProbeReport> {
    if (!this.client.isConnected()) {
      await this.client.connect();
    }

    const discovery = await this.discover(runOptions.inspection);
    const shouldValidate =
      runOptions.inspection?.validateSchemas ?? this.options.inspection?.validateSchemas ?? true;
    const validation = shouldValidate ? this.validator.validateDiscovery(discovery) : undefined;

    let testing: ToolTestSuiteReport | undefined;
    if (runOptions.testSuite) {
      testing = await this.tester.runSuite(runOptions.testSuite, discovery.tools.items);
    }

    const toolBenchmarks: ToolBenchmarkResult[] = [];
    if (runOptions.benchmarks && runOptions.benchmarks.length > 0) {
      for (const bench of runOptions.benchmarks) {
        const result = await this.profiler.benchmarkTool(bench, discovery.tools.items);
        toolBenchmarks.push(result);
      }
    }

    const performanceReport: PerformanceReport | undefined =
      this.options.performance?.enabled !== false || toolBenchmarks.length > 0
        ? this.profiler.buildPerformanceReport({
            discoveryDurationMs: discovery.totalDurationMs,
            toolBenchmarks,
          })
        : undefined;

    const securityReport =
      this.options.security?.enabled !== false
        ? this.security.audit({
            transport: this.options.transport,
            rawConfig: runOptions.rawConfig,
            diagnostics: this.client.getDiagnostics(),
            discovery,
            runtimeSamples: this.tester.getObservedRuntimeSamples(),
            policyOverride: runOptions.security,
          })
        : undefined;

    const health = runOptions.includeHealth ? await this.checkHealth() : undefined;

    const baseReport: Omit<ProbeReport, 'recommendations'> = {
      schemaVersion: '1.0.0',
      toolVersion: PACKAGE_VERSION,
      generatedAt: new Date().toISOString(),
      target: this.client.getDiagnostics().target,
      transportType: this.options.transport.type,
      connection: this.client.getDiagnostics(),
      discovery,
      validation,
      security: securityReport,
      testing,
      performance: performanceReport,
      health,
    };

    return sanitizeReport({
      ...baseReport,
      recommendations: generateRecommendations(baseReport),
    });
  }

  public formatReport(report: ProbeReport, format: ReportFormat, color?: boolean): string {
    return this.reporter.render(report, { format, color });
  }
}
