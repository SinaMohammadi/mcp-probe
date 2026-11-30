import { Command } from 'commander';
import { loadTestSuiteFile } from '../configuration/loader.js';
import { MCPProbe } from '../probe.js';
import { LocalProjectScanner, scaffoldProjectConfig } from '../project/project-scanner.js';
import { generateRecommendations } from '../reporting/recommendations.js';
import { ReportGenerator } from '../reporting/report-generator.js';
import { SecurityAuditor } from '../security/security-auditor.js';
import type { ProbeReport } from '../types/report.js';
import {
  ConfigurationError,
  MCPProbeError,
  SecurityPolicyError,
  getErrorMessage,
} from '../utils/errors.js';
import { redactDeep, redactTextSecrets } from '../utils/redact.js';
import { PACKAGE_NAME, PACKAGE_VERSION } from '../utils/version.js';
import {
  EXIT_CODES,
  type GlobalCliOptions,
  parseJsonObjectOption,
  parsePositiveIntOption,
  parseSeverityOption,
  resolveTargetContext,
} from './options.js';
import { ProgressSpinner, writeStderr, writeStdout } from './output.js';

const collectValues = (value: string, previous: string[] = []): string[] => [...previous, value];

const emitReport = async (
  report: ProbeReport,
  options: GlobalCliOptions,
  color: boolean,
  format: 'terminal' | 'json' | 'markdown' | 'html' | 'sarif',
): Promise<void> => {
  const generator = new ReportGenerator();
  if (options.output) {
    const writtenPath = await generator.writeToFile(report, options.output, {
      format,
      color: false,
    });
    if (!options.quiet) {
      writeStderr(`Report written to ${writtenPath}`);
    }
    return;
  }

  const rendered = generator.render(report, { format, color });
  writeStdout(rendered);
};

const handleCliError = (error: unknown, verbose = false): number => {
  const message = redactTextSecrets(getErrorMessage(error));
  writeStderr(`Error: ${message}`);
  if (verbose) {
    if (error instanceof MCPProbeError) {
      writeStderr(`Code: ${error.code}`);
    }
    if (error instanceof Error && error.cause !== undefined) {
      writeStderr(`Cause: ${redactTextSecrets(getErrorMessage(error.cause))}`);
    }
  }
  if (error instanceof ConfigurationError || error instanceof SecurityPolicyError) {
    return EXIT_CODES.CONFIG_OR_POLICY_ERROR;
  }
  return EXIT_CODES.RUNTIME_ERROR;
};

const addCommonServerOptions = (cmd: Command): Command =>
  cmd
    .option('-c, --config <path>', 'Path to mcp-probe configuration file (.json, .js, .ts)')
    .option('--mcp-config <path>', 'Path to standard MCP client config (.cursor/mcp.json, claude_desktop_config.json)')
    .option('--server <name>', 'Server name inside --mcp-config mcpServers map')
    .option('-f, --format <format>', 'Output format (terminal, json, markdown, html, sarif)', 'terminal')
    .option('-o, --output <path>', 'Write report to file path')
    .option('-v, --verbose', 'Enable verbose diagnostic logging')
    .option('-q, --quiet', 'Suppress progress indicators and non-essential stderr logs')
    .option('--timeout <ms>', 'Request and startup timeout in milliseconds')
    .option('--json', 'Shorthand for --format json')
    .option('--no-color', 'Disable ANSI terminal colors')
    .option('--transport <type>', 'MCP transport type (stdio | http | in-memory)')
    .option('--command <executable>', 'Executable for STDIO transport')
    .option('--args <arg...>', 'Arguments for STDIO transport')
    .option('--cwd <directory>', 'Working directory for STDIO transport')
    .option('--env <KEY=VALUE>', 'Environment variable for STDIO transport (repeatable)', collectValues, [])
    .option('--inherit-env', 'Inherit full parent process environment for STDIO server')
    .option('--url <endpoint>', 'Endpoint URL for Streamable HTTP transport')
    .option('--header <KEY:VALUE>', 'HTTP header for Streamable HTTP transport (repeatable)', collectValues, [])
    .option('--allow-private-network', 'Allow HTTP connections to private/internal RFC1918 addresses')
    .option('--module <path>', 'Local JS/TS MCP server module path for serverless in-memory inspection')
    .option('--export <name>', 'Named export in --module (defaults to default/server/mcpServer/createServer)');

export const createCliProgram = (): Command => {
  const program = new Command();

  program
    .name(PACKAGE_NAME)
    .description(
      'Diagnostic, testing, security auditing, and performance profiling toolkit for Model Context Protocol (MCP) servers',
    )
    .version(PACKAGE_VERSION, '-V, --version', 'Display mcp-probe version');

  // 1. inspect
  addCommonServerOptions(
    program
      .command('inspect [configPath]')
      .description('Run a comprehensive inspection (connection, discovery, schema validation, security, performance)')
      .option('--health', 'Include health checks in the inspection report')
      .option('--tests <path>', 'Include tool test suite from JSON/JS/TS file')
      .option('--fail-on <severity>', 'Exit non-zero if security findings reach this severity (critical|high|medium|low|info)'),
  ).action(async (configPath: string | undefined, options: GlobalCliOptions & { health?: boolean; tests?: string; failOn?: string }) => {
    const spinner = new ProgressSpinner(!options.quiet && !options.json);
    let probe: MCPProbe | undefined;
    try {
      const ctx = await resolveTargetContext(configPath, options);
      const testSuite = options.tests ? (await loadTestSuiteFile(options.tests)).suite : undefined;

      spinner.start(`Inspecting MCP server (${ctx.transport.type})...`);
      probe = new MCPProbe({
        transport: ctx.transport,
        timeoutMs: ctx.timeoutMs,
        inspection: ctx.config?.inspection,
        security: ctx.config?.security,
        performance: ctx.config?.performance,
        health: ctx.config?.health,
        verbose: options.verbose,
        quiet: options.quiet,
      });

      const report = await probe.inspect({
        rawConfig: ctx.rawConfig,
        includeHealth: Boolean(options.health),
        testSuite,
      });
      spinner.stop();

      await emitReport(report, options, ctx.color, ctx.format);

      const failSeverity = options.failOn
        ? parseSeverityOption(options.failOn, 'high')
        : ctx.config?.security?.failOnSeverity;

      if (failSeverity && report.security && probe.security.shouldFailBuild(report.security, failSeverity)) {
        process.exitCode = EXIT_CODES.SECURITY_THRESHOLD_EXCEEDED;
      } else if (report.testing && !report.testing.success) {
        process.exitCode = EXIT_CODES.CHECK_FAILED;
      }
    } catch (error) {
      spinner.stop();
      process.exitCode = handleCliError(error, options.verbose);
    } finally {
      await probe?.close();
    }
  });

  // 2. discover
  addCommonServerOptions(
    program
      .command('discover [configPath]')
      .description('Discover MCP protocol capabilities, tools, resources, templates, and prompts'),
  ).action(async (configPath: string | undefined, options: GlobalCliOptions) => {
    const spinner = new ProgressSpinner(!options.quiet && !options.json);
    let probe: MCPProbe | undefined;
    try {
      const ctx = await resolveTargetContext(configPath, options);
      spinner.start('Discovering MCP server capabilities...');
      probe = new MCPProbe({
        transport: ctx.transport,
        timeoutMs: ctx.timeoutMs,
        inspection: ctx.config?.inspection,
        verbose: options.verbose,
        quiet: options.quiet,
      });

      const discovery = await probe.discover();
      spinner.stop();

      const base: Omit<ProbeReport, 'recommendations'> = {
        schemaVersion: '1.0.0',
        toolVersion: PACKAGE_VERSION,
        generatedAt: new Date().toISOString(),
        target: probe.client.getDiagnostics().target,
        transportType: ctx.transport.type,
        connection: probe.client.getDiagnostics(),
        discovery,
      };
      const report: ProbeReport = { ...base, recommendations: generateRecommendations(base) };
      await emitReport(report, options, ctx.color, ctx.format);
    } catch (error) {
      spinner.stop();
      process.exitCode = handleCliError(error, options.verbose);
    } finally {
      await probe?.close();
    }
  });

  // 3. validate
  addCommonServerOptions(
    program
      .command('validate [configPath]')
      .description('Validate discovered MCP tool JSON Schemas and optional candidate tool input')
      .option('--tool <name>', 'Validate a candidate input payload against a specific tool schema')
      .option('--input <json>', 'JSON object payload to validate against --tool'),
  ).action(async (configPath: string | undefined, options: GlobalCliOptions & { tool?: string; input?: string }) => {
    const spinner = new ProgressSpinner(!options.quiet && !options.json);
    let probe: MCPProbe | undefined;
    try {
      const ctx = await resolveTargetContext(configPath, options);
      spinner.start('Validating MCP tool schemas...');
      probe = new MCPProbe({
        transport: ctx.transport,
        timeoutMs: ctx.timeoutMs,
        verbose: options.verbose,
        quiet: options.quiet,
      });

      const { discovery, validation } = await probe.validate();
      spinner.stop();

      if (options.tool) {
        const targetTool = discovery.tools.items.find((t) => t.name === options.tool);
        if (!targetTool) {
          throw new ConfigurationError(`Tool "${options.tool}" was not discovered on this server.`);
        }
        const payload = parseJsonObjectOption(options.input, '--input');
        const inputValidation = probe.validator.validateToolInput(targetTool, payload);
        if (ctx.format === 'json') {
          writeStdout(JSON.stringify(inputValidation, null, 2));
        } else {
          writeStdout(
            inputValidation.valid
              ? `✓ Input payload is valid for tool "${targetTool.name}".`
              : `✗ Input payload failed validation for tool "${targetTool.name}":\n${inputValidation.issues.map((i) => `  - ${i.path}: ${i.message}`).join('\n')}`,
          );
        }
        if (!inputValidation.valid) {
          process.exitCode = EXIT_CODES.CHECK_FAILED;
        }
        return;
      }

      const base: Omit<ProbeReport, 'recommendations'> = {
        schemaVersion: '1.0.0',
        toolVersion: PACKAGE_VERSION,
        generatedAt: new Date().toISOString(),
        target: probe.client.getDiagnostics().target,
        transportType: ctx.transport.type,
        discovery,
        validation,
      };
      const report: ProbeReport = { ...base, recommendations: generateRecommendations(base) };
      await emitReport(report, options, ctx.color, ctx.format);

      if (!validation.valid) {
        process.exitCode = EXIT_CODES.CHECK_FAILED;
      }
    } catch (error) {
      spinner.stop();
      process.exitCode = handleCliError(error, options.verbose);
    } finally {
      await probe?.close();
    }
  });

  // 4. security
  addCommonServerOptions(
    program
      .command('security [configPath]')
      .description('Run a rule-based security audit against an MCP server and configuration')
      .option('--severity-threshold <level>', 'Reporting threshold (critical|high|medium|low|info)')
      .option('--fail-on <level>', 'Fail exit code when findings reach severity (critical|high|medium|low|info)'),
  ).action(
    async (
      configPath: string | undefined,
      options: GlobalCliOptions & { severityThreshold?: string; failOn?: string },
    ) => {
      const spinner = new ProgressSpinner(!options.quiet && !options.json);
      let probe: MCPProbe | undefined;
      try {
        const ctx = await resolveTargetContext(configPath, options);
        const severityThreshold = parseSeverityOption(
          options.severityThreshold,
          ctx.config?.security?.severityThreshold ?? 'medium',
        );
        const failOnSeverity = parseSeverityOption(
          options.failOn,
          ctx.config?.security?.failOnSeverity ?? 'high',
        );

        spinner.start('Running MCP security audit...');
        probe = new MCPProbe({
          transport: ctx.transport,
          timeoutMs: ctx.timeoutMs,
          security: {
            ...ctx.config?.security,
            severityThreshold,
            failOnSeverity,
          },
          verbose: options.verbose,
          quiet: options.quiet,
        });

        const discovery = await probe.discover();
        const security = await probe.auditSecurity({
          rawConfig: ctx.rawConfig,
          discovery,
        });
        spinner.stop();

        const base: Omit<ProbeReport, 'recommendations'> = {
          schemaVersion: '1.0.0',
          toolVersion: PACKAGE_VERSION,
          generatedAt: new Date().toISOString(),
          target: probe.client.getDiagnostics().target,
          transportType: ctx.transport.type,
          connection: probe.client.getDiagnostics(),
          discovery,
          security,
        };
        const report: ProbeReport = { ...base, recommendations: generateRecommendations(base) };
        await emitReport(report, options, ctx.color, ctx.format);

        if (probe.security.shouldFailBuild(security, failOnSeverity)) {
          process.exitCode = EXIT_CODES.SECURITY_THRESHOLD_EXCEEDED;
        }
      } catch (error) {
        spinner.stop();
        process.exitCode = handleCliError(error, options.verbose);
      } finally {
        await probe?.close();
      }
    },
  );

  // 5. test
  addCommonServerOptions(
    program
      .command('test [testConfigPath]')
      .description('Execute an explicit MCP tool test suite')
      .option('--tests <path>', 'Path to MCP tool test suite file (.json, .js, .ts)')
      .option('--no-safe-mode', 'Disable destructive-tool safe mode guard (use with caution)'),
  ).action(
    async (
      testConfigPath: string | undefined,
      options: GlobalCliOptions & { tests?: string; safeMode?: boolean },
    ) => {
      const spinner = new ProgressSpinner(!options.quiet && !options.json);
      let probe: MCPProbe | undefined;
      try {
        const suitePath = options.tests ?? testConfigPath ?? options.config;
        if (!suitePath) {
          throw new ConfigurationError(
            'Missing test suite path. Pass mcp-probe test <tests.json> or --tests <path>.',
          );
        }

        const loadedSuite = await loadTestSuiteFile(suitePath);
        const serverConfigPath = options.tests ? options.config : undefined;
        const ctx = await resolveTargetContext(
          serverConfigPath,
          { ...options, config: serverConfigPath },
          loadedSuite.server,
        );

        spinner.start(`Running ${loadedSuite.suite.tests.length} MCP tool test(s)...`);
        probe = new MCPProbe({
          transport: ctx.transport,
          timeoutMs: ctx.timeoutMs,
          verbose: options.verbose,
          quiet: options.quiet,
        });

        const testing = await probe.runTests({
          ...loadedSuite.suite,
          safeMode: options.safeMode === false ? false : (loadedSuite.suite.safeMode ?? true),
        });
        spinner.stop();

        const base: Omit<ProbeReport, 'recommendations'> = {
          schemaVersion: '1.0.0',
          toolVersion: PACKAGE_VERSION,
          generatedAt: new Date().toISOString(),
          target: probe.client.getDiagnostics().target,
          transportType: ctx.transport.type,
          connection: probe.client.getDiagnostics(),
          testing,
        };
        const report: ProbeReport = { ...base, recommendations: generateRecommendations(base) };
        await emitReport(report, options, ctx.color, ctx.format);

        if (!testing.success) {
          process.exitCode = EXIT_CODES.CHECK_FAILED;
        }
      } catch (error) {
        spinner.stop();
        process.exitCode = handleCliError(error, options.verbose);
      } finally {
        await probe?.close();
      }
    },
  );

  // 6. benchmark
  addCommonServerOptions(
    program
      .command('benchmark [configPath]')
      .description('Benchmark an MCP tool and calculate latency percentiles (avg, median, P95, P99)')
      .requiredOption('--tool <name>', 'Name of the MCP tool to benchmark')
      .option('--input <json>', 'JSON object input arguments for the tool', '{}')
      .option('--iterations <count>', 'Number of measured iterations', '20')
      .option('--warmup <count>', 'Number of warmup iterations', '0')
      .option('--concurrency <count>', 'Concurrent in-flight requests (default: 1)', '1')
      .option('--allow-remote', 'Explicitly authorize benchmarking a non-localhost remote MCP server')
      .option('--allow-destructive', 'Explicitly authorize benchmarking a potentially destructive tool'),
  ).action(
    async (
      configPath: string | undefined,
      options: GlobalCliOptions & {
        tool: string;
        input?: string;
        iterations?: string;
        warmup?: string;
        concurrency?: string;
        allowRemote?: boolean;
        allowDestructive?: boolean;
      },
    ) => {
      const spinner = new ProgressSpinner(!options.quiet && !options.json);
      let probe: MCPProbe | undefined;
      try {
        const ctx = await resolveTargetContext(configPath, options);
        const input = parseJsonObjectOption(options.input, '--input');
        const iterations = parsePositiveIntOption(
          options.iterations,
          '--iterations',
          ctx.config?.performance?.iterations ?? 20,
        );
        const warmupIterations = options.warmup
          ? Math.max(0, Number.parseInt(options.warmup, 10) || 0)
          : (ctx.config?.performance?.warmupIterations ?? 0);
        const concurrency = parsePositiveIntOption(
          options.concurrency,
          '--concurrency',
          ctx.config?.performance?.concurrency ?? 1,
        );

        spinner.start(`Benchmarking tool "${options.tool}" (${iterations} iterations)...`);
        probe = new MCPProbe({
          transport: ctx.transport,
          timeoutMs: ctx.timeoutMs,
          performance: ctx.config?.performance,
          verbose: options.verbose,
          quiet: options.quiet,
        });

        const discovery = await probe.discover({
          discoverTools: true,
          discoverResources: false,
          discoverPrompts: false,
        });

        const benchResult = await probe.profiler.benchmarkTool(
          {
            tool: options.tool,
            input,
            iterations,
            warmupIterations,
            concurrency,
            timeoutMs: ctx.timeoutMs,
            allowRemoteBenchmark:
              Boolean(options.allowRemote) || Boolean(ctx.config?.performance?.allowRemoteBenchmark),
            allowDestructive: Boolean(options.allowDestructive),
          },
          discovery.tools.items,
        );
        spinner.stop();

        const performanceReport = probe.profiler.buildPerformanceReport({
          discoveryDurationMs: discovery.totalDurationMs,
          toolBenchmarks: [benchResult],
        });

        const base: Omit<ProbeReport, 'recommendations'> = {
          schemaVersion: '1.0.0',
          toolVersion: PACKAGE_VERSION,
          generatedAt: new Date().toISOString(),
          target: probe.client.getDiagnostics().target,
          transportType: ctx.transport.type,
          connection: probe.client.getDiagnostics(),
          performance: performanceReport,
        };
        const report: ProbeReport = { ...base, recommendations: generateRecommendations(base) };
        await emitReport(report, options, ctx.color, ctx.format);

        if (benchResult.successful === 0 && benchResult.failed > 0) {
          process.exitCode = EXIT_CODES.CHECK_FAILED;
        }
      } catch (error) {
        spinner.stop();
        process.exitCode = handleCliError(error, options.verbose);
      } finally {
        await probe?.close();
      }
    },
  );

  // 7. health
  addCommonServerOptions(
    program
      .command('health [configPath]')
      .description('Run availability, protocol, discovery, latency, and stability health checks')
      .option('--pings <count>', 'Number of stability ping checks', '2')
      .option('--max-latency <ms>', 'Maximum acceptable latency before degraded status', '3000'),
  ).action(
    async (
      configPath: string | undefined,
      options: GlobalCliOptions & { pings?: string; maxLatency?: string },
    ) => {
      const spinner = new ProgressSpinner(!options.quiet && !options.json);
      let probe: MCPProbe | undefined;
      try {
        const ctx = await resolveTargetContext(configPath, options);
        const stabilityPings = options.pings
          ? Math.max(0, Number.parseInt(options.pings, 10) || 0)
          : (ctx.config?.health?.stabilityPings ?? 2);
        const maxAcceptableLatencyMs = parsePositiveIntOption(
          options.maxLatency,
          '--max-latency',
          ctx.config?.health?.maxAcceptableLatencyMs ?? 3_000,
        );

        spinner.start('Checking MCP server health...');
        probe = new MCPProbe({
          transport: ctx.transport,
          timeoutMs: ctx.timeoutMs,
          health: ctx.config?.health,
          verbose: options.verbose,
          quiet: options.quiet,
        });

        const health = await probe.checkHealth({
          timeoutMs: ctx.timeoutMs,
          stabilityPings,
          maxAcceptableLatencyMs,
        });
        spinner.stop();

        const base: Omit<ProbeReport, 'recommendations'> = {
          schemaVersion: '1.0.0',
          toolVersion: PACKAGE_VERSION,
          generatedAt: new Date().toISOString(),
          target: health.target,
          transportType: health.transportType,
          health,
        };
        const report: ProbeReport = { ...base, recommendations: generateRecommendations(base) };
        await emitReport(report, options, ctx.color, ctx.format);

        if (health.status === 'unhealthy') {
          process.exitCode = EXIT_CODES.CHECK_FAILED;
        }
      } catch (error) {
        spinner.stop();
        process.exitCode = handleCliError(error, options.verbose);
      } finally {
        await probe?.close();
      }
    },
  );

  // 8. report (generates full all-in-one report including health + optional tests)
  addCommonServerOptions(
    program
      .command('report [configPath]')
      .description('Generate a complete diagnostic report (connection, discovery, schema, security, health, optional tests)')
      .option('--tests <path>', 'Optional test suite file to include in the report'),
  ).action(async (configPath: string | undefined, options: GlobalCliOptions & { tests?: string }) => {
    const spinner = new ProgressSpinner(!options.quiet && !options.json);
    let probe: MCPProbe | undefined;
    try {
      const ctx = await resolveTargetContext(configPath, options);
      const testSuite = options.tests ? (await loadTestSuiteFile(options.tests)).suite : undefined;

      spinner.start('Generating full MCP Probe report...');
      probe = new MCPProbe({
        transport: ctx.transport,
        timeoutMs: ctx.timeoutMs,
        inspection: ctx.config?.inspection,
        security: ctx.config?.security,
        performance: ctx.config?.performance,
        health: ctx.config?.health,
        verbose: options.verbose,
        quiet: options.quiet,
      });

      const report = await probe.inspect({
        rawConfig: ctx.rawConfig,
        includeHealth: true,
        testSuite,
      });
      spinner.stop();

      await emitReport(report, options, ctx.color, ctx.format);
    } catch (error) {
      spinner.stop();
      process.exitCode = handleCliError(error, options.verbose);
    } finally {
      await probe?.close();
    }
  });

  // 9. scan (offline local MCP project audit without starting a server)
  program
    .command('scan [directory]')
    .description('Statically audit a local MCP project directory without starting any server')
    .option('-f, --format <format>', 'Output format (terminal, json, markdown, html, sarif)', 'terminal')
    .option('-o, --output <path>', 'Write report to file path')
    .option('--json', 'Shorthand for --format json')
    .option('--no-color', 'Disable ANSI terminal colors')
    .option('-q, --quiet', 'Suppress progress indicators')
    .option('-v, --verbose', 'Enable verbose output')
    .option('--fail-on <level>', 'Fail exit code when findings reach severity (critical|high|medium|low|info)', 'high')
    .action(
      async (
        directory: string | undefined,
        options: GlobalCliOptions & { failOn?: string },
      ) => {
        const spinner = new ProgressSpinner(!options.quiet && !options.json);
        try {
          const targetDir = directory ?? process.cwd();
          const format = options.json ? 'json' : ((options.format ?? 'terminal').toLowerCase() as 'terminal' | 'json' | 'markdown' | 'html' | 'sarif');
          const color = options.color !== false && !process.env.NO_COLOR && format === 'terminal';
          const failOn = parseSeverityOption(options.failOn, 'high');

          spinner.start(`Scanning local MCP project at ${targetDir}...`);
          const scanner = new LocalProjectScanner();
          const scan = await scanner.scan(targetDir);
          spinner.stop();

          if (format === 'json' && !options.output) {
            writeStdout(JSON.stringify(redactDeep(scan), null, 2));
          } else {
            const report = scanner.toProbeReport(scan);
            await emitReport(report, options, color, format);
            if (format === 'terminal' && !options.output) {
              writeStdout(`Project: ${scan.project.name ?? scan.project.rootDir} (${scan.project.language})`);
              writeStdout(`SDKs: ${scan.project.detectedSdks.join(', ') || '(none detected)'}`);
              writeStdout(`Files scanned: ${scan.project.filesScanned}`);
              if (scan.suggestedCommands.length > 0) {
                writeStdout('Suggested live commands:');
                for (const cmd of scan.suggestedCommands) {
                  writeStdout(`  ${cmd}`);
                }
              }
            }
          }

          const auditor = new SecurityAuditor();
          if (auditor.shouldFailBuild(scan.security, failOn)) {
            process.exitCode = EXIT_CODES.SECURITY_THRESHOLD_EXCEEDED;
          }
        } catch (error) {
          spinner.stop();
          process.exitCode = handleCliError(error, options.verbose);
        }
      },
    );

  // 10. init (scaffold local mcp-probe.config.json & optional mcp-tests.json)
  program
    .command('init [directory]')
    .description('Detect local MCP project structure and scaffold mcp-probe.config.json')
    .option('--with-tests', 'Also scaffold a starter mcp-tests.json file')
    .option('--force', 'Overwrite existing configuration files')
    .action(async (directory: string | undefined, options: { withTests?: boolean; force?: boolean }) => {
      try {
        const result = await scaffoldProjectConfig(directory ?? process.cwd(), {
          includeTests: Boolean(options.withTests),
          force: Boolean(options.force),
        });
        writeStdout(`Created ${result.configPath}`);
        if (result.testsPath) {
          writeStdout(`Created ${result.testsPath}`);
        }
        if (result.detectedEntrypoint) {
          writeStdout(`Detected entrypoint: ${result.detectedEntrypoint}`);
        }
      } catch (error) {
        process.exitCode = handleCliError(error);
      }
    });

  // 11. version
  program
    .command('version')
    .description('Display mcp-probe version and runtime information')
    .action(() => {
      writeStdout(`${PACKAGE_NAME} v${PACKAGE_VERSION} (Node.js ${process.version})`);
    });

  return program;
};
