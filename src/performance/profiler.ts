import type { MCPClient } from '../client/mcp-client.js';
import { DiscoveryEngine } from '../discovery/discovery-engine.js';
import { isPotentiallyDestructiveTool } from '../testing/test-runner.js';
import { estimateResultBytes } from '../testing/assertions.js';
import type { ToolInventoryItem } from '../types/discovery.js';
import type {
  BenchmarkOptions,
  PerformanceReport,
  ToolBenchmarkResult,
} from '../types/performance.js';
import { SecurityPolicyError, TimeoutError, getErrorMessage } from '../utils/errors.js';
import { classifyEndpointUrl } from '../utils/network.js';
import { redactTextSecrets } from '../utils/redact.js';
import {
  calculateLatencyMetrics,
  calculateResponseSizeMetrics,
  roundMetric,
} from '../utils/stats.js';

export interface PerformanceProfilerOptions {
  defaultTimeoutMs?: number;
  allowRemoteBenchmark?: boolean;
}

export class PerformanceProfiler {
  private readonly client: MCPClient;
  private readonly defaultTimeoutMs: number;
  private readonly defaultAllowRemote: boolean;

  constructor(client: MCPClient, options: PerformanceProfilerOptions = {}) {
    this.client = client;
    this.defaultTimeoutMs = options.defaultTimeoutMs ?? 15_000;
    this.defaultAllowRemote = options.allowRemoteBenchmark ?? false;
  }

  public async benchmarkTool(
    options: BenchmarkOptions,
    discoveredTools?: readonly ToolInventoryItem[],
  ): Promise<ToolBenchmarkResult> {
    this.assertBenchmarkAuthorized(options);

    const iterations = Math.max(1, options.iterations ?? 20);
    const warmupIterations = Math.max(0, options.warmupIterations ?? 0);
    const concurrency = Math.max(1, options.concurrency ?? 1);
    const timeoutMs = options.timeoutMs ?? this.defaultTimeoutMs;
    const input = options.input ?? {};

    // Safety check against destructive tools
    if (!options.allowDestructive) {
      const tools = discoveredTools ?? (await this.fetchTools());
      const matched = tools.find((t) => t.name === options.tool);
      if (matched && isPotentiallyDestructiveTool(matched)) {
        throw new SecurityPolicyError(
          `Refusing to benchmark potentially destructive tool "${options.tool}" without explicit allowDestructive: true authorization.`,
          { tool: options.tool },
        );
      }
    }

    // Warmup calls (excluded from measured stats)
    for (let i = 0; i < warmupIterations; i += 1) {
      try {
        await this.client.callTool(options.tool, input, timeoutMs);
      } catch {
        // Warmup errors do not abort the benchmark
      }
    }

    const startedAt = new Date().toISOString();
    const totalStart = performance.now();
    const durations: number[] = [];
    const responseSizes: number[] = [];
    const errors: Array<{ iteration: number; message: string; timedOut: boolean }> = [];
    let successful = 0;
    let failed = 0;
    let timedOutCount = 0;

    const executeSingle = async (iterationIndex: number): Promise<void> => {
      const start = performance.now();
      try {
        const result = await this.client.callTool(options.tool, input, timeoutMs);
        const duration = performance.now() - start;
        durations.push(duration);
        responseSizes.push(estimateResultBytes(result));
        if (result.isError) {
          failed += 1;
          errors.push({
            iteration: iterationIndex,
            message: 'Tool returned isError: true',
            timedOut: false,
          });
        } else {
          successful += 1;
        }
      } catch (error) {
        const duration = performance.now() - start;
        const isTimeout = error instanceof TimeoutError;
        durations.push(duration);
        failed += 1;
        if (isTimeout) timedOutCount += 1;
        errors.push({
          iteration: iterationIndex,
          message: redactTextSecrets(getErrorMessage(error)),
          timedOut: isTimeout,
        });
      }
    };

    if (concurrency === 1) {
      for (let i = 1; i <= iterations; i += 1) {
        await executeSingle(i);
      }
    } else {
      let nextIteration = 1;
      const workerCount = Math.min(concurrency, iterations);
      const workers = Array.from({ length: workerCount }, async () => {
        while (nextIteration <= iterations) {
          const current = nextIteration;
          nextIteration += 1;
          await executeSingle(current);
        }
      });
      await Promise.all(workers);
    }

    const totalDurationMs = roundMetric(performance.now() - totalStart);
    const totalSeconds = totalDurationMs / 1000;
    const throughputRps = totalSeconds > 0 ? roundMetric(iterations / totalSeconds) : 0;

    return {
      tool: options.tool,
      startedAt,
      finishedAt: new Date().toISOString(),
      totalDurationMs,
      iterations,
      warmupIterations,
      concurrency,
      successful,
      failed,
      timedOut: timedOutCount,
      errorRate: roundMetric((failed / iterations) * 100),
      timeoutRate: roundMetric((timedOutCount / iterations) * 100),
      throughputRps,
      latency: calculateLatencyMetrics(durations),
      responseSize: calculateResponseSizeMetrics(responseSizes),
      errors: errors.slice(0, 50),
    };
  }

  public buildPerformanceReport(params: {
    discoveryDurationMs: number;
    toolBenchmarks?: ToolBenchmarkResult[];
  }): PerformanceReport {
    const diagnostics = this.client.getDiagnostics();
    return {
      profiledAt: new Date().toISOString(),
      connectionInitMs: diagnostics.connectionTimeMs,
      serverInitMs: diagnostics.initializationTimeMs,
      discoveryDurationMs: params.discoveryDurationMs,
      toolBenchmarks: params.toolBenchmarks ?? [],
    };
  }

  private assertBenchmarkAuthorized(options: BenchmarkOptions): void {
    const transport = this.client.getTransportConfig();
    if (transport.type !== 'http') return;

    const classification = classifyEndpointUrl(transport.url);
    const allowRemote = options.allowRemoteBenchmark ?? this.defaultAllowRemote;
    if (!classification.isLocalhost && !allowRemote) {
      throw new SecurityPolicyError(
        `Refusing to benchmark remote MCP server "${transport.url}" without explicit authorization (set allowRemoteBenchmark: true or pass --allow-remote).`,
        { url: transport.url },
      );
    }
  }

  private async fetchTools(): Promise<ToolInventoryItem[]> {
    const discovery = new DiscoveryEngine(this.client);
    const result = await discovery.discover({
      discoverTools: true,
      discoverResources: false,
      discoverPrompts: false,
    });
    return result.tools.items;
  }
}
