export interface LatencyMetrics {
  count: number;
  minMs: number;
  maxMs: number;
  averageMs: number;
  medianMs: number;
  p95Ms: number;
  p99Ms: number;
  stdDevMs: number;
}

export interface ResponseSizeMetrics {
  minBytes: number;
  maxBytes: number;
  averageBytes: number;
  totalBytes: number;
}

export interface BenchmarkOptions {
  tool: string;
  input?: Record<string, unknown>;
  iterations?: number;
  warmupIterations?: number;
  concurrency?: number;
  timeoutMs?: number;
  allowRemoteBenchmark?: boolean;
  allowDestructive?: boolean;
}

export interface ToolBenchmarkResult {
  tool: string;
  startedAt: string;
  finishedAt: string;
  totalDurationMs: number;
  iterations: number;
  warmupIterations: number;
  concurrency: number;
  successful: number;
  failed: number;
  timedOut: number;
  errorRate: number;
  timeoutRate: number;
  throughputRps: number;
  latency: LatencyMetrics;
  responseSize: ResponseSizeMetrics;
  errors: Array<{ iteration: number; message: string; timedOut: boolean }>;
}

export interface PerformanceReport {
  profiledAt: string;
  connectionInitMs: number;
  serverInitMs: number;
  discoveryDurationMs: number;
  toolBenchmarks: ToolBenchmarkResult[];
}
