import { describe, expect, it } from 'vitest';
import { MCPProbe } from '../../src/probe.js';
import { SecurityPolicyError } from '../../src/utils/errors.js';
import { mockServerTransport } from './helpers.js';

describe('PerformanceProfiler integration', () => {
  it('measures latency percentiles, throughput, and response sizes accurately', async () => {
    const probe = new MCPProbe({
      transport: mockServerTransport('healthy-server.ts'),
    });

    try {
      const result = await probe.benchmark({
        tool: 'echo',
        input: { message: 'perf-check' },
        iterations: 10,
        warmupIterations: 2,
        concurrency: 1,
      });

      expect(result.iterations).toBe(10);
      expect(result.successful).toBe(10);
      expect(result.failed).toBe(0);
      expect(result.errorRate).toBe(0);
      expect(result.latency.count).toBe(10);
      expect(result.latency.p95Ms).toBeGreaterThanOrEqual(result.latency.medianMs);
      expect(result.latency.p99Ms).toBeGreaterThanOrEqual(result.latency.p95Ms);
      expect(result.responseSize.averageBytes).toBeGreaterThan(0);
      expect(result.throughputRps).toBeGreaterThan(0);
    } finally {
      await probe.close();
    }
  });

  it('refuses to benchmark destructive tools without explicit authorization', async () => {
    const probe = new MCPProbe({
      transport: mockServerTransport('dangerous-server.ts'),
    });

    try {
      await expect(
        probe.benchmark({
          tool: 'delete_database',
          input: { name: 'test' },
          iterations: 3,
        }),
      ).rejects.toThrow(SecurityPolicyError);
    } finally {
      await probe.close();
    }
  });
});
