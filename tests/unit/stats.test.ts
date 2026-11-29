import { describe, expect, it } from 'vitest';
import {
  calculateLatencyMetrics,
  calculateResponseSizeMetrics,
  computePercentile,
} from '../../src/utils/stats.js';

describe('performance statistics calculations', () => {
  it('computes accurate percentiles on sorted datasets', () => {
    const data = [10, 20, 30, 40, 50, 60, 70, 80, 90, 100];
    expect(computePercentile(data, 50)).toBe(55);
    expect(computePercentile(data, 95)).toBeCloseTo(95.5, 2);
    expect(computePercentile(data, 99)).toBeCloseTo(99.1, 2);
    expect(computePercentile([], 50)).toBe(0);
    expect(computePercentile([42], 99)).toBe(42);
  });

  it('computes complete latency metrics', () => {
    const metrics = calculateLatencyMetrics([100, 200, 150, 50, 500]);
    expect(metrics.count).toBe(5);
    expect(metrics.minMs).toBe(50);
    expect(metrics.maxMs).toBe(500);
    expect(metrics.averageMs).toBe(200);
    expect(metrics.medianMs).toBe(150);
    expect(metrics.p95Ms).toBeGreaterThanOrEqual(metrics.medianMs);
    expect(metrics.p99Ms).toBeGreaterThanOrEqual(metrics.p95Ms);
    expect(metrics.stdDevMs).toBeGreaterThan(0);
  });

  it('computes response byte size metrics', () => {
    const sizes = calculateResponseSizeMetrics([100, 250, 50]);
    expect(sizes.minBytes).toBe(50);
    expect(sizes.maxBytes).toBe(250);
    expect(sizes.totalBytes).toBe(400);
    expect(sizes.averageBytes).toBeCloseTo(133.33, 2);
  });
});
