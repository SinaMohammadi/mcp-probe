import type { LatencyMetrics, ResponseSizeMetrics } from '../types/performance.js';

export const roundMetric = (value: number, decimals = 2): number => {
  const factor = 10 ** decimals;
  return Math.round(value * factor) / factor;
};

/**
 * Computes percentile using linear interpolation (NIST / R-7 method) on a sorted array.
 */
export const computePercentile = (sortedValues: readonly number[], percentile: number): number => {
  if (sortedValues.length === 0) return 0;
  if (sortedValues.length === 1) return sortedValues[0] ?? 0;

  const clamped = Math.max(0, Math.min(100, percentile));
  const index = (clamped / 100) * (sortedValues.length - 1);
  const lowerIndex = Math.floor(index);
  const upperIndex = Math.ceil(index);

  const lower = sortedValues[lowerIndex] ?? 0;
  const upper = sortedValues[upperIndex] ?? lower;

  if (lowerIndex === upperIndex) {
    return lower;
  }

  const weight = index - lowerIndex;
  return lower + (upper - lower) * weight;
};

export const calculateLatencyMetrics = (durationsMs: readonly number[]): LatencyMetrics => {
  if (durationsMs.length === 0) {
    return {
      count: 0,
      minMs: 0,
      maxMs: 0,
      averageMs: 0,
      medianMs: 0,
      p95Ms: 0,
      p99Ms: 0,
      stdDevMs: 0,
    };
  }

  const sorted = [...durationsMs].sort((a, b) => a - b);
  const sum = sorted.reduce((acc, value) => acc + value, 0);
  const mean = sum / sorted.length;
  const variance =
    sorted.reduce((acc, value) => acc + (value - mean) ** 2, 0) / sorted.length;

  return {
    count: sorted.length,
    minMs: roundMetric(sorted[0] ?? 0),
    maxMs: roundMetric(sorted[sorted.length - 1] ?? 0),
    averageMs: roundMetric(mean),
    medianMs: roundMetric(computePercentile(sorted, 50)),
    p95Ms: roundMetric(computePercentile(sorted, 95)),
    p99Ms: roundMetric(computePercentile(sorted, 99)),
    stdDevMs: roundMetric(Math.sqrt(variance)),
  };
};

export const calculateResponseSizeMetrics = (sizesBytes: readonly number[]): ResponseSizeMetrics => {
  if (sizesBytes.length === 0) {
    return {
      minBytes: 0,
      maxBytes: 0,
      averageBytes: 0,
      totalBytes: 0,
    };
  }

  let min = sizesBytes[0] ?? 0;
  let max = sizesBytes[0] ?? 0;
  let total = 0;

  for (const size of sizesBytes) {
    if (size < min) min = size;
    if (size > max) max = size;
    total += size;
  }

  return {
    minBytes: min,
    maxBytes: max,
    averageBytes: roundMetric(total / sizesBytes.length),
    totalBytes: total,
  };
};
