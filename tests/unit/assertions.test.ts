import { describe, expect, it } from 'vitest';
import { evaluateTestAssertions } from '../../src/testing/assertions.js';

describe('MCP tool test assertions', () => {
  it('evaluates text, JSON, structuredContent, latency, and regression assertions', () => {
    const assertions = evaluateTestAssertions({
      testCase: {
        tool: 'get_weather',
        baselineDurationMs: 50,
        maxRegressionFactor: 2,
        expect: {
          success: true,
          containsText: ['London', '20'],
          notContainsText: 'Error',
          matchesRegex: '"city":"London"',
          equalsJson: { city: 'London' },
          structuredContentMatches: { city: 'London', temperature: 20 },
          maxDurationMs: 120,
        },
      },
      durationMs: 40,
      timedOut: false,
      result: {
        content: [{ type: 'text', text: JSON.stringify({ city: 'London', temperature: 20 }) }],
        structuredContent: { city: 'London', temperature: 20 },
      },
    });

    expect(assertions.length).toBeGreaterThan(5);
    expect(assertions.every((a) => a.passed)).toBe(true);
  });

  it('fails assertions when latency exceeds regression ceiling or output mismatches', () => {
    const assertions = evaluateTestAssertions({
      testCase: {
        tool: 'get_weather',
        baselineDurationMs: 20,
        maxRegressionFactor: 2,
        expect: {
          success: true,
          containsText: 'Tokyo',
        },
      },
      durationMs: 95,
      timedOut: false,
      result: {
        content: [{ type: 'text', text: 'London' }],
      },
    });

    const failedNames = assertions.filter((a) => !a.passed).map((a) => a.name);
    expect(failedNames).toContain('expect.containsText("Tokyo")');
    expect(failedNames).toContain('regression.duration');
  });
});
