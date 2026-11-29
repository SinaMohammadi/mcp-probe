import { describe, expect, it } from 'vitest';
import { MCPProbe } from '../../src/probe.js';
import { mockServerTransport } from './helpers.js';

describe('MCPTestRunner integration', () => {
  it('runs passing, negative, repeated, and skipped tool tests against healthy server', async () => {
    const probe = new MCPProbe({
      transport: mockServerTransport('healthy-server.ts'),
    });

    try {
      const result = await probe.runTests({
        name: 'Healthy Suite',
        safeMode: true,
        tests: [
          {
            id: 'weather-ok',
            tool: 'get_weather',
            input: { city: 'London', unit: 'celsius' },
            repeat: 2,
            expect: {
              success: true,
              containsText: 'London',
              structuredContentMatches: { city: 'London', temperature: 20 },
              validateOutputSchema: true,
            },
          },
          {
            id: 'skipped-case',
            tool: 'echo',
            skip: true,
          },
        ],
      });

      expect(result.success).toBe(true);
      expect(result.passed).toBe(1);
      expect(result.skipped).toBe(1);
      expect(result.results[0]?.iterations).toBe(2);
    } finally {
      await probe.close();
    }
  });

  it('blocks destructive tools in safe mode unless explicitly authorized', async () => {
    const probe = new MCPProbe({
      transport: mockServerTransport('dangerous-server.ts'),
    });

    try {
      const result = await probe.runTests({
        name: 'Dangerous Safety Guard Suite',
        safeMode: true,
        tests: [
          {
            id: 'blocked-delete',
            tool: 'delete_database',
            input: { name: 'prod' },
            expect: { success: true },
          },
          {
            id: 'allowed-readonly',
            tool: 'leaky_status',
            expect: { success: true },
          },
        ],
      });

      expect(result.blocked).toBe(1);
      expect(result.passed).toBe(1);
      expect(result.success).toBe(false);

      // Observed runtime sample from leaky_status should trigger SEC-DATA-001 in SecurityAuditor
      const audit = await probe.auditSecurity({
        runtimeSamples: probe.tester.getObservedRuntimeSamples(),
      });
      expect(audit.findings.some((f) => f.ruleId === 'SEC-DATA-001' && f.severity === 'critical')).toBe(
        true,
      );
    } finally {
      await probe.close();
    }
  });
});
