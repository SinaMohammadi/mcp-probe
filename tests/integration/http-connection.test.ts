import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { MCPProbe } from '../../src/probe.js';
import { startHealthyHttpServer } from '../fixtures/mock-servers/healthy-server.js';

describe('Streamable HTTP transport integration', () => {
  let server: { url: string; close: () => Promise<void> };

  beforeAll(async () => {
    server = await startHealthyHttpServer(0);
  });

  afterAll(async () => {
    await server.close();
  });

  it('connects, discovers capabilities, and invokes tools over Streamable HTTP', async () => {
    const probe = new MCPProbe({
      transport: {
        type: 'http',
        url: server.url,
        timeoutMs: 10_000,
      },
    });

    try {
      const report = await probe.inspect();
      expect(report.transportType).toBe('http');
      expect(report.discovery?.tools.count).toBe(2);
      expect(report.discovery?.resources.count).toBe(1);
      expect(report.discovery?.prompts.count).toBe(1);
      expect(report.validation?.valid).toBe(true);

      const testReport = await probe.runTests({
        tests: [
          {
            tool: 'get_weather',
            input: { city: 'Paris', unit: 'celsius' },
            expect: { success: true, containsText: 'Paris' },
          },
        ],
      });
      expect(testReport.success).toBe(true);
    } finally {
      await probe.close();
    }
  });
});
