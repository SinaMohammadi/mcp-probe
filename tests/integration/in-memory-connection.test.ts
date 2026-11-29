import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { MCPProbe } from '../../src/probe.js';
import { createHealthyServer } from '../fixtures/mock-servers/healthy-server.js';

describe('In-memory local serverless MCP transport integration', () => {
  it('inspects, validates, tests, and benchmarks a local MCP Server instance without HTTP or STDIO', async () => {
    const localServer = createHealthyServer();
    const probe = new MCPProbe({
      transport: {
        type: 'in-memory',
        server: localServer,
        label: 'in-memory://healthy-local',
      },
    });

    try {
      const report = await probe.inspect({ includeHealth: true });
      expect(report.transportType).toBe('in-memory');
      expect(report.target).toBe('in-memory://healthy-local');
      expect(report.discovery?.tools.count).toBe(2);
      expect(report.discovery?.resources.count).toBe(1);
      expect(report.discovery?.prompts.count).toBe(1);
      expect(report.validation?.valid).toBe(true);
      expect(report.health?.status).toBe('healthy');

      const testResult = await probe.runTests({
        tests: [
          {
            tool: 'get_weather',
            input: { city: 'Berlin', unit: 'celsius' },
            expect: { success: true, containsText: 'Berlin', validateOutputSchema: true },
          },
        ],
      });
      expect(testResult.success).toBe(true);

      const bench = await probe.benchmark({
        tool: 'echo',
        input: { message: 'serverless' },
        iterations: 5,
      });
      expect(bench.successful).toBe(5);
      expect(bench.failed).toBe(0);
    } finally {
      await probe.close();
    }
  });

  it('loads a local MCP module directly via modulePath and exportName without starting a server', async () => {
    const modulePath = path.resolve('tests/fixtures/mock-servers/healthy-server.ts');
    const probe = new MCPProbe({
      transport: {
        type: 'in-memory',
        modulePath,
        exportName: 'createHealthyServer',
      },
    });

    try {
      const discovery = await probe.discover();
      expect(discovery.protocol.serverInfo?.name).toBe('mock-healthy-server');
      expect(discovery.tools.count).toBe(2);
    } finally {
      await probe.close();
    }
  });
});
