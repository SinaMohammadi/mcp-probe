import { describe, expect, it } from 'vitest';
import { MCPProbe } from '../../src/probe.js';
import { mockServerTransport } from './helpers.js';

describe('HealthChecker integration', () => {
  it('reports healthy status for healthy MCP server', async () => {
    const probe = new MCPProbe({
      transport: mockServerTransport('healthy-server.ts'),
    });

    try {
      const health = await probe.checkHealth({ stabilityPings: 2 });
      expect(health.status).toBe('healthy');
      expect(health.unexpectedExit).toBe(false);
      expect(health.serverName).toBe('mock-healthy-server');
      expect(health.checks.length).toBeGreaterThanOrEqual(5);
    } finally {
      await probe.close();
    }
  });

  it('reports unhealthy status when server crashes on startup', async () => {
    const probe = new MCPProbe({
      transport: mockServerTransport('crashing-server.ts', {
        env: { CRASH_MODE: 'startup' },
      }),
      timeoutMs: 4_000,
    });

    try {
      const health = await probe.checkHealth();
      expect(health.status).toBe('unhealthy');
      expect(health.checks[0]?.name).toBe('connection_and_initialization');
      expect(health.checks[0]?.status).toBe('unhealthy');
    } finally {
      await probe.close();
    }
  });
});
