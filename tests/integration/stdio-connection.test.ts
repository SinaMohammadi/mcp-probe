import { describe, expect, it } from 'vitest';
import { MCPClient } from '../../src/client/mcp-client.js';
import { ConnectionError, SecurityPolicyError, TimeoutError } from '../../src/utils/errors.js';
import { mockServerTransport } from './helpers.js';

describe('STDIO transport & connection lifecycle integration', () => {
  it('connects, initializes protocol, pings, and closes cleanly', async () => {
    const events: string[] = [];
    const client = new MCPClient({
      transport: mockServerTransport('healthy-server.ts'),
      timeoutMs: 10_000,
    });
    client.onEvent((event) => events.push(event.type));

    const diagnostics = await client.connect();
    expect(client.isConnected()).toBe(true);
    expect(diagnostics.state).toBe('connected');
    expect(diagnostics.protocol?.serverInfo?.name).toBe('mock-healthy-server');
    expect(diagnostics.protocol?.isSupportedVersion).toBe(true);

    const ping = await client.ping();
    expect(ping.ok).toBe(true);
    expect(ping.durationMs).toBeGreaterThanOrEqual(0);

    await client.close();
    expect(client.isConnected()).toBe(false);
    expect(events).toContain('connecting');
    expect(events).toContain('connected');
    expect(events).toContain('disconnected');
  });

  it('handles crashing startup server cleanly with ConnectionError', async () => {
    const client = new MCPClient({
      transport: mockServerTransport('crashing-server.ts', {
        env: { CRASH_MODE: 'startup' },
      }),
      timeoutMs: 5_000,
    });

    await expect(client.connect()).rejects.toThrow(ConnectionError);
    expect(client.isConnected()).toBe(false);
  });

  it('handles malformed server output without hanging', async () => {
    const client = new MCPClient({
      transport: mockServerTransport('malformed-server.ts'),
      timeoutMs: 3_000,
    });

    await expect(client.connect()).rejects.toThrow();
    await client.close();
  });

  it('enforces per-tool call timeout against slow server', async () => {
    const client = new MCPClient({
      transport: mockServerTransport('slow-server.ts', {
        env: { MOCK_DELAY_MS: '500' },
      }),
      timeoutMs: 10_000,
    });

    await client.connect();
    try {
      await expect(client.callTool('slow_op', { delayMs: 600 }, 100)).rejects.toThrow(TimeoutError);
    } finally {
      await client.close();
    }
  });

  it('rejects shell metacharacters in STDIO command executable', async () => {
    const client = new MCPClient({
      transport: {
        type: 'stdio',
        command: 'node; rm -rf /',
        args: [],
      },
    });

    await expect(client.connect()).rejects.toThrow(SecurityPolicyError);
  });
});
