import path from 'node:path';
import type { StdioTransportConfig } from '../../src/types/config.js';

export const mockServerTransport = (
  filename: string,
  extra?: Partial<StdioTransportConfig>,
): StdioTransportConfig => ({
  type: 'stdio',
  command: process.execPath,
  args: ['--import', 'tsx', path.resolve('tests/fixtures/mock-servers', filename)],
  startupTimeoutMs: 10_000,
  stderr: 'pipe',
  ...extra,
});
