import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  loadConfigFile,
  loadTestSuiteFile,
  serverConfigToTransport,
  validateProbeConfig,
} from '../../src/configuration/index.js';
import { ConfigurationError } from '../../src/utils/errors.js';

describe('configuration validation and loading', () => {
  it('loads and validates valid JSON config file', async () => {
    const configPath = path.resolve('tests/fixtures/configs/valid-config.json');
    const loaded = await loadConfigFile(configPath);
    expect(loaded.config.server.transport).toBe('stdio');
    expect(loaded.config.server.command).toBe('node');

    const transport = serverConfigToTransport(loaded.config.server);
    expect(transport.type).toBe('stdio');
  });

  it('loads and validates sample test suite JSON file', async () => {
    const suitePath = path.resolve('tests/fixtures/configs/sample-tests.json');
    const loaded = await loadTestSuiteFile(suitePath);
    expect(loaded.suite.tests.length).toBe(2);
    expect(loaded.suite.safeMode).toBe(true);
  });

  it('rejects stdio config missing command and http config missing url', () => {
    expect(() =>
      validateProbeConfig({ server: { transport: 'stdio' } }),
    ).toThrow(ConfigurationError);

    expect(() =>
      validateProbeConfig({ server: { transport: 'http' } }),
    ).toThrow(ConfigurationError);
  });

  it('throws ConfigurationError when config file does not exist', async () => {
    await expect(loadConfigFile('non-existent-config.json')).rejects.toThrow(ConfigurationError);
  });
});
