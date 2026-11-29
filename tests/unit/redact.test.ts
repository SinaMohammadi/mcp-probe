import { describe, expect, it } from 'vitest';
import {
  buildSafeChildEnv,
  detectSecretsInText,
  redactRecord,
  redactSecretValue,
  redactTextSecrets,
} from '../../src/utils/redact.js';

describe('secret redaction & safe child env', () => {
  it('detects and redacts known provider token formats', () => {
    const sample = 'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk12345';
    const matches = detectSecretsInText(sample);
    expect(matches.length).toBeGreaterThan(0);

    const redacted = redactTextSecrets(sample);
    expect(redacted).not.toContain('eyJhbGciOiJIUzI1NiJ9');
    expect(redacted).toContain('[REDACTED:');
  });

  it('redacts sensitive record keys while keeping non-sensitive keys readable', () => {
    const sanitized = redactRecord({
      API_KEY: 'super-secret-value-123456',
      LOG_LEVEL: 'info',
    });
    expect(sanitized.API_KEY).toContain('[REDACTED]');
    expect(sanitized.LOG_LEVEL).toBe('info');
    expect(redactSecretValue('short')).toBe('[REDACTED]');
  });

  it('does not leak arbitrary process.env secrets into child env unless inheritEnv is true', () => {
    const original = process.env.MCP_PROBE_TEST_SECRET;
    process.env.MCP_PROBE_TEST_SECRET = 'ghp_1234567890abcdef1234567890abcdef1234';
    try {
      const safeEnv = buildSafeChildEnv({ CUSTOM_VAR: 'ok' }, false);
      expect(safeEnv.CUSTOM_VAR).toBe('ok');
      expect(safeEnv.MCP_PROBE_TEST_SECRET).toBeUndefined();

      const inheritedEnv = buildSafeChildEnv({ CUSTOM_VAR: 'ok' }, true);
      expect(inheritedEnv.MCP_PROBE_TEST_SECRET).toBe('ghp_1234567890abcdef1234567890abcdef1234');
    } finally {
      if (original === undefined) {
        delete process.env.MCP_PROBE_TEST_SECRET;
      } else {
        process.env.MCP_PROBE_TEST_SECRET = original;
      }
    }
  });
});
