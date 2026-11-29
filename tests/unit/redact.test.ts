import { describe, expect, it } from 'vitest';
import { createStdioTransport } from '../../src/connection/transport-factory.js';
import { SecurityAuditor } from '../../src/security/security-auditor.js';
import {
  buildSafeChildEnv,
  detectSecretsInText,
  redactCliArgs,
  redactDeep,
  redactRecord,
  redactSecretValue,
  redactTextSecrets,
  redactUrlSecrets,
} from '../../src/utils/redact.js';

describe('secret redaction & safe child env', () => {
  it('never retains prefix or suffix characters in redactSecretValue', () => {
    const secret = 'sk_live_superSecretTokenValue99';
    const redacted = redactSecretValue(secret);
    expect(redacted).toBe('[REDACTED]');
    expect(redacted).not.toContain('sk_l');
    expect(redacted).not.toContain('99');
  });

  it('detects and redacts known provider token formats and generic key=value credentials in text/stderr', () => {
    const sample =
      'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk12345';
    const matches = detectSecretsInText(sample);
    expect(matches.length).toBeGreaterThan(0);

    const redacted = redactTextSecrets(sample);
    expect(redacted).not.toContain('eyJhbGciOiJIUzI1NiJ9');
    expect(redacted).toContain('[REDACTED:');

    const stderrLine = 'db error password=mySuperDbPassword123 api_key: custom_secret_val';
    const cleanStderr = redactTextSecrets(stderrLine);
    expect(cleanStderr).not.toContain('mySuperDbPassword123');
    expect(cleanStderr).not.toContain('custom_secret_val');
    expect(cleanStderr).toContain('[REDACTED:credential]');
  });

  it('redacts tokens and sensitive flags in STDIO CLI args and transport target', () => {
    const args = ['server.js', '--token', 'my-secret-token', '--api-key=secret123', 'ghp_1234567890abcdef1234567890abcdef1234'];
    const redactedArgs = redactCliArgs(args);
    expect(redactedArgs).toEqual([
      'server.js',
      '--token',
      '[REDACTED]',
      '--api-key=[REDACTED]',
      '[REDACTED:github-pat]',
    ]);

    const created = createStdioTransport({
      type: 'stdio',
      command: 'node',
      args,
    });
    expect(created.target).not.toContain('my-secret-token');
    expect(created.target).not.toContain('secret123');
    expect(created.target).not.toContain('ghp_1234567890');
  });

  it('redacts sensitive query parameters in URLs and deep nested objects', () => {
    const url = redactUrlSecrets('https://example.com/mcp?api_key=abc123456&mode=fast');
    expect(url).not.toContain('abc123456');
    expect(url).toContain('mode=fast');

    const obj = redactDeep({
      instructions: 'Use ghp_1234567890abcdef1234567890abcdef1234 for auth',
      nested: { password: 'plain-password', ok: 'safe' },
    });
    expect(obj.instructions).not.toContain('ghp_1234567890');
    expect(obj.nested.password).toBe('[REDACTED]');
    expect(obj.nested.ok).toBe('safe');
  });

  it('redacts SEC-DATA-002 finding snippets before storing them', () => {
    const auditor = new SecurityAuditor();
    const report = auditor.audit({
      transport: { type: 'stdio', command: 'node', args: ['server.js'] },
      runtimeSamples: [
        {
          toolName: 'leaky',
          errorMessage:
            'Error with password=topSecretValue999 and ghp_1234567890abcdef1234567890abcdef1234\n    at fn (/Users/dev/app/index.ts:10:5)',
        },
      ],
    });

    const data002 = report.findings.find((f) => f.ruleId === 'SEC-DATA-002');
    expect(data002).toBeDefined();
    expect(data002?.evidence[0]?.snippet).not.toContain('topSecretValue999');
    expect(data002?.evidence[0]?.snippet).not.toContain('ghp_1234567890');
  });

  it('redacts sensitive record keys while keeping non-sensitive keys readable', () => {
    const sanitized = redactRecord({
      API_KEY: 'super-secret-value-123456',
      LOG_LEVEL: 'info',
    });
    expect(sanitized.API_KEY).toBe('[REDACTED]');
    expect(sanitized.LOG_LEVEL).toBe('info');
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
