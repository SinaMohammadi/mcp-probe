import { describe, expect, it } from 'vitest';
import {
  parseJsonObjectOption,
  parseKeyValuePairs,
  parsePositiveIntOption,
  parseReportFormat,
  parseSeverityOption,
  resolveTargetContext,
} from '../../src/cli/options.js';
import { ConfigurationError } from '../../src/utils/errors.js';

describe('CLI option parsing and target resolution', () => {
  it('parses key/value pairs, ints, formats, severities, and JSON objects', () => {
    expect(parseKeyValuePairs(['FOO=bar', 'BAZ=1=2'], '=')).toEqual({ FOO: 'bar', BAZ: '1=2' });
    expect(parseKeyValuePairs(['Authorization: Bearer abc'], ':')).toEqual({
      Authorization: 'Bearer abc',
    });
    expect(parsePositiveIntOption('50', '--iterations', 10)).toBe(50);
    expect(parseReportFormat({ json: true })).toBe('json');
    expect(parseReportFormat({ format: 'sarif' })).toBe('sarif');
    expect(parseSeverityOption('critical', 'high')).toBe('critical');
    expect(parseJsonObjectOption('{"city":"London"}', '--input')).toEqual({ city: 'London' });
  });

  it('rejects invalid CLI options with ConfigurationError', () => {
    expect(() => parsePositiveIntOption('-1', '--timeout', 1000)).toThrow(ConfigurationError);
    expect(() => parseReportFormat({ format: 'xml' })).toThrow(ConfigurationError);
    expect(() => parseSeverityOption('urgent', 'high')).toThrow(ConfigurationError);
    expect(() => parseJsonObjectOption('[1,2,3]', '--input')).toThrow(ConfigurationError);
  });

  it('resolves explicit STDIO and HTTP targets', async () => {
    const stdioCtx = await resolveTargetContext(undefined, {
      transport: 'stdio',
      command: 'node',
      args: ['server.js'],
    });
    expect(stdioCtx.transport.type).toBe('stdio');

    const httpCtx = await resolveTargetContext(undefined, {
      transport: 'http',
      url: 'http://localhost:3000/mcp',
      header: ['X-Test: 1'],
    });
    expect(httpCtx.transport.type).toBe('http');
  });
});
