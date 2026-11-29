import path from 'node:path';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import type { Transport } from '@modelcontextprotocol/sdk/shared/transport.js';
import type { HttpTransportConfig, StdioTransportConfig, TransportConfig } from '../types/config.js';
import { SecurityPolicyError } from '../utils/errors.js';
import { validateRemoteEndpoint } from '../utils/network.js';
import { buildSafeChildEnv } from '../utils/redact.js';

export interface CreatedTransport {
  transport: Transport;
  stdioTransport?: StdioClientTransport;
  httpTransport?: StreamableHTTPClientTransport;
  target: string;
}

const SHELL_METACHAR_PATTERN = /[;&|`$<>()\r\n\0]/;

export const validateStdioCommand = (config: StdioTransportConfig): void => {
  const trimmed = config.command.trim();
  if (trimmed.length === 0) {
    throw new SecurityPolicyError('STDIO command cannot be empty.');
  }

  if (SHELL_METACHAR_PATTERN.test(trimmed)) {
    throw new SecurityPolicyError(
      'STDIO command contains disallowed shell metacharacters or control characters. Pass an executable path and separate arguments via "args".',
      { command: trimmed },
    );
  }

  if (config.args) {
    for (const arg of config.args) {
      if (arg.includes('\0')) {
        throw new SecurityPolicyError('STDIO arguments must not contain null bytes.');
      }
    }
  }

  if (config.cwd && config.cwd.includes('\0')) {
    throw new SecurityPolicyError('STDIO working directory must not contain null bytes.');
  }
};

export const createStdioTransport = (config: StdioTransportConfig): CreatedTransport => {
  validateStdioCommand(config);

  const safeEnv = buildSafeChildEnv(config.env, config.inheritEnv ?? false);
  const resolvedCwd = config.cwd ? path.resolve(config.cwd) : undefined;
  const args = config.args ?? [];

  const stdioTransport = new StdioClientTransport({
    command: config.command,
    args,
    env: safeEnv,
    cwd: resolvedCwd,
    stderr: config.stderr ?? 'pipe',
  });

  const target = [config.command, ...args].join(' ');
  return {
    transport: stdioTransport,
    stdioTransport,
    target,
  };
};

export const createHttpTransport = (config: HttpTransportConfig): CreatedTransport => {
  const classification = validateRemoteEndpoint(config.url, {
    allowLocalhost: config.allowLocalhost ?? true,
    allowPrivateNetwork: config.allowPrivateNetwork ?? false,
    allowInsecureHttp: config.allowInsecureHttp ?? true,
  });

  const requestInit: RequestInit | undefined = config.headers
    ? { headers: { ...config.headers } }
    : undefined;

  const httpTransport = new StreamableHTTPClientTransport(classification.url, {
    requestInit,
  });

  return {
    transport: httpTransport,
    httpTransport,
    target: classification.url.toString(),
  };
};

export const createTransport = (config: TransportConfig): CreatedTransport => {
  if (config.type === 'stdio') {
    return createStdioTransport(config);
  }
  return createHttpTransport(config);
};
