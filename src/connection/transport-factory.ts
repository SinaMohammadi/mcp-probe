import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import type { Transport } from '@modelcontextprotocol/sdk/shared/transport.js';
import type {
  ConnectableMcpServer,
  HttpTransportConfig,
  InMemoryTransportConfig,
  StdioTransportConfig,
  TransportConfig,
} from '../types/config.js';
import { ConfigurationError, SecurityPolicyError, getErrorMessage } from '../utils/errors.js';
import { createGuardedFetch, validateRemoteEndpoint } from '../utils/network.js';
import {
  buildSafeChildEnv,
  redactCliArgs,
  redactTextSecrets,
  redactUrlSecrets,
} from '../utils/redact.js';

export interface CreatedTransport {
  transport: Transport;
  stdioTransport?: StdioClientTransport;
  httpTransport?: StreamableHTTPClientTransport;
  inMemoryServer?: ConnectableMcpServer;
  inMemoryServerTransport?: InMemoryTransport;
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

  const target = [redactTextSecrets(config.command), ...redactCliArgs(args)].join(' ');
  return {
    transport: stdioTransport,
    stdioTransport,
    target,
  };
};

export const createHttpTransport = (config: HttpTransportConfig): CreatedTransport => {
  const endpointPolicy = {
    allowLocalhost: config.allowLocalhost ?? true,
    allowPrivateNetwork: config.allowPrivateNetwork ?? false,
    allowInsecureHttp: config.allowInsecureHttp ?? true,
  };
  const classification = validateRemoteEndpoint(config.url, endpointPolicy);

  const requestInit: RequestInit | undefined = config.headers
    ? { headers: { ...config.headers } }
    : undefined;

  const httpTransport = new StreamableHTTPClientTransport(classification.url, {
    requestInit,
    redirectPolicy: 'same-origin',
    fetch: createGuardedFetch(endpointPolicy),
  });

  return {
    transport: httpTransport,
    httpTransport,
    target: redactUrlSecrets(classification.url.toString()),
  };
};

const isConnectableServer = (value: unknown): value is ConnectableMcpServer =>
  typeof value === 'object' &&
  value !== null &&
  'connect' in value &&
  typeof (value as Record<string, unknown>).connect === 'function';

const resolveInMemoryServer = async (
  config: InMemoryTransportConfig,
): Promise<{ server: ConnectableMcpServer; target: string }> => {
  if (config.server) {
    const resolved = typeof config.server === 'function' ? await config.server() : config.server;
    if (!isConnectableServer(resolved)) {
      throw new ConfigurationError(
        'In-memory transport "server" must be an MCP Server/McpServer instance with a connect() method.',
      );
    }
    return { server: resolved, target: config.label ?? 'in-memory://local-server' };
  }

  if (!config.modulePath) {
    throw new ConfigurationError(
      'In-memory transport requires either a "server" instance/factory or a "modulePath" to load locally.',
    );
  }

  const absolutePath = path.resolve(config.modulePath);
  let imported: Record<string, unknown>;
  try {
    const fileUrl = `${pathToFileURL(absolutePath).href}?t=${Date.now()}`;
    imported = (await import(fileUrl)) as Record<string, unknown>;
  } catch (error) {
    throw new ConfigurationError(
      `Failed to import local MCP module "${absolutePath}": ${getErrorMessage(error)}`,
      { modulePath: absolutePath },
      error,
    );
  }

  const candidateKeys = config.exportName
    ? [config.exportName]
    : ['default', 'server', 'mcpServer', 'createServer', 'createMcpServer'];

  for (const key of candidateKeys) {
    const candidate = imported[key];
    if (candidate === undefined) continue;
    const resolved =
      typeof candidate === 'function' ? await (candidate as () => Promise<unknown>)() : candidate;
    if (isConnectableServer(resolved)) {
      return {
        server: resolved,
        target: config.label ?? `in-memory://${path.basename(absolutePath)}`,
      };
    }
  }

  throw new ConfigurationError(
    `Module "${absolutePath}" did not export a connectable MCP Server/McpServer instance or factory (checked: ${candidateKeys.join(', ')}).`,
    { modulePath: absolutePath, checkedExports: candidateKeys },
  );
};

export const createInMemoryTransport = async (
  config: InMemoryTransportConfig,
): Promise<CreatedTransport> => {
  const { server, target } = await resolveInMemoryServer(config);
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await server.connect(serverTransport);

  return {
    transport: clientTransport,
    inMemoryServer: server,
    inMemoryServerTransport: serverTransport,
    target,
  };
};

export const createTransport = async (config: TransportConfig): Promise<CreatedTransport> => {
  if (config.type === 'stdio') {
    return createStdioTransport(config);
  }
  if (config.type === 'http') {
    return createHttpTransport(config);
  }
  return createInMemoryTransport(config);
};
