import {
  findDefaultConfigFile,
  loadConfigFile,
  serverConfigToTransport,
} from '../configuration/index.js';
import type {
  MCPProbeConfig,
  ReportFormat,
  SecuritySeverity,
  TransportConfig,
  TransportType,
} from '../types/config.js';
import { ConfigurationError } from '../utils/errors.js';

export const EXIT_CODES = {
  SUCCESS: 0,
  RUNTIME_ERROR: 1,
  CHECK_FAILED: 2,
  SECURITY_THRESHOLD_EXCEEDED: 3,
  CONFIG_OR_POLICY_ERROR: 4,
} as const;

export interface GlobalCliOptions {
  config?: string;
  format?: string;
  output?: string;
  verbose?: boolean;
  quiet?: boolean;
  timeout?: string;
  json?: boolean;
  color?: boolean;
  transport?: string;
  command?: string;
  args?: string[];
  cwd?: string;
  env?: string[];
  inheritEnv?: boolean;
  url?: string;
  header?: string[];
  allowPrivateNetwork?: boolean;
}

export interface ResolvedTargetContext {
  transport: TransportConfig;
  config?: MCPProbeConfig;
  rawConfig?: Record<string, unknown>;
  timeoutMs: number;
  format: ReportFormat;
  color: boolean;
}

const VALID_FORMATS = new Set<ReportFormat>(['terminal', 'json', 'markdown', 'html', 'sarif']);
const VALID_SEVERITIES = new Set<SecuritySeverity>(['critical', 'high', 'medium', 'low', 'info']);

export const parseKeyValuePairs = (entries: readonly string[] | undefined, separator: string): Record<string, string> => {
  const result: Record<string, string> = {};
  if (!entries) return result;
  for (const entry of entries) {
    const idx = entry.indexOf(separator);
    if (idx <= 0) {
      throw new ConfigurationError(
        `Invalid key${separator}value entry "${entry}". Expected format KEY${separator}VALUE.`,
      );
    }
    const key = entry.slice(0, idx).trim();
    const value = entry.slice(idx + separator.length).trim();
    if (!key) {
      throw new ConfigurationError(`Empty key in "${entry}".`);
    }
    result[key] = value;
  }
  return result;
};

export const parsePositiveIntOption = (
  raw: string | undefined,
  flagName: string,
  fallback: number,
): number => {
  if (raw === undefined) return fallback;
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed) || parsed <= 0) {
    throw new ConfigurationError(`Option ${flagName} must be a positive integer (received "${raw}").`);
  }
  return parsed;
};

export const parseReportFormat = (options: GlobalCliOptions): ReportFormat => {
  if (options.json) return 'json';
  const raw = (options.format ?? 'terminal').toLowerCase() as ReportFormat;
  if (!VALID_FORMATS.has(raw)) {
    throw new ConfigurationError(
      `Unsupported report format "${options.format}". Allowed: terminal, json, markdown, html, sarif.`,
    );
  }
  return raw;
};

export const parseSeverityOption = (
  raw: string | undefined,
  fallback: SecuritySeverity,
): SecuritySeverity => {
  if (!raw) return fallback;
  const normalized = raw.toLowerCase() as SecuritySeverity;
  if (!VALID_SEVERITIES.has(normalized)) {
    throw new ConfigurationError(
      `Invalid severity "${raw}". Allowed: critical, high, medium, low, info.`,
    );
  }
  return normalized;
};

export const parseJsonObjectOption = (
  raw: string | undefined,
  flagName: string,
): Record<string, unknown> => {
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      throw new ConfigurationError(`Option ${flagName} must be a valid JSON object.`);
    }
    return parsed as Record<string, unknown>;
  } catch (error) {
    if (error instanceof ConfigurationError) throw error;
    throw new ConfigurationError(`Failed to parse JSON for ${flagName}: ${(error as Error).message}`);
  }
};

export const resolveTargetContext = async (
  positionalConfigPath: string | undefined,
  options: GlobalCliOptions,
  fallbackServer?: MCPProbeConfig['server'],
): Promise<ResolvedTargetContext> => {
  const format = parseReportFormat(options);
  const color = options.color !== false && !process.env.NO_COLOR && format === 'terminal';

  // Priority 1: Explicit CLI transport flags
  if (options.transport || options.command || options.url) {
    const transportType: TransportType = options.transport
      ? (options.transport.toLowerCase() as TransportType)
      : options.url
        ? 'http'
        : 'stdio';

    if (transportType !== 'stdio' && transportType !== 'http') {
      throw new ConfigurationError(
        `Unsupported transport "${options.transport}". Supported transports: stdio, http.`,
      );
    }

    const timeoutMs = parsePositiveIntOption(options.timeout, '--timeout', 15_000);

    if (transportType === 'stdio') {
      if (!options.command) {
        throw new ConfigurationError('STDIO transport requires --command <executable>.');
      }
      const env =
        options.env && options.env.length > 0 ? parseKeyValuePairs(options.env, '=') : undefined;
      return {
        transport: {
          type: 'stdio',
          command: options.command,
          args: options.args ?? [],
          cwd: options.cwd,
          env,
          inheritEnv: Boolean(options.inheritEnv),
          startupTimeoutMs: timeoutMs,
          stderr: 'pipe',
        },
        timeoutMs,
        format,
        color,
      };
    }

    if (!options.url) {
      throw new ConfigurationError('HTTP transport requires --url <endpoint>.');
    }
    const headers =
      options.header && options.header.length > 0
        ? parseKeyValuePairs(options.header, ':')
        : undefined;

    return {
      transport: {
        type: 'http',
        url: options.url,
        headers,
        timeoutMs,
        allowLocalhost: true,
        allowPrivateNetwork: Boolean(options.allowPrivateNetwork),
        allowInsecureHttp: true,
      },
      timeoutMs,
      format,
      color,
    };
  }

  // Priority 2: Explicit config path (--config or positional argument)
  const explicitPath = options.config ?? positionalConfigPath;
  if (explicitPath) {
    const loaded = await loadConfigFile(explicitPath);
    const timeoutMs = parsePositiveIntOption(
      options.timeout,
      '--timeout',
      loaded.config.timeout ?? 15_000,
    );
    return {
      transport: serverConfigToTransport(loaded.config.server, timeoutMs),
      config: loaded.config,
      rawConfig: loaded.raw,
      timeoutMs,
      format,
      color,
    };
  }

  // Priority 3: Embedded server definition (e.g. inside test suite JSON)
  if (fallbackServer) {
    const timeoutMs = parsePositiveIntOption(options.timeout, '--timeout', 15_000);
    return {
      transport: serverConfigToTransport(fallbackServer, timeoutMs),
      timeoutMs,
      format,
      color,
    };
  }

  // Priority 4: Auto-discover default config file in CWD
  const discoveredPath = await findDefaultConfigFile();
  if (discoveredPath) {
    const loaded = await loadConfigFile(discoveredPath);
    const timeoutMs = parsePositiveIntOption(
      options.timeout,
      '--timeout',
      loaded.config.timeout ?? 15_000,
    );
    return {
      transport: serverConfigToTransport(loaded.config.server, timeoutMs),
      config: loaded.config,
      rawConfig: loaded.raw,
      timeoutMs,
      format,
      color,
    };
  }

  throw new ConfigurationError(
    'No MCP server target specified. Provide --config <path>, or --transport stdio --command <cmd>, or --transport http --url <url>.',
  );
};
