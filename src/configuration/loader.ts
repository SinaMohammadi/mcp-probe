import fs from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import type { MCPProbeConfig, TransportConfig } from '../types/config.js';
import type { ToolTestSuite } from '../types/testing.js';
import { ConfigurationError, getErrorMessage } from '../utils/errors.js';
import {
  mcpClientEntryToTransport,
  validateMcpClientConfig,
  validateProbeConfig,
  validateTestSuiteConfig,
  type McpClientConfig,
} from './schema.js';

export const DEFAULT_CONFIG_FILENAMES = [
  'mcp-probe.config.json',
  'mcp-probe.config.mjs',
  'mcp-probe.config.js',
  'mcp-probe.config.ts',
  'mcp.config.json',
] as const;

export interface LoadedConfigResult {
  filePath: string;
  config: MCPProbeConfig;
  raw: Record<string, unknown>;
}

export interface LoadedTestSuiteResult {
  filePath: string;
  suite: ToolTestSuite;
  server?: MCPProbeConfig['server'];
  raw: Record<string, unknown>;
}

export interface LoadedMcpClientConfigResult {
  filePath: string;
  config: McpClientConfig;
  serverNames: string[];
  raw: Record<string, unknown>;
}

const fileExists = async (filePath: string): Promise<boolean> => {
  try {
    await fs.access(filePath);
    return true;
  } catch {
    return false;
  }
};

const loadRawModuleOrJson = async (filePath: string): Promise<unknown> => {
  const absolutePath = path.resolve(filePath);
  const exists = await fileExists(absolutePath);
  if (!exists) {
    throw new ConfigurationError(`Configuration file not found: ${absolutePath}`, {
      filePath: absolutePath,
    });
  }

  const ext = path.extname(absolutePath).toLowerCase();

  if (ext === '.json') {
    const content = await fs.readFile(absolutePath, 'utf8');
    try {
      return JSON.parse(content) as unknown;
    } catch (error) {
      throw new ConfigurationError(
        `Failed to parse JSON configuration "${absolutePath}": ${getErrorMessage(error)}`,
        { filePath: absolutePath },
        error,
      );
    }
  }

  if (ext === '.js' || ext === '.mjs' || ext === '.cjs' || ext === '.ts' || ext === '.mts') {
    try {
      const fileUrl = `${pathToFileURL(absolutePath).href}?t=${Date.now()}`;
      const imported = (await import(fileUrl)) as { default?: unknown };
      const value = imported.default ?? imported;
      return typeof value === 'function' ? await (value as () => Promise<unknown>)() : value;
    } catch (error) {
      const hint =
        ext === '.ts' || ext === '.mts'
          ? ' To load TypeScript config files directly, run Node 22.6+ with --experimental-strip-types or execute via tsx, or use mcp-probe.config.json / .js.'
          : '';
      throw new ConfigurationError(
        `Failed to load configuration module "${absolutePath}": ${getErrorMessage(error)}.${hint}`,
        { filePath: absolutePath },
        error,
      );
    }
  }

  throw new ConfigurationError(
    `Unsupported configuration file extension "${ext}". Supported formats: .json, .js, .mjs, .ts`,
    { filePath: absolutePath, ext },
  );
};

export const findDefaultConfigFile = async (cwd = process.cwd()): Promise<string | null> => {
  for (const filename of DEFAULT_CONFIG_FILENAMES) {
    const candidate = path.resolve(cwd, filename);
    if (await fileExists(candidate)) {
      return candidate;
    }
  }
  return null;
};

export const loadConfigFile = async (filePath: string): Promise<LoadedConfigResult> => {
  const absolutePath = path.resolve(filePath);
  const raw = await loadRawModuleOrJson(absolutePath);
  const config = validateProbeConfig(raw);
  return {
    filePath: absolutePath,
    config,
    raw: (typeof raw === 'object' && raw !== null ? raw : {}) as Record<string, unknown>,
  };
};

export const loadTestSuiteFile = async (filePath: string): Promise<LoadedTestSuiteResult> => {
  const absolutePath = path.resolve(filePath);
  const raw = await loadRawModuleOrJson(absolutePath);
  const validated = validateTestSuiteConfig(raw);
  const { server, ...suite } = validated;
  return {
    filePath: absolutePath,
    suite,
    server,
    raw: (typeof raw === 'object' && raw !== null ? raw : {}) as Record<string, unknown>,
  };
};

export const loadMcpClientConfigFile = async (
  filePath: string,
): Promise<LoadedMcpClientConfigResult> => {
  const absolutePath = path.resolve(filePath);
  const raw = await loadRawModuleOrJson(absolutePath);
  const config = validateMcpClientConfig(raw);
  return {
    filePath: absolutePath,
    config,
    serverNames: Object.keys(config.mcpServers),
    raw: (typeof raw === 'object' && raw !== null ? raw : {}) as Record<string, unknown>,
  };
};

export const resolveServerFromMcpClientConfig = (
  loaded: LoadedMcpClientConfigResult,
  serverName?: string,
  timeoutMs?: number,
): { name: string; transport: TransportConfig } => {
  const names = loaded.serverNames;
  if (names.length === 0) {
    throw new ConfigurationError(`No servers defined in "mcpServers" inside "${loaded.filePath}".`);
  }

  const chosenName = serverName ?? (names.length === 1 ? names[0] : undefined);
  if (!chosenName) {
    throw new ConfigurationError(
      `Multiple servers found in "${loaded.filePath}" (${names.join(', ')}). Specify one with --server <name>.`,
    );
  }

  const entry = loaded.config.mcpServers[chosenName];
  if (!entry) {
    throw new ConfigurationError(
      `Server "${chosenName}" not found in "${loaded.filePath}". Available: ${names.join(', ')}.`,
    );
  }

  return {
    name: chosenName,
    transport: mcpClientEntryToTransport(entry, timeoutMs),
  };
};

export const defineConfig = (config: MCPProbeConfig): MCPProbeConfig =>
  validateProbeConfig(config);
