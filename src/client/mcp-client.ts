import type {
  CallToolResult,
  GetPromptResult,
  Prompt,
  ReadResourceResult,
  Resource,
  ResourceTemplate,
  Tool,
} from '@modelcontextprotocol/sdk/types.js';
import type { TransportConfig } from '../types/config.js';
import type {
  ConnectionDiagnostics,
  ConnectionEventListener,
  ProtocolInfo,
} from '../types/connection.js';
import { ConnectionManager, type ConnectionManagerOptions } from '../connection/connection-manager.js';
import { ProtocolError, TimeoutError, getErrorMessage } from '../utils/errors.js';
import { withTimeout } from '../utils/timeout.js';

export interface MCPClientOptions extends ConnectionManagerOptions {
  requestTimeoutMs?: number;
}

const DEFAULT_REQUEST_TIMEOUT_MS = 30_000;
const MAX_PAGINATION_PAGES = 100;

export class MCPClient {
  private readonly manager: ConnectionManager;
  private readonly transportConfig: TransportConfig;
  private readonly requestTimeoutMs: number;

  constructor(options: MCPClientOptions) {
    this.transportConfig = options.transport;
    this.requestTimeoutMs = options.requestTimeoutMs ?? options.timeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
    this.manager = new ConnectionManager(options);
  }

  public onEvent(listener: ConnectionEventListener): () => void {
    return this.manager.onEvent(listener);
  }

  public getTransportConfig(): TransportConfig {
    return this.transportConfig;
  }

  public isConnected(): boolean {
    return this.manager.isConnected();
  }

  public hadUnexpectedClose(): boolean {
    return this.manager.hadUnexpectedClose();
  }

  public async connect(): Promise<ConnectionDiagnostics> {
    return this.manager.connect();
  }

  public async reconnect(maxAttempts?: number, delayMs?: number): Promise<ConnectionDiagnostics> {
    return this.manager.reconnect(maxAttempts, delayMs);
  }

  public async close(): Promise<void> {
    await this.manager.close();
  }

  public getDiagnostics(): ConnectionDiagnostics {
    return this.manager.getDiagnostics();
  }

  public getProtocolInfo(): ProtocolInfo | undefined {
    return this.manager.getProtocolInfo();
  }

  public async ping(timeoutMs?: number): Promise<{ ok: boolean; durationMs: number; error?: string }> {
    return this.manager.ping(timeoutMs ?? this.requestTimeoutMs);
  }

  public async listTools(timeoutMs?: number): Promise<Tool[]> {
    const client = this.manager.getClient();
    const effectiveTimeout = timeoutMs ?? this.requestTimeoutMs;
    const tools: Tool[] = [];
    let cursor: string | undefined;
    const seenCursors = new Set<string>();

    for (let page = 0; page < MAX_PAGINATION_PAGES; page += 1) {
      const response = await withTimeout(
        async (signal) =>
          client.listTools(cursor ? { cursor } : undefined, {
            signal,
            timeout: effectiveTimeout,
          }),
        effectiveTimeout,
        'tools/list',
      );

      if (!Array.isArray(response.tools)) {
        throw new ProtocolError('Malformed tools/list response: "tools" is not an array.');
      }

      tools.push(...response.tools);

      if (!response.nextCursor || seenCursors.has(response.nextCursor)) {
        break;
      }
      seenCursors.add(response.nextCursor);
      cursor = response.nextCursor;
    }

    return tools;
  }

  public async listResources(timeoutMs?: number): Promise<Resource[]> {
    const client = this.manager.getClient();
    const effectiveTimeout = timeoutMs ?? this.requestTimeoutMs;
    const resources: Resource[] = [];
    let cursor: string | undefined;
    const seenCursors = new Set<string>();

    for (let page = 0; page < MAX_PAGINATION_PAGES; page += 1) {
      const response = await withTimeout(
        async (signal) =>
          client.listResources(cursor ? { cursor } : undefined, {
            signal,
            timeout: effectiveTimeout,
          }),
        effectiveTimeout,
        'resources/list',
      );

      if (!Array.isArray(response.resources)) {
        throw new ProtocolError('Malformed resources/list response: "resources" is not an array.');
      }

      resources.push(...response.resources);

      if (!response.nextCursor || seenCursors.has(response.nextCursor)) {
        break;
      }
      seenCursors.add(response.nextCursor);
      cursor = response.nextCursor;
    }

    return resources;
  }

  public async listResourceTemplates(timeoutMs?: number): Promise<ResourceTemplate[]> {
    const client = this.manager.getClient();
    const effectiveTimeout = timeoutMs ?? this.requestTimeoutMs;
    const templates: ResourceTemplate[] = [];
    let cursor: string | undefined;
    const seenCursors = new Set<string>();

    for (let page = 0; page < MAX_PAGINATION_PAGES; page += 1) {
      const response = await withTimeout(
        async (signal) =>
          client.listResourceTemplates(cursor ? { cursor } : undefined, {
            signal,
            timeout: effectiveTimeout,
          }),
        effectiveTimeout,
        'resources/templates/list',
      );

      if (!Array.isArray(response.resourceTemplates)) {
        throw new ProtocolError(
          'Malformed resources/templates/list response: "resourceTemplates" is not an array.',
        );
      }

      templates.push(...response.resourceTemplates);

      if (!response.nextCursor || seenCursors.has(response.nextCursor)) {
        break;
      }
      seenCursors.add(response.nextCursor);
      cursor = response.nextCursor;
    }

    return templates;
  }

  public async listPrompts(timeoutMs?: number): Promise<Prompt[]> {
    const client = this.manager.getClient();
    const effectiveTimeout = timeoutMs ?? this.requestTimeoutMs;
    const prompts: Prompt[] = [];
    let cursor: string | undefined;
    const seenCursors = new Set<string>();

    for (let page = 0; page < MAX_PAGINATION_PAGES; page += 1) {
      const response = await withTimeout(
        async (signal) =>
          client.listPrompts(cursor ? { cursor } : undefined, {
            signal,
            timeout: effectiveTimeout,
          }),
        effectiveTimeout,
        'prompts/list',
      );

      if (!Array.isArray(response.prompts)) {
        throw new ProtocolError('Malformed prompts/list response: "prompts" is not an array.');
      }

      prompts.push(...response.prompts);

      if (!response.nextCursor || seenCursors.has(response.nextCursor)) {
        break;
      }
      seenCursors.add(response.nextCursor);
      cursor = response.nextCursor;
    }

    return prompts;
  }

  public async callTool(
    name: string,
    args: Record<string, unknown> = {},
    timeoutMs?: number,
  ): Promise<CallToolResult> {
    const client = this.manager.getClient();
    const effectiveTimeout = timeoutMs ?? this.requestTimeoutMs;

    try {
      const result = await withTimeout(
        async (signal) =>
          client.callTool(
            { name, arguments: args },
            undefined,
            { signal, timeout: effectiveTimeout },
          ),
        effectiveTimeout,
        `tools/call(${name})`,
      );

      return result as CallToolResult;
    } catch (error) {
      if (error instanceof TimeoutError) {
        throw error;
      }
      throw new ProtocolError(
        `Tool call "${name}" failed: ${getErrorMessage(error)}`,
        { tool: name },
        error,
      );
    }
  }

  public async readResource(uri: string, timeoutMs?: number): Promise<ReadResourceResult> {
    const client = this.manager.getClient();
    const effectiveTimeout = timeoutMs ?? this.requestTimeoutMs;

    return withTimeout(
      async (signal) =>
        client.readResource({ uri }, { signal, timeout: effectiveTimeout }),
      effectiveTimeout,
      `resources/read(${uri})`,
    );
  }

  public async getPrompt(
    name: string,
    args?: Record<string, string>,
    timeoutMs?: number,
  ): Promise<GetPromptResult> {
    const client = this.manager.getClient();
    const effectiveTimeout = timeoutMs ?? this.requestTimeoutMs;

    return withTimeout(
      async (signal) =>
        client.getPrompt({ name, arguments: args }, { signal, timeout: effectiveTimeout }),
      effectiveTimeout,
      `prompts/get(${name})`,
    );
  }
}
