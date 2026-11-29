import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import {
  LATEST_PROTOCOL_VERSION,
  SUPPORTED_PROTOCOL_VERSIONS,
  type ClientCapabilities,
} from '@modelcontextprotocol/sdk/types.js';
import type { TransportConfig } from '../types/config.js';
import type {
  ConnectionDiagnostics,
  ConnectionEventListener,
  ConnectionLifecycleEvent,
  ConnectionState,
  ProtocolInfo,
} from '../types/connection.js';
import {
  ConfigurationError,
  ConnectionError,
  SecurityPolicyError,
  TimeoutError,
  getErrorMessage,
} from '../utils/errors.js';
import { createLogger, type Logger } from '../utils/logger.js';
import { redactCliArgs, redactTextSecrets, redactUrlSecrets } from '../utils/redact.js';
import { roundMetric } from '../utils/stats.js';
import { sleep, withTimeout } from '../utils/timeout.js';
import { PACKAGE_NAME, PACKAGE_VERSION } from '../utils/version.js';
import { createTransport, type CreatedTransport } from './transport-factory.js';

export interface ConnectionManagerOptions {
  transport: TransportConfig;
  clientInfo?: {
    name: string;
    version: string;
  };
  clientCapabilities?: ClientCapabilities;
  timeoutMs?: number;
  maxStderrLines?: number;
  logger?: Logger;
}

const DEFAULT_TIMEOUT_MS = 15_000;
const DEFAULT_MAX_STDERR_LINES = 200;

export class ConnectionManager {
  private readonly config: TransportConfig;
  private readonly clientInfo: { name: string; version: string };
  private readonly clientCapabilities: ClientCapabilities;
  private readonly timeoutMs: number;
  private readonly maxStderrLines: number;
  private readonly logger: Logger;

  private client: Client | null = null;
  private activeTransport: CreatedTransport | null = null;
  private state: ConnectionState = 'disconnected';
  private connectedAt?: string;
  private closedAt?: string;
  private connectionTimeMs = 0;
  private initializationTimeMs = 0;
  private protocolInfo?: ProtocolInfo;
  private reconnectAttempts = 0;
  private lastError?: string;
  private unexpectedClose = false;
  private intentionalClose = false;
  private readonly stderrLines: string[] = [];
  private readonly events: ConnectionLifecycleEvent[] = [];
  private readonly listeners = new Set<ConnectionEventListener>();

  constructor(options: ConnectionManagerOptions) {
    this.config = options.transport;
    this.clientInfo = options.clientInfo ?? {
      name: PACKAGE_NAME,
      version: PACKAGE_VERSION,
    };
    this.clientCapabilities = options.clientCapabilities ?? {};
    this.timeoutMs =
      options.timeoutMs ??
      (options.transport.type === 'stdio'
        ? (options.transport.startupTimeoutMs ?? DEFAULT_TIMEOUT_MS)
        : options.transport.type === 'http'
          ? (options.transport.timeoutMs ?? DEFAULT_TIMEOUT_MS)
          : DEFAULT_TIMEOUT_MS);
    this.maxStderrLines = options.maxStderrLines ?? DEFAULT_MAX_STDERR_LINES;
    this.logger = options.logger ?? createLogger();
  }

  public onEvent(listener: ConnectionEventListener): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  public getState(): ConnectionState {
    return this.state;
  }

  public isConnected(): boolean {
    return this.state === 'connected' && this.client !== null;
  }

  public hadUnexpectedClose(): boolean {
    return this.unexpectedClose;
  }

  public getClient(): Client {
    if (!this.client || this.state !== 'connected') {
      throw new ConnectionError('MCP client is not connected. Call connect() first.');
    }
    return this.client;
  }

  public getProtocolInfo(): ProtocolInfo | undefined {
    return this.protocolInfo;
  }

  public getTarget(): string {
    if (this.activeTransport) {
      return this.activeTransport.target;
    }
    if (this.config.type === 'stdio') {
      return [
        redactTextSecrets(this.config.command),
        ...redactCliArgs(this.config.args ?? []),
      ].join(' ');
    }
    if (this.config.type === 'http') {
      return redactUrlSecrets(this.config.url);
    }
    return redactTextSecrets(
      this.config.label ?? this.config.modulePath ?? 'in-memory://local-server',
    );
  }

  public async connect(): Promise<ConnectionDiagnostics> {
    if (this.state === 'connected' && this.client) {
      return this.getDiagnostics();
    }

    this.intentionalClose = false;
    this.unexpectedClose = false;
    this.lastError = undefined;
    this.setState('connecting', `Connecting via ${this.config.type} to ${this.getTarget()}`);

    const connectStart = performance.now();

    try {
      const created = await createTransport(this.config);
      this.activeTransport = created;
      this.attachTransportHandlers(created);

      const sdkClient = new Client(this.clientInfo, {
        capabilities: this.clientCapabilities,
      });

      const initStart = performance.now();
      await withTimeout(
        async (signal) => {
          await sdkClient.connect(created.transport, {
            signal,
            timeout: this.timeoutMs,
          });
        },
        this.timeoutMs,
        `MCP ${this.config.type} initialization`,
      );
      const initEnd = performance.now();

      this.client = sdkClient;
      this.connectionTimeMs = roundMetric(initEnd - connectStart);
      this.initializationTimeMs = roundMetric(initEnd - initStart);
      this.connectedAt = new Date().toISOString();
      this.protocolInfo = this.buildProtocolInfo(sdkClient, created);

      this.setState('connected', `Connected to MCP server (${this.protocolInfo.serverInfo?.name ?? 'unknown'})`, {
        durationMs: this.connectionTimeMs,
      });

      return this.getDiagnostics();
    } catch (error) {
      const message = getErrorMessage(error);
      this.lastError = redactTextSecrets(message);
      this.setState('error', `Connection failed: ${this.lastError}`, { error: this.lastError });
      await this.forceCleanup();

      if (
        error instanceof TimeoutError ||
        error instanceof SecurityPolicyError ||
        error instanceof ConfigurationError
      ) {
        throw error;
      }
      throw new ConnectionError(
        `Failed to connect to MCP server (${this.config.type}): ${this.lastError}`,
        {
          transportType: this.config.type,
          target: this.getTarget(),
          stderrTail: this.stderrLines.slice(-10),
        },
        error,
      );
    }
  }

  public async reconnect(maxAttempts?: number, delayMs?: number): Promise<ConnectionDiagnostics> {
    const retries =
      maxAttempts ??
      (this.config.type === 'http' ? (this.config.maxRetries ?? 2) : 1);
    const backoffBase =
      delayMs ??
      (this.config.type === 'http' ? (this.config.retryDelayMs ?? 500) : 500);

    await this.close();

    let lastErr: unknown;
    for (let attempt = 1; attempt <= retries; attempt += 1) {
      this.reconnectAttempts += 1;
      this.emit({
        type: 'reconnecting',
        timestamp: new Date().toISOString(),
        state: 'reconnecting',
        attempt,
        message: `Reconnect attempt ${attempt}/${retries}`,
      });
      this.state = 'reconnecting';

      try {
        return await this.connect();
      } catch (error) {
        lastErr = error;
        if (attempt < retries) {
          await sleep(backoffBase * attempt);
        }
      }
    }

    throw new ConnectionError(
      `Failed to reconnect after ${retries} attempt(s): ${getErrorMessage(lastErr)}`,
      { attempts: retries, target: this.getTarget() },
      lastErr,
    );
  }

  public async ping(timeoutMs?: number): Promise<{ ok: boolean; durationMs: number; error?: string }> {
    const client = this.getClient();
    const effectiveTimeout = timeoutMs ?? this.timeoutMs;
    const start = performance.now();

    try {
      await withTimeout(
        async (signal) => {
          await client.ping({ signal, timeout: effectiveTimeout });
        },
        effectiveTimeout,
        'MCP ping',
      );
      const durationMs = roundMetric(performance.now() - start);
      this.emit({
        type: 'health_check',
        timestamp: new Date().toISOString(),
        state: this.state,
        durationMs,
        message: `Ping succeeded in ${durationMs}ms`,
      });
      return { ok: true, durationMs };
    } catch (error) {
      const durationMs = roundMetric(performance.now() - start);
      const errMsg = redactTextSecrets(getErrorMessage(error));
      this.emit({
        type: 'health_check',
        timestamp: new Date().toISOString(),
        state: this.state,
        durationMs,
        error: errMsg,
        message: `Ping failed: ${errMsg}`,
      });
      return { ok: false, durationMs, error: errMsg };
    }
  }

  public async close(): Promise<void> {
    if (this.state === 'disconnected' && !this.client && !this.activeTransport) {
      return;
    }

    this.intentionalClose = true;
    this.state = 'closing';

    try {
      if (this.activeTransport?.httpTransport && this.activeTransport.httpTransport.sessionId) {
        try {
          await this.activeTransport.httpTransport.terminateSession();
        } catch {
          // Best-effort HTTP session termination; servers may not support DELETE session termination
        }
      }

      if (this.client) {
        await this.client.close();
      } else if (this.activeTransport) {
        await this.activeTransport.transport.close();
      }

      if (this.activeTransport?.inMemoryServer?.close) {
        await this.activeTransport.inMemoryServer.close();
      } else if (this.activeTransport?.inMemoryServerTransport) {
        await this.activeTransport.inMemoryServerTransport.close();
      }
    } catch (error) {
      this.logger.debug(`Error during graceful MCP close: ${getErrorMessage(error)}`);
    } finally {
      this.client = null;
      this.activeTransport = null;
      this.closedAt = new Date().toISOString();
      this.setState('disconnected', 'Disconnected cleanly');
    }
  }

  public getDiagnostics(): ConnectionDiagnostics {
    return {
      transportType: this.config.type,
      target: this.getTarget(),
      state: this.state,
      connectedAt: this.connectedAt,
      closedAt: this.closedAt,
      connectionTimeMs: this.connectionTimeMs,
      initializationTimeMs: this.initializationTimeMs,
      protocol: this.protocolInfo,
      pid: this.activeTransport?.stdioTransport?.pid ?? undefined,
      sessionId: this.activeTransport?.httpTransport?.sessionId,
      reconnectAttempts: this.reconnectAttempts,
      stderrLines: [...this.stderrLines],
      lastError: this.lastError,
      events: [...this.events],
    };
  }

  private buildProtocolInfo(sdkClient: Client, created: CreatedTransport): ProtocolInfo {
    const negotiatedVersion =
      created.httpTransport?.protocolVersion ?? LATEST_PROTOCOL_VERSION;
    const supportedVersions = [...SUPPORTED_PROTOCOL_VERSIONS];
    const isSupportedVersion = supportedVersions.includes(negotiatedVersion);

    return {
      negotiatedVersion,
      supportedVersions,
      isSupportedVersion,
      serverInfo: sdkClient.getServerVersion(),
      serverCapabilities: sdkClient.getServerCapabilities(),
      clientCapabilities: this.clientCapabilities,
      instructions: sdkClient.getInstructions(),
    };
  }

  private attachTransportHandlers(created: CreatedTransport): void {
    created.transport.onerror = (error: Error) => {
      const sanitized = redactTextSecrets(error.message);
      this.lastError = sanitized;
      this.emit({
        type: 'error',
        timestamp: new Date().toISOString(),
        state: this.state,
        error: sanitized,
        message: `Transport error: ${sanitized}`,
      });
    };

    created.transport.onclose = () => {
      if (!this.intentionalClose && this.state === 'connected') {
        this.unexpectedClose = true;
        this.state = 'disconnected';
        this.closedAt = new Date().toISOString();
        this.emit({
          type: 'disconnected',
          timestamp: new Date().toISOString(),
          state: 'disconnected',
          message: 'Transport closed unexpectedly',
        });
      }
    };

    const stderrStream = created.stdioTransport?.stderr;
    if (stderrStream) {
      let buffer = '';
      stderrStream.on('data', (chunk: Buffer | string) => {
        buffer += chunk.toString();
        const lines = buffer.split(/\r?\n/);
        buffer = lines.pop() ?? '';
        for (const line of lines) {
          if (line.length === 0) continue;
          const redacted = redactTextSecrets(line);
          this.pushStderrLine(redacted);
        }
      });
      stderrStream.on('end', () => {
        if (buffer.length > 0) {
          this.pushStderrLine(redactTextSecrets(buffer));
          buffer = '';
        }
      });
    }
  }

  private pushStderrLine(line: string): void {
    this.stderrLines.push(line);
    if (this.stderrLines.length > this.maxStderrLines) {
      this.stderrLines.shift();
    }
    this.emit({
      type: 'stderr',
      timestamp: new Date().toISOString(),
      state: this.state,
      message: line,
    });
  }

  private async forceCleanup(): Promise<void> {
    try {
      if (this.client) {
        await this.client.close();
      } else if (this.activeTransport) {
        await this.activeTransport.transport.close();
      }
    } catch {
      // Ignore cleanup failures after a failed connect
    } finally {
      this.client = null;
      this.activeTransport = null;
    }
  }

  private setState(
    nextState: ConnectionState,
    message: string,
    extra?: { error?: string; durationMs?: number },
  ): void {
    this.state = nextState;
    const eventType: ConnectionLifecycleEvent['type'] =
      nextState === 'connecting'
        ? 'connecting'
        : nextState === 'connected'
          ? 'connected'
          : nextState === 'reconnecting'
            ? 'reconnecting'
            : nextState === 'error'
              ? 'error'
              : 'disconnected';

    this.emit({
      type: eventType,
      timestamp: new Date().toISOString(),
      state: nextState,
      message,
      error: extra?.error,
      durationMs: extra?.durationMs,
    });
  }

  private emit(event: ConnectionLifecycleEvent): void {
    this.events.push(event);
    for (const listener of this.listeners) {
      try {
        listener(event);
      } catch {
        // Isolate user listener failures
      }
    }
  }
}
