import type { ClientCapabilities, Implementation, ServerCapabilities } from '@modelcontextprotocol/sdk/types.js';
import type { TransportType } from './config.js';

export type ConnectionState =
  | 'disconnected'
  | 'connecting'
  | 'connected'
  | 'reconnecting'
  | 'closing'
  | 'error';

export interface ConnectionLifecycleEvent {
  type:
    | 'connecting'
    | 'connected'
    | 'reconnecting'
    | 'disconnected'
    | 'error'
    | 'stderr'
    | 'health_check';
  timestamp: string;
  state: ConnectionState;
  message?: string;
  error?: string;
  attempt?: number;
  durationMs?: number;
}

export interface ProtocolInfo {
  negotiatedVersion: string;
  supportedVersions: readonly string[];
  isSupportedVersion: boolean;
  serverInfo?: Implementation;
  serverCapabilities?: ServerCapabilities;
  clientCapabilities: ClientCapabilities;
  instructions?: string;
}

export interface ConnectionDiagnostics {
  transportType: TransportType;
  target: string;
  state: ConnectionState;
  connectedAt?: string;
  closedAt?: string;
  connectionTimeMs: number;
  initializationTimeMs: number;
  protocol?: ProtocolInfo;
  pid?: number | null;
  sessionId?: string;
  reconnectAttempts: number;
  stderrLines: string[];
  lastError?: string;
  events: ConnectionLifecycleEvent[];
}

export type ConnectionEventListener = (event: ConnectionLifecycleEvent) => void;
