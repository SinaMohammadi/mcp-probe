import type { TransportType } from './config.js';

export type HealthStatus = 'healthy' | 'degraded' | 'unhealthy';

export interface HealthCheckItem {
  name: string;
  status: HealthStatus;
  durationMs: number;
  message: string;
  details?: Record<string, unknown>;
}

export interface HealthReport {
  checkedAt: string;
  status: HealthStatus;
  totalDurationMs: number;
  target: string;
  transportType: TransportType;
  protocolVersion?: string;
  serverName?: string;
  serverVersion?: string;
  checks: HealthCheckItem[];
  unexpectedExit: boolean;
}
