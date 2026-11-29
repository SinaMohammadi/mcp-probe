export class MCPProbeError extends Error {
  public readonly code: string;
  public readonly details?: Record<string, unknown>;

  constructor(code: string, message: string, options?: { cause?: unknown; details?: Record<string, unknown> }) {
    super(message, options?.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = 'MCPProbeError';
    this.code = code;
    this.details = options?.details;
  }
}

export class ConfigurationError extends MCPProbeError {
  constructor(message: string, details?: Record<string, unknown>, cause?: unknown) {
    super('CONFIGURATION_ERROR', message, { details, cause });
    this.name = 'ConfigurationError';
  }
}

export class ConnectionError extends MCPProbeError {
  constructor(message: string, details?: Record<string, unknown>, cause?: unknown) {
    super('CONNECTION_ERROR', message, { details, cause });
    this.name = 'ConnectionError';
  }
}

export class TimeoutError extends MCPProbeError {
  public readonly timeoutMs: number;

  constructor(message: string, timeoutMs: number, details?: Record<string, unknown>) {
    super('TIMEOUT_ERROR', message, { details: { ...details, timeoutMs } });
    this.name = 'TimeoutError';
    this.timeoutMs = timeoutMs;
  }
}

export class SecurityPolicyError extends MCPProbeError {
  constructor(message: string, details?: Record<string, unknown>) {
    super('SECURITY_POLICY_ERROR', message, { details });
    this.name = 'SecurityPolicyError';
  }
}

export class ProtocolError extends MCPProbeError {
  constructor(message: string, details?: Record<string, unknown>, cause?: unknown) {
    super('PROTOCOL_ERROR', message, { details, cause });
    this.name = 'ProtocolError';
  }
}

export const getErrorMessage = (error: unknown): string => {
  if (error instanceof Error) {
    return error.message;
  }
  if (typeof error === 'string') {
    return error;
  }
  try {
    return JSON.stringify(error);
  } catch {
    return String(error);
  }
};
