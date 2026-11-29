import { redactTextSecrets } from './redact.js';

export type LogLevel = 'silent' | 'error' | 'warn' | 'info' | 'debug';

const LEVEL_WEIGHT: Record<LogLevel, number> = {
  silent: 0,
  error: 1,
  warn: 2,
  info: 3,
  debug: 4,
};

export interface Logger {
  error: (message: string, meta?: Record<string, unknown>) => void;
  warn: (message: string, meta?: Record<string, unknown>) => void;
  info: (message: string, meta?: Record<string, unknown>) => void;
  debug: (message: string, meta?: Record<string, unknown>) => void;
}

export class ConsoleLogger implements Logger {
  private readonly level: LogLevel;

  constructor(level: LogLevel = 'warn') {
    this.level = level;
  }

  private shouldLog(targetLevel: LogLevel): boolean {
    return LEVEL_WEIGHT[targetLevel] <= LEVEL_WEIGHT[this.level];
  }

  private format(level: string, message: string, meta?: Record<string, unknown>): string {
    const cleanMessage = redactTextSecrets(message);
    if (!meta || Object.keys(meta).length === 0) {
      return `[mcp-probe:${level}] ${cleanMessage}`;
    }
    const cleanMeta = redactTextSecrets(JSON.stringify(meta));
    return `[mcp-probe:${level}] ${cleanMessage} ${cleanMeta}`;
  }

  public error(message: string, meta?: Record<string, unknown>): void {
    if (!this.shouldLog('error')) return;
    process.stderr.write(`${this.format('error', message, meta)}\n`);
  }

  public warn(message: string, meta?: Record<string, unknown>): void {
    if (!this.shouldLog('warn')) return;
    process.stderr.write(`${this.format('warn', message, meta)}\n`);
  }

  public info(message: string, meta?: Record<string, unknown>): void {
    if (!this.shouldLog('info')) return;
    process.stderr.write(`${this.format('info', message, meta)}\n`);
  }

  public debug(message: string, meta?: Record<string, unknown>): void {
    if (!this.shouldLog('debug')) return;
    process.stderr.write(`${this.format('debug', message, meta)}\n`);
  }
}

export const createLogger = (options?: { verbose?: boolean; quiet?: boolean }): Logger => {
  if (options?.quiet) return new ConsoleLogger('silent');
  if (options?.verbose) return new ConsoleLogger('debug');
  return new ConsoleLogger('warn');
};
