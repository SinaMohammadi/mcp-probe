import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';

export interface ToolTestExpectation {
  success?: boolean;
  isError?: boolean;
  containsText?: string | string[];
  notContainsText?: string | string[];
  matchesRegex?: string;
  equalsJson?: unknown;
  structuredContentMatches?: Record<string, unknown>;
  maxDurationMs?: number;
  errorContains?: string;
  validateOutputSchema?: boolean;
}

export interface ToolTestCase {
  id?: string;
  name?: string;
  description?: string;
  tool: string;
  input?: Record<string, unknown>;
  expect?: ToolTestExpectation;
  timeoutMs?: number;
  repeat?: number;
  allowDestructive?: boolean;
  skip?: boolean;
  tags?: string[];
  baselineDurationMs?: number;
  maxRegressionFactor?: number;
}

export interface ToolTestSuite {
  name?: string;
  description?: string;
  safeMode?: boolean;
  defaultTimeoutMs?: number;
  stopOnFailure?: boolean;
  tests: ToolTestCase[];
}

export interface AssertionResult {
  name: string;
  passed: boolean;
  expected?: unknown;
  actual?: unknown;
  message: string;
}

export interface ToolTestRunAttempt {
  iteration: number;
  passed: boolean;
  durationMs: number;
  responseBytes: number;
  timedOut: boolean;
  error?: string;
  result?: CallToolResult;
  assertions: AssertionResult[];
}

export interface ToolTestCaseResult {
  id: string;
  name: string;
  tool: string;
  status: 'passed' | 'failed' | 'skipped' | 'blocked';
  skipReason?: string;
  durationMs: number;
  iterations: number;
  passedIterations: number;
  failedIterations: number;
  inputValidationErrors: string[];
  attempts: ToolTestRunAttempt[];
  assertions: AssertionResult[];
}

export interface ToolTestSuiteReport {
  suiteName: string;
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  safeMode: boolean;
  total: number;
  passed: number;
  failed: number;
  skipped: number;
  blocked: number;
  success: boolean;
  results: ToolTestCaseResult[];
}
