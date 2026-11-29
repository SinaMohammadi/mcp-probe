import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import type { MCPClient } from '../client/mcp-client.js';
import { DiscoveryEngine } from '../discovery/discovery-engine.js';
import type { ToolInventoryItem } from '../types/discovery.js';
import type { ObservedRuntimeSample } from '../types/security.js';
import type {
  ToolTestCase,
  ToolTestCaseResult,
  ToolTestRunAttempt,
  ToolTestSuite,
  ToolTestSuiteReport,
} from '../types/testing.js';
import { TimeoutError, getErrorMessage } from '../utils/errors.js';
import { redactDeep, redactTextSecrets } from '../utils/redact.js';
import { roundMetric } from '../utils/stats.js';
import { SchemaValidator } from '../validation/schema-validator.js';
import {
  estimateResultBytes,
  evaluateTestAssertions,
  extractResultText,
} from './assertions.js';

const DESTRUCTIVE_TOOL_NAME_REGEX =
  /(^|[_.-])(delete|remove|destroy|drop|purge|wipe|truncate|kill|terminate|shutdown|format|reset|rm|exec|shell|bash|powershell|cmd)($|[_.-])/i;

export interface MCPTestRunnerOptions {
  safeMode?: boolean;
  defaultTimeoutMs?: number;
  validateInputsBeforeRun?: boolean;
}

export const isPotentiallyDestructiveTool = (tool: ToolInventoryItem): boolean => {
  if (tool.annotations?.destructiveHint === true) return true;
  if (tool.annotations?.readOnlyHint === true) return false;
  return DESTRUCTIVE_TOOL_NAME_REGEX.test(tool.name);
};

export class MCPTestRunner {
  private readonly client: MCPClient;
  private readonly schemaValidator: SchemaValidator;
  private readonly defaultSafeMode: boolean;
  private readonly defaultTimeoutMs: number;
  private readonly validateInputsBeforeRun: boolean;
  private readonly observedSamples: ObservedRuntimeSample[] = [];

  constructor(client: MCPClient, options: MCPTestRunnerOptions = {}) {
    this.client = client;
    this.schemaValidator = new SchemaValidator();
    this.defaultSafeMode = options.safeMode ?? true;
    this.defaultTimeoutMs = options.defaultTimeoutMs ?? 15_000;
    this.validateInputsBeforeRun = options.validateInputsBeforeRun ?? true;
  }

  public getObservedRuntimeSamples(): ObservedRuntimeSample[] {
    return [...this.observedSamples];
  }

  public clearObservedRuntimeSamples(): void {
    this.observedSamples.length = 0;
  }

  public async runSuite(
    suite: ToolTestSuite,
    discoveredTools?: readonly ToolInventoryItem[],
  ): Promise<ToolTestSuiteReport> {
    const startedAt = new Date().toISOString();
    const suiteStart = performance.now();
    const safeMode = suite.safeMode ?? this.defaultSafeMode;
    const defaultTimeout = suite.defaultTimeoutMs ?? this.defaultTimeoutMs;

    const toolList = discoveredTools ?? (await this.discoverToolMap());
    const toolMap = new Map<string, ToolInventoryItem>();
    for (const tool of toolList) {
      toolMap.set(tool.name, tool);
    }

    const results: ToolTestCaseResult[] = [];

    for (let index = 0; index < suite.tests.length; index += 1) {
      const testCase = suite.tests[index];
      if (!testCase) continue;

      const caseResult = await this.runTestCase(
        testCase,
        index,
        toolMap,
        safeMode,
        defaultTimeout,
      );
      results.push(caseResult);

      if (suite.stopOnFailure && (caseResult.status === 'failed' || caseResult.status === 'blocked')) {
        break;
      }
    }

    const passed = results.filter((r) => r.status === 'passed').length;
    const failed = results.filter((r) => r.status === 'failed').length;
    const skipped = results.filter((r) => r.status === 'skipped').length;
    const blocked = results.filter((r) => r.status === 'blocked').length;

    return {
      suiteName: suite.name ?? 'MCP Tool Test Suite',
      startedAt,
      finishedAt: new Date().toISOString(),
      durationMs: roundMetric(performance.now() - suiteStart),
      safeMode,
      total: results.length,
      passed,
      failed,
      skipped,
      blocked,
      success: failed === 0 && blocked === 0,
      results,
    };
  }

  private async discoverToolMap(): Promise<ToolInventoryItem[]> {
    const engine = new DiscoveryEngine(this.client);
    const discovery = await engine.discover({
      discoverTools: true,
      discoverResources: false,
      discoverPrompts: false,
    });
    return discovery.tools.items;
  }

  private async runTestCase(
    testCase: ToolTestCase,
    index: number,
    toolMap: Map<string, ToolInventoryItem>,
    safeMode: boolean,
    defaultTimeoutMs: number,
  ): Promise<ToolTestCaseResult> {
    const id = testCase.id ?? `test-${index + 1}`;
    const name = testCase.name ?? `${testCase.tool} #${index + 1}`;

    if (testCase.skip) {
      return {
        id,
        name,
        tool: testCase.tool,
        status: 'skipped',
        skipReason: 'Marked as skip: true in test configuration.',
        durationMs: 0,
        iterations: 0,
        passedIterations: 0,
        failedIterations: 0,
        inputValidationErrors: [],
        attempts: [],
        assertions: [],
      };
    }

    const tool = toolMap.get(testCase.tool);
    if (!tool) {
      return {
        id,
        name,
        tool: testCase.tool,
        status: 'failed',
        durationMs: 0,
        iterations: 0,
        passedIterations: 0,
        failedIterations: 1,
        inputValidationErrors: [],
        attempts: [],
        assertions: [
          {
            name: 'tool.exists',
            passed: false,
            expected: testCase.tool,
            actual: 'not discovered',
            message: `Tool "${testCase.tool}" was not discovered on the MCP server.`,
          },
        ],
      };
    }

    if (safeMode && isPotentiallyDestructiveTool(tool) && !testCase.allowDestructive) {
      return {
        id,
        name,
        tool: testCase.tool,
        status: 'blocked',
        skipReason:
          `Safe mode blocked potentially destructive tool "${tool.name}". Set allowDestructive: true on the test case to explicitly authorize execution.`,
        durationMs: 0,
        iterations: 0,
        passedIterations: 0,
        failedIterations: 0,
        inputValidationErrors: [],
        attempts: [],
        assertions: [],
      };
    }

    const payload = testCase.input ?? {};
    const inputValidationErrors: string[] = [];
    const expectsFailure = testCase.expect?.success === false || testCase.expect?.isError === true;

    if (this.validateInputsBeforeRun) {
      const validation = this.schemaValidator.validateToolInput(tool, payload);
      if (!validation.valid) {
        for (const issue of validation.issues) {
          inputValidationErrors.push(`${issue.path}: ${issue.message}`);
        }
        // Fail fast on invalid input unless the test specifically tests error handling
        if (!expectsFailure) {
          return {
            id,
            name,
            tool: testCase.tool,
            status: 'failed',
            durationMs: 0,
            iterations: 0,
            passedIterations: 0,
            failedIterations: 1,
            inputValidationErrors,
            attempts: [],
            assertions: [
              {
                name: 'input.schemaValidation',
                passed: false,
                expected: 'valid input matching tool inputSchema',
                actual: inputValidationErrors,
                message: `Input failed schema validation: ${inputValidationErrors.join('; ')}`,
              },
            ],
          };
        }
      }
    }

    const repeatCount = Math.max(1, testCase.repeat ?? 1);
    const timeoutMs = testCase.timeoutMs ?? defaultTimeoutMs;
    const attempts: ToolTestRunAttempt[] = [];
    const caseStart = performance.now();

    for (let iteration = 1; iteration <= repeatCount; iteration += 1) {
      const attemptStart = performance.now();
      let timedOut = false;
      let errorMsg: string | undefined;
      let callResult: CallToolResult | undefined;

      try {
        callResult = await this.client.callTool(testCase.tool, payload, timeoutMs);
      } catch (error) {
        timedOut = error instanceof TimeoutError;
        errorMsg = getErrorMessage(error);
      }

      const durationMs = roundMetric(performance.now() - attemptStart);
      const responseBytes = estimateResultBytes(callResult);
      const responseText = extractResultText(callResult);

      this.observedSamples.push({
        toolName: testCase.tool,
        responseText: responseText || undefined,
        errorMessage: errorMsg,
      });

      const assertions = evaluateTestAssertions({
        testCase,
        tool,
        durationMs,
        timedOut,
        error: errorMsg,
        result: callResult,
      });

      const passed = assertions.every((a) => a.passed);
      const sanitizedError = errorMsg ? redactTextSecrets(errorMsg) : undefined;
      const sanitizedResult = callResult ? redactDeep(callResult) : undefined;
      const sanitizedAssertions = redactDeep(assertions);

      attempts.push({
        iteration,
        passed,
        durationMs,
        responseBytes,
        timedOut,
        error: sanitizedError,
        result: sanitizedResult,
        assertions: sanitizedAssertions,
      });
    }

    const passedIterations = attempts.filter((a) => a.passed).length;
    const failedIterations = attempts.length - passedIterations;
    const lastAttempt = attempts[attempts.length - 1];

    return {
      id,
      name,
      tool: testCase.tool,
      status: failedIterations === 0 ? 'passed' : 'failed',
      durationMs: roundMetric(performance.now() - caseStart),
      iterations: attempts.length,
      passedIterations,
      failedIterations,
      inputValidationErrors,
      attempts,
      assertions: lastAttempt?.assertions ?? [],
    };
  }
}
