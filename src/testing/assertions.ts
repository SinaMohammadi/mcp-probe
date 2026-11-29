import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import type { ToolInventoryItem } from '../types/discovery.js';
import type { AssertionResult, ToolTestCase } from '../types/testing.js';
import { SchemaValidator } from '../validation/schema-validator.js';

export const extractResultText = (result?: CallToolResult): string => {
  if (!result || !Array.isArray(result.content)) return '';
  const parts: string[] = [];
  for (const item of result.content as unknown[]) {
    if (typeof item === 'object' && item !== null && 'type' in item) {
      const block = item as Record<string, unknown>;
      if (block.type === 'text' && typeof block.text === 'string') {
        parts.push(block.text);
      } else {
        parts.push(JSON.stringify(block));
      }
    }
  }
  return parts.join('\n');
};

export const estimateResultBytes = (result?: CallToolResult): number => {
  if (!result) return 0;
  try {
    return Buffer.byteLength(JSON.stringify(result), 'utf8');
  } catch {
    return 0;
  }
};

const deepMatchSubset = (actual: unknown, expected: unknown): boolean => {
  if (Object.is(actual, expected)) return true;
  if (typeof actual !== typeof expected || actual === null || expected === null) return false;

  if (Array.isArray(expected)) {
    if (!Array.isArray(actual) || actual.length !== expected.length) return false;
    return expected.every((item, idx) => deepMatchSubset(actual[idx], item));
  }

  if (typeof expected === 'object' && typeof actual === 'object') {
    const actualRecord = actual as Record<string, unknown>;
    const expectedRecord = expected as Record<string, unknown>;
    return Object.entries(expectedRecord).every(
      ([key, val]) => key in actualRecord && deepMatchSubset(actualRecord[key], val),
    );
  }

  return false;
};

export interface EvaluateAssertionsInput {
  testCase: ToolTestCase;
  tool?: ToolInventoryItem;
  durationMs: number;
  timedOut: boolean;
  error?: string;
  result?: CallToolResult;
}

export const evaluateTestAssertions = (input: EvaluateAssertionsInput): AssertionResult[] => {
  const { testCase, tool, durationMs, timedOut, error, result } = input;
  const expect = testCase.expect ?? { success: true };
  const assertions: AssertionResult[] = [];
  const resultText = extractResultText(result);
  const toolReturnedError = Boolean(result?.isError);
  const succeeded = !timedOut && !error && !toolReturnedError;

  // Success expectation
  if (expect.success !== undefined) {
    assertions.push({
      name: 'expect.success',
      passed: succeeded === expect.success,
      expected: expect.success,
      actual: succeeded,
      message:
        succeeded === expect.success
          ? `Tool execution success matched (${expect.success}).`
          : `Expected success=${expect.success}, but got success=${succeeded}${error ? ` (${error})` : ''}.`,
    });
  }

  // isError expectation
  if (expect.isError !== undefined) {
    const actualIsError = toolReturnedError || Boolean(error);
    assertions.push({
      name: 'expect.isError',
      passed: actualIsError === expect.isError,
      expected: expect.isError,
      actual: actualIsError,
      message:
        actualIsError === expect.isError
          ? `Error state matched (isError=${expect.isError}).`
          : `Expected isError=${expect.isError}, received ${actualIsError}.`,
    });
  }

  // containsText expectation
  if (expect.containsText !== undefined) {
    const needles = Array.isArray(expect.containsText) ? expect.containsText : [expect.containsText];
    for (const needle of needles) {
      const matched = resultText.includes(needle);
      assertions.push({
        name: `expect.containsText("${needle}")`,
        passed: matched,
        expected: needle,
        actual: resultText.slice(0, 200),
        message: matched
          ? `Output contains "${needle}".`
          : `Expected output to contain "${needle}".`,
      });
    }
  }

  // notContainsText expectation
  if (expect.notContainsText !== undefined) {
    const needles = Array.isArray(expect.notContainsText)
      ? expect.notContainsText
      : [expect.notContainsText];
    for (const needle of needles) {
      const absent = !resultText.includes(needle);
      assertions.push({
        name: `expect.notContainsText("${needle}")`,
        passed: absent,
        expected: `not containing "${needle}"`,
        actual: resultText.slice(0, 200),
        message: absent
          ? `Output does not contain "${needle}".`
          : `Expected output NOT to contain "${needle}".`,
      });
    }
  }

  // matchesRegex expectation
  if (expect.matchesRegex !== undefined) {
    try {
      const regex = new RegExp(expect.matchesRegex);
      const matched = regex.test(resultText);
      assertions.push({
        name: `expect.matchesRegex(/${expect.matchesRegex}/)`,
        passed: matched,
        expected: expect.matchesRegex,
        actual: resultText.slice(0, 200),
        message: matched
          ? `Output matched /${expect.matchesRegex}/.`
          : `Output did not match /${expect.matchesRegex}/.`,
      });
    } catch {
      assertions.push({
        name: 'expect.matchesRegex',
        passed: false,
        expected: expect.matchesRegex,
        actual: 'Invalid RegExp',
        message: `Invalid regular expression in expect.matchesRegex: "${expect.matchesRegex}".`,
      });
    }
  }

  // equalsJson expectation
  if (expect.equalsJson !== undefined) {
    let parsed: unknown;
    let parseError: string | undefined;
    try {
      parsed = JSON.parse(resultText);
    } catch (err) {
      parseError = err instanceof Error ? err.message : String(err);
    }

    const matched = !parseError && deepMatchSubset(parsed, expect.equalsJson);
    assertions.push({
      name: 'expect.equalsJson',
      passed: matched,
      expected: expect.equalsJson,
      actual: parseError ? `JSON parse error: ${parseError}` : parsed,
      message: matched
        ? 'JSON response matched expected structure.'
        : parseError
          ? `Expected valid JSON response, failed to parse: ${parseError}`
          : 'Parsed JSON response did not match expect.equalsJson.',
    });
  }

  // structuredContentMatches expectation
  if (expect.structuredContentMatches !== undefined) {
    const actualStructured = result?.structuredContent;
    const matched =
      actualStructured !== undefined &&
      deepMatchSubset(actualStructured, expect.structuredContentMatches);
    assertions.push({
      name: 'expect.structuredContentMatches',
      passed: matched,
      expected: expect.structuredContentMatches,
      actual: actualStructured,
      message: matched
        ? 'structuredContent matched expected subset.'
        : 'Tool result structuredContent was missing or did not match expected fields.',
    });
  }

  // errorContains expectation
  if (expect.errorContains !== undefined) {
    const errorSurface = [error, resultText].filter(Boolean).join('\n');
    const matched = errorSurface.includes(expect.errorContains);
    assertions.push({
      name: `expect.errorContains("${expect.errorContains}")`,
      passed: matched,
      expected: expect.errorContains,
      actual: errorSurface.slice(0, 200),
      message: matched
        ? `Error output contains "${expect.errorContains}".`
        : `Expected error output to contain "${expect.errorContains}".`,
    });
  }

  // maxDurationMs expectation
  if (expect.maxDurationMs !== undefined) {
    const withinBudget = durationMs <= expect.maxDurationMs;
    assertions.push({
      name: 'expect.maxDurationMs',
      passed: withinBudget,
      expected: `<= ${expect.maxDurationMs}ms`,
      actual: `${durationMs}ms`,
      message: withinBudget
        ? `Execution time (${durationMs}ms) stayed within ${expect.maxDurationMs}ms.`
        : `Execution time (${durationMs}ms) exceeded maxDurationMs (${expect.maxDurationMs}ms).`,
    });
  }

  // Output schema validation when requested
  if (expect.validateOutputSchema && tool?.outputSchema) {
    const validator = new SchemaValidator();
    const validation = validator.validateToolOutput(tool, result?.structuredContent);
    assertions.push({
      name: 'expect.validateOutputSchema',
      passed: validation.valid,
      expected: 'valid outputSchema',
      actual: validation.issues.map((i) => `${i.path}: ${i.message}`),
      message: validation.valid
        ? 'Tool structuredContent conforms to declared outputSchema.'
        : `Output schema validation failed: ${validation.issues.map((i) => i.message).join('; ')}`,
    });
  }

  // Regression duration check
  if (testCase.baselineDurationMs !== undefined) {
    const factor = testCase.maxRegressionFactor ?? 2.0;
    const ceiling = testCase.baselineDurationMs * factor;
    const withinRegression = durationMs <= ceiling;
    assertions.push({
      name: 'regression.duration',
      passed: withinRegression,
      expected: `<= ${ceiling}ms (${factor}x baseline ${testCase.baselineDurationMs}ms)`,
      actual: `${durationMs}ms`,
      message: withinRegression
        ? `Duration (${durationMs}ms) within regression budget (${ceiling}ms).`
        : `Performance regression detected: ${durationMs}ms exceeded ${factor}x baseline (${ceiling}ms).`,
    });
  }

  return assertions;
};
