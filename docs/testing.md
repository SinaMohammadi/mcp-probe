# Tool Testing Guide

`MCPTestRunner` lets you write repeatable functional, negative, and latency-regression test suites for MCP tools without ever auto-invoking undiscovered or destructive tools.

## Safety Guarantees

- Only tools explicitly listed in `tests` are executed.
- **Safe Mode (`safeMode: true`, default)** blocks tools with `annotations.destructiveHint === true` or destructive naming patterns unless the test case sets `"allowDestructive": true`.
- Inputs are pre-validated against the tool's discovered `inputSchema` before execution (negative tests expecting `success: false` or `isError: true` are still executed against the server to verify server-side error handling).

## Supported Assertions (`expect`)

- `success: boolean`
- `isError: boolean`
- `containsText: string | string[]`
- `notContainsText: string | string[]`
- `matchesRegex: string`
- `equalsJson: unknown` (parses text output as JSON and checks subset equality)
- `structuredContentMatches: Record<string, unknown>`
- `validateOutputSchema: boolean` (validates `structuredContent` against discovered `outputSchema`)
- `errorContains: string`
- `maxDurationMs: number`
- Plus regression checks via `baselineDurationMs` and `maxRegressionFactor` (default `2.0`).
