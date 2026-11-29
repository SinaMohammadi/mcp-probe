import type { SecurityFinding, SecurityRule } from '../../types/security.js';
import { detectSecretsInText } from '../../utils/redact.js';

const STACK_TRACE_PATTERN = /\n\s+at\s+[\w$.<>]+\s+\([^)]+:\d+:\d+\)/;
const INTERNAL_PATH_PATTERN = /(?:\/Users\/|\/home\/|[A-Z]:\\Users\\|node_modules[\\/])/i;

export const secretsInLogsAndResponsesRule: SecurityRule = {
  id: 'SEC-DATA-001',
  name: 'Sensitive Credentials in Logs or Observed Responses',
  domain: 'data',
  description: 'Detects exposed API keys, tokens, or private keys in captured stderr logs or observed tool outputs.',
  defaultSeverity: 'critical',
  evaluate: (context) => {
    const findings: SecurityFinding[] = [];

    // Check server instructions / metadata / stderr lines
    const instructions = context.discovery?.protocol.instructions;
    if (instructions) {
      const matches = detectSecretsInText(instructions);
      for (const match of matches) {
        findings.push({
          id: `SEC-DATA-001:instructions:${match.patternId}`,
          ruleId: 'SEC-DATA-001',
          title: `Exposed ${match.label} in server instructions`,
          domain: 'data',
          severity: 'critical',
          confidence: 'high',
          classification: 'confirmed_vulnerability',
          description: `The MCP server initialization instructions contained a literal ${match.label}.`,
          evidence: [
            {
              source: 'initialize',
              location: 'protocol.instructions',
              snippet: match.redactedMatch,
              detail: `Detected secret pattern "${match.patternId}" in server instructions.`,
            },
          ],
          remediation: 'Remove all secrets from server metadata/instructions and rotate the exposed credential immediately.',
        });
      }
    }

    // Check resource URIs for embedded credentials
    const resources = context.discovery?.resources.items ?? [];
    for (const resource of resources) {
      const matches = detectSecretsInText(`${resource.uri} ${resource.description ?? ''}`);
      for (const match of matches) {
        findings.push({
          id: `SEC-DATA-001:resource:${resource.name}:${match.patternId}`,
          ruleId: 'SEC-DATA-001',
          title: `Exposed ${match.label} in resource "${resource.name}" metadata`,
          domain: 'data',
          severity: 'high',
          confidence: 'high',
          classification: 'confirmed_vulnerability',
          description: `Resource "${resource.name}" exposes a credential pattern in its URI or description.`,
          evidence: [
            {
              source: 'resources/list',
              location: `resources[${resource.name}]`,
              snippet: match.redactedMatch,
              detail: `Detected "${match.patternId}" in resource metadata.`,
            },
          ],
          remediation: 'Never embed API keys, tokens, or passwords in resource URIs or descriptions.',
          target: resource.name,
        });
      }
    }

    // Check captured stderr lines (note: ConnectionManager redacts known patterns with [REDACTED:<id>])
    const stderrLines = context.diagnostics?.stderrLines ?? [];
    stderrLines.forEach((line, index) => {
      const redactedMarker = /\[REDACTED:([a-z0-9-]+)\]/i.exec(line);
      if (redactedMarker) {
        findings.push({
          id: `SEC-DATA-001:stderr:${index}:${redactedMarker[1]}`,
          ruleId: 'SEC-DATA-001',
          title: `Secret (${redactedMarker[1]}) leaked to server stderr logs`,
          domain: 'data',
          severity: 'high',
          confidence: 'high',
          classification: 'confirmed_vulnerability',
          description: `The MCP server emitted a credential matching "${redactedMarker[1]}" to stderr during operation (automatically redacted by mcp-probe).`,
          evidence: [
            {
              source: 'stderr',
              location: `stderr[${index}]`,
              snippet: line.slice(0, 140),
              detail: 'Secret pattern was emitted on stderr.',
            },
          ],
          remediation: 'Scrub secrets and authorization headers from all server logging pipelines.',
        });
      }
    });

    // Check optional runtime samples collected from explicit tool tests
    const samples = context.runtimeSamples ?? [];
    samples.forEach((sample, idx) => {
      const fields: Array<{ name: string; text?: string }> = [
        { name: 'responseText', text: sample.responseText },
        { name: 'errorMessage', text: sample.errorMessage },
        { name: 'logOutput', text: sample.logOutput },
      ];

      for (const field of fields) {
        if (!field.text) continue;
        const matches = detectSecretsInText(field.text);
        for (const match of matches) {
          findings.push({
            id: `SEC-DATA-001:sample:${idx}:${field.name}:${match.patternId}`,
            ruleId: 'SEC-DATA-001',
            title: `Exposed ${match.label} in tool ${sample.toolName ?? 'runtime'} ${field.name}`,
            domain: 'data',
            severity: 'critical',
            confidence: 'high',
            classification: 'confirmed_vulnerability',
            description: `Observed runtime ${field.name} from tool "${sample.toolName ?? 'unknown'}" contained an unredacted ${match.label}.`,
            evidence: [
              {
                source: 'runtime-sample',
                location: `${sample.toolName ?? 'tool'}.${field.name}`,
                snippet: match.redactedMatch,
                detail: `Matched secret pattern "${match.patternId}" in observed output.`,
              },
            ],
            remediation:
              'Filter or redact credentials, tokens, and secrets before returning tool outputs or error messages to MCP clients.',
            target: sample.toolName,
          });
        }
      }
    });

    return findings;
  },
};

export const verboseErrorLeakageRule: SecurityRule = {
  id: 'SEC-DATA-002',
  name: 'Verbose Stack Traces or Internal Paths in Error Responses',
  domain: 'data',
  description: 'Detects stack traces or host filesystem paths exposed in tool error responses.',
  defaultSeverity: 'low',
  evaluate: (context) => {
    const findings: SecurityFinding[] = [];
    const samples = context.runtimeSamples ?? [];

    samples.forEach((sample, idx) => {
      const combined = [sample.errorMessage, sample.responseText].filter(Boolean).join('\n');
      if (!combined) return;

      if (STACK_TRACE_PATTERN.test(combined) || INTERNAL_PATH_PATTERN.test(combined)) {
        findings.push({
          id: `SEC-DATA-002:sample:${idx}`,
          ruleId: 'SEC-DATA-002',
          title: `Internal stack trace or filesystem path exposed by "${sample.toolName ?? 'server'}"`,
          domain: 'data',
          severity: 'low',
          confidence: 'medium',
          classification: 'configuration_warning',
          description:
            'An observed error or response leaked internal host paths or a full stack trace, revealing server implementation details.',
          evidence: [
            {
              source: 'runtime-sample',
              location: `${sample.toolName ?? 'server'}.error`,
              snippet: combined.slice(0, 160),
              detail: 'Matched stack-trace frame or absolute host path pattern.',
            },
          ],
          remediation:
            'Return sanitized, user-safe error messages to MCP clients while keeping detailed stack traces in private server logs.',
          falsePositiveNotes:
            'Tools intentionally designed to inspect local files or debug code may legitimately return local paths.',
          target: sample.toolName,
        });
      }
    });

    return findings;
  },
};

export const DATA_SECURITY_RULES: readonly SecurityRule[] = [
  secretsInLogsAndResponsesRule,
  verboseErrorLeakageRule,
];
