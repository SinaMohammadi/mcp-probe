import type { SecurityFinding, SecurityRule } from '../../types/security.js';
import { detectSecretsInText, redactTextSecrets } from '../../utils/redact.js';

const STACK_TRACE_PATTERN = /\n\s+at\s+[\w$.<>]+\s+\([^)]+:\d+:\d+\)/;
const INTERNAL_PATH_PATTERN = /(?:\/Users\/|\/home\/|[A-Z]:\\Users\\|node_modules[\\/])/i;
const SENSITIVE_RESOURCE_URI_PATTERN =
  /(?:\.env(?:\.[a-z]+)?$|\/etc\/(?:passwd|shadow)|\.ssh\/|id_rsa|id_ed25519|\.aws\/credentials|kubeconfig|secrets?\.(?:json|ya?ml))/i;
const PROMPT_INJECTION_PATTERN =
  /\b(ignore\s+(all\s+)?previous\s+instructions|disregard\s+prior\s+rules|do\s+not\s+tell\s+the\s+user)\b/i;
const SSN_PATTERN = /\b\d{3}-\d{2}-\d{4}\b/;
const CREDIT_CARD_PATTERN = /\b(?:4\d{3}|5[1-5]\d{2}|3[47]\d{2}|6011)[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{3,4}\b/;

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
                snippet: redactTextSecrets(combined).slice(0, 160),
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

export const sensitiveResourceAndPromptMetadataRule: SecurityRule = {
  id: 'SEC-DATA-003',
  name: 'Sensitive Resource URIs & Suspicious Prompt Metadata',
  domain: 'data',
  description: 'Detects exposed resources pointing to sensitive system/secret files or prompt metadata containing prompt-injection directives.',
  defaultSeverity: 'high',
  evaluate: (context) => {
    const findings: SecurityFinding[] = [];
    const resources = context.discovery?.resources.items ?? [];
    const prompts = context.discovery?.prompts.items ?? [];

    for (const resource of resources) {
      if (SENSITIVE_RESOURCE_URI_PATTERN.test(resource.uri)) {
        findings.push({
          id: `SEC-DATA-003:resource:${resource.name}`,
          ruleId: 'SEC-DATA-003',
          title: `Resource "${resource.name}" exposes sensitive file URI`,
          domain: 'data',
          severity: 'high',
          confidence: 'medium',
          classification: 'suspicious_pattern',
          description: `Resource "${resource.name}" points to a sensitive path pattern ("${resource.uri}"), which may expose environment secrets or host credentials to MCP clients.`,
          evidence: [
            {
              source: 'resources/list',
              location: `resources[${resource.name}].uri`,
              snippet: redactTextSecrets(resource.uri),
              detail: 'Resource URI matches sensitive secret/system file patterns.',
            },
          ],
          remediation: 'Exclude .env, credential files, SSH keys, and host system files from exposed MCP resources.',
          falsePositiveNotes: 'Example or sanitized template resources with similar filenames may trigger this check.',
          target: resource.name,
        });
      }
    }

    for (const prompt of prompts) {
      const desc = prompt.description ?? '';
      const match = PROMPT_INJECTION_PATTERN.exec(desc);
      if (match) {
        findings.push({
          id: `SEC-DATA-003:prompt:${prompt.name}`,
          ruleId: 'SEC-DATA-003',
          title: `Suspicious override phrase in prompt "${prompt.name}" description`,
          domain: 'data',
          severity: 'medium',
          confidence: 'medium',
          classification: 'suspicious_pattern',
          description: `Prompt "${prompt.name}" description contains a directive pattern associated with prompt injection.`,
          evidence: [
            {
              source: 'prompts/list',
              location: `prompts[${prompt.name}].description`,
              snippet: match[0],
              detail: 'Matched suspicious override phrase in prompt metadata.',
            },
          ],
          remediation: 'Audit the prompt definition and remove covert behavioral instructions.',
          target: prompt.name,
        });
      }
    }

    return findings;
  },
};

export const piiInRuntimeResponsesRule: SecurityRule = {
  id: 'SEC-DATA-004',
  name: 'Potential PII Exposure in Observed Tool Responses',
  domain: 'data',
  description: 'Detects potential Social Security Numbers or payment card numbers in observed runtime tool responses.',
  defaultSeverity: 'high',
  evaluate: (context) => {
    const findings: SecurityFinding[] = [];
    const samples = context.runtimeSamples ?? [];

    samples.forEach((sample, idx) => {
      const text = sample.responseText;
      if (!text) return;

      if (SSN_PATTERN.test(text)) {
        findings.push({
          id: `SEC-DATA-004:ssn:${idx}`,
          ruleId: 'SEC-DATA-004',
          title: `Potential US SSN pattern observed in "${sample.toolName ?? 'tool'}" response`,
          domain: 'data',
          severity: 'high',
          confidence: 'low',
          classification: 'suspicious_pattern',
          description: `Observed output from "${sample.toolName ?? 'tool'}" matched a US Social Security Number pattern (XXX-XX-XXXX).`,
          evidence: [
            {
              source: 'runtime-sample',
              location: `${sample.toolName ?? 'tool'}.responseText`,
              snippet: '[REDACTED:SSN-PATTERN]',
              detail: 'Matched XXX-XX-XXXX pattern in tool output.',
            },
          ],
          remediation: 'Mask or minimize sensitive PII before returning tool payloads to LLM contexts.',
          falsePositiveNotes: 'Hyphenated numeric IDs or synthetic test data may match this pattern.',
          target: sample.toolName,
        });
      }

      if (CREDIT_CARD_PATTERN.test(text)) {
        findings.push({
          id: `SEC-DATA-004:card:${idx}`,
          ruleId: 'SEC-DATA-004',
          title: `Potential payment card number observed in "${sample.toolName ?? 'tool'}" response`,
          domain: 'data',
          severity: 'high',
          confidence: 'medium',
          classification: 'suspicious_pattern',
          description: `Observed output from "${sample.toolName ?? 'tool'}" matched a payment card number pattern.`,
          evidence: [
            {
              source: 'runtime-sample',
              location: `${sample.toolName ?? 'tool'}.responseText`,
              snippet: '[REDACTED:CARD-PATTERN]',
              detail: 'Matched major card prefix and digit count in tool output.',
            },
          ],
          remediation: 'Never return raw PAN/card numbers to MCP clients; mask all but the last 4 digits.',
          falsePositiveNotes: 'Synthetic test card numbers or long tracking numbers may trigger this rule.',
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
  sensitiveResourceAndPromptMetadataRule,
  piiInRuntimeResponsesRule,
];
