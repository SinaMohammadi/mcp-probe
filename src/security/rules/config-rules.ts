import type { SecurityFinding, SecurityRule } from '../../types/security.js';
import {
  SENSITIVE_KEY_PATTERN,
  detectSecretsInText,
  redactSecretValue,
} from '../../utils/redact.js';

const PLACEHOLDER_VALUE_PATTERN =
  /^(\$\{?[A-Z0-9_]+\}?|<[^>]+>|your[_-]|changeme|example|placeholder|dummy|xxx+|test[_-]?key)/i;

const SECRET_ARG_FLAG_PATTERN =
  /^--?(api[-_]?key|token|secret|password|passwd|pwd|auth|bearer|access[-_]?key)(=(.+))?$/i;

const collectStringLeaves = (
  value: unknown,
  currentPath = '',
  results: Array<{ path: string; key: string; value: string }> = [],
): Array<{ path: string; key: string; value: string }> => {
  if (typeof value === 'string') {
    const key = currentPath.split('.').pop() ?? '';
    results.push({ path: currentPath, key, value });
    return results;
  }
  if (Array.isArray(value)) {
    value.forEach((item, idx) => {
      collectStringLeaves(item, `${currentPath}[${idx}]`, results);
    });
    return results;
  }
  if (typeof value === 'object' && value !== null) {
    for (const [k, v] of Object.entries(value)) {
      const nextPath = currentPath ? `${currentPath}.${k}` : k;
      collectStringLeaves(v, nextPath, results);
    }
  }
  return results;
};

export const hardcodedCredentialsRule: SecurityRule = {
  id: 'SEC-CFG-001',
  name: 'Hardcoded Credentials & API Keys',
  domain: 'configuration',
  description: 'Detects hardcoded API keys, tokens, private keys, or credentials in configuration or transport settings.',
  defaultSeverity: 'critical',
  evaluate: (context) => {
    const findings: SecurityFinding[] = [];
    const sources: Array<{ label: string; data: unknown }> = [];

    if (context.rawConfig) {
      sources.push({ label: 'configuration', data: context.rawConfig });
    } else if (context.transport.type === 'stdio' && context.transport.env) {
      sources.push({ label: 'transport.env', data: context.transport.env });
    } else if (context.transport.type === 'http' && context.transport.headers) {
      sources.push({ label: 'transport.headers', data: context.transport.headers });
    }

    for (const source of sources) {
      const leaves = collectStringLeaves(source.data);
      for (const leaf of leaves) {
        if (!leaf.value || PLACEHOLDER_VALUE_PATTERN.test(leaf.value.trim())) {
          continue;
        }

        const matchedPatterns = detectSecretsInText(leaf.value);
        if (matchedPatterns.length > 0) {
          for (const match of matchedPatterns) {
            findings.push({
              id: `SEC-CFG-001:${leaf.path}:${match.patternId}`,
              ruleId: 'SEC-CFG-001',
              title: `Exposed ${match.label} in ${source.label}`,
              domain: 'configuration',
              severity: 'critical',
              confidence: 'high',
              classification: 'confirmed_vulnerability',
              description: `Detected a literal ${match.label} stored at "${leaf.path}".`,
              evidence: [
                {
                  source: source.label,
                  location: leaf.path || '<root>',
                  snippet: match.redactedMatch,
                  detail: `Matched high-confidence secret pattern "${match.patternId}".`,
                },
              ],
              remediation:
                'Remove hardcoded secrets from configuration files. Inject secrets at runtime via environment variables or a dedicated secret manager, and rotate the exposed credential.',
              falsePositiveNotes:
                'Test fixtures using synthetic tokens matching real provider prefixes may trigger this rule.',
            });
          }
          continue;
        }

        if (SENSITIVE_KEY_PATTERN.test(leaf.key) && leaf.value.length >= 12) {
          findings.push({
            id: `SEC-CFG-001:${leaf.path}:sensitive-key`,
            ruleId: 'SEC-CFG-001',
            title: `Potential hardcoded secret in "${leaf.key}"`,
            domain: 'configuration',
            severity: 'high',
            confidence: 'medium',
            classification: 'configuration_warning',
            description: `Field "${leaf.path}" has a credential-like key name and contains a literal string value.`,
            evidence: [
              {
                source: source.label,
                location: leaf.path,
                snippet: redactSecretValue(leaf.value),
                detail: `Key "${leaf.key}" matches sensitive credential naming and holds a ${leaf.value.length}-character literal.`,
              },
            ],
            remediation:
              'Avoid committing static secrets in configuration files. Reference environment variables or secret stores at runtime.',
            falsePositiveNotes:
              'Non-secret identifiers containing words like "token" or "auth" (e.g., authType) may trigger this warning.',
          });
        }
      }
    }

    return findings;
  },
};

export const dangerousEnvHandlingRule: SecurityRule = {
  id: 'SEC-CFG-002',
  name: 'Full Host Environment Inheritance',
  domain: 'configuration',
  description: 'Flags STDIO servers configured to inherit the full parent process environment, which can leak unrelated host secrets.',
  defaultSeverity: 'medium',
  evaluate: (context) => {
    if (context.transport.type !== 'stdio') return [];
    if (!context.transport.inheritEnv) return [];

    return [
      {
        id: 'SEC-CFG-002:inheritEnv',
        ruleId: 'SEC-CFG-002',
        title: 'STDIO server inherits full host process environment',
        domain: 'configuration',
        severity: 'medium',
        confidence: 'high',
        classification: 'configuration_warning',
        description:
          'inheritEnv is enabled for the STDIO MCP server, exposing all parent process environment variables (such as cloud credentials, SSH tokens, and CI secrets) to the child process.',
        evidence: [
          {
            source: 'transport',
            location: 'transport.inheritEnv',
            snippet: 'inheritEnv: true',
            detail: 'Child STDIO process receives full process.env inheritance.',
          },
        ],
        remediation:
          'Disable inheritEnv and explicitly allowlist only the specific environment variables required by the MCP server.',
        falsePositiveNotes:
          'Acceptable in isolated local development shells where the MCP server is fully trusted and requires system variables.',
      },
    ];
  },
};

export const unsafePrivateNetworkOverrideRule: SecurityRule = {
  id: 'SEC-CFG-003',
  name: 'Private Network Access Override Enabled',
  domain: 'configuration',
  description: 'Flags configurations that explicitly bypass internal/private network SSRF protections.',
  defaultSeverity: 'medium',
  evaluate: (context) => {
    if (context.transport.type !== 'http') return [];
    if (!context.transport.allowPrivateNetwork) return [];

    return [
      {
        id: 'SEC-CFG-003:allowPrivateNetwork',
        ruleId: 'SEC-CFG-003',
        title: 'Private/internal network access override is enabled',
        domain: 'configuration',
        severity: 'medium',
        confidence: 'high',
        classification: 'configuration_warning',
        description:
          'allowPrivateNetwork is enabled on HTTP transport, permitting connections to RFC1918 / link-local internal network ranges.',
        evidence: [
          {
            source: 'transport',
            location: 'transport.allowPrivateNetwork',
            snippet: `url=${context.transport.url}, allowPrivateNetwork=true`,
            detail: 'SSRF private-network safeguard is disabled in transport configuration.',
          },
        ],
        remediation:
          'Keep allowPrivateNetwork disabled unless intentionally auditing a verified internal MCP endpoint in a controlled network.',
      },
    ];
  },
};

export const secretsInCommandArgsRule: SecurityRule = {
  id: 'SEC-CFG-004',
  name: 'Credentials Passed via Command-Line Arguments',
  domain: 'configuration',
  description: 'Detects tokens, passwords, or API keys passed via STDIO CLI arguments, which are exposed in OS process listings.',
  defaultSeverity: 'high',
  evaluate: (context) => {
    if (context.transport.type !== 'stdio') return [];
    const args = context.transport.args ?? [];
    const findings: SecurityFinding[] = [];

    for (let i = 0; i < args.length; i += 1) {
      const arg = args[i] ?? '';
      const secretMatches = detectSecretsInText(arg);
      if (secretMatches.length > 0) {
        for (const match of secretMatches) {
          findings.push({
            id: `SEC-CFG-004:arg-${i}:${match.patternId}`,
            ruleId: 'SEC-CFG-004',
            title: `Secret (${match.label}) passed in STDIO command-line arguments`,
            domain: 'configuration',
            severity: 'high',
            confidence: 'high',
            classification: 'confirmed_vulnerability',
            description:
              'Secrets passed as process command-line arguments can be read by other local users and monitoring tools via process listings (ps / Task Manager / /proc).',
            evidence: [
              {
                source: 'transport',
                location: `transport.args[${i}]`,
                snippet: match.redactedMatch,
                detail: `Matched "${match.patternId}" inside STDIO args[${i}].`,
              },
            ],
            remediation:
              'Pass secrets through tightly scoped environment variables or secret files with restrictive permissions instead of CLI arguments.',
          });
        }
        continue;
      }

      const flagMatch = SECRET_ARG_FLAG_PATTERN.exec(arg);
      if (flagMatch) {
        const inlineVal = flagMatch[3];
        const nextVal = args[i + 1];
        const candidateVal = inlineVal ?? nextVal ?? '';
        if (candidateVal && !PLACEHOLDER_VALUE_PATTERN.test(candidateVal)) {
          findings.push({
            id: `SEC-CFG-004:arg-flag-${i}`,
            ruleId: 'SEC-CFG-004',
            title: `Credential flag "${flagMatch[1]}" passed via STDIO CLI arguments`,
            domain: 'configuration',
            severity: 'medium',
            confidence: 'medium',
            classification: 'configuration_warning',
            description: `STDIO args appear to pass a secret via CLI flag "${flagMatch[1]}", exposing it in OS process tables.`,
            evidence: [
              {
                source: 'transport',
                location: `transport.args[${i}]`,
                snippet: `--${flagMatch[1]}=${redactSecretValue(candidateVal)}`,
                detail: 'Sensitive flag detected in process argument vector.',
              },
            ],
            remediation:
              'Configure the MCP server to read credentials from environment variables or a secret store rather than CLI arguments.',
          });
        }
      }
    }

    return findings;
  },
};

export const excessiveTimeoutConfigRule: SecurityRule = {
  id: 'SEC-CFG-005',
  name: 'Excessive Connection or Execution Timeout',
  domain: 'configuration',
  description: 'Flags excessively high timeouts (>120s) that can leave clients vulnerable to slowloris or resource exhaustion.',
  defaultSeverity: 'low',
  evaluate: (context) => {
    const timeoutMs =
      context.transport.type === 'stdio'
        ? context.transport.startupTimeoutMs
        : context.transport.type === 'http'
          ? context.transport.timeoutMs
          : undefined;

    if (timeoutMs === undefined || timeoutMs <= 120_000) return [];

    return [
      {
        id: 'SEC-CFG-005:excessive-timeout',
        ruleId: 'SEC-CFG-005',
        title: `Excessively high transport timeout configured (${timeoutMs}ms)`,
        domain: 'configuration',
        severity: 'low',
        confidence: 'high',
        classification: 'configuration_warning',
        description: `Configured timeout of ${timeoutMs}ms exceeds 120 seconds, which may allow stalled servers or hung tool invocations to tie up client resources.`,
        evidence: [
          {
            source: 'transport',
            location: context.transport.type === 'stdio' ? 'transport.startupTimeoutMs' : 'transport.timeoutMs',
            snippet: `${timeoutMs}ms`,
            detail: 'Timeout exceeds recommended 120,000ms upper bound.',
          },
        ],
        remediation: 'Use bounded timeouts (e.g., 10–60 seconds) and use MCP progress notifications for legitimately long tasks.',
      },
    ];
  },
};

export const CONFIG_SECURITY_RULES: readonly SecurityRule[] = [
  hardcodedCredentialsRule,
  dangerousEnvHandlingRule,
  unsafePrivateNetworkOverrideRule,
  secretsInCommandArgsRule,
  excessiveTimeoutConfigRule,
];
