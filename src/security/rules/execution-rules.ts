import type { SecurityFinding, SecurityRule } from '../../types/security.js';

const SHELL_EXECUTABLES = new Set([
  'sh',
  'bash',
  'zsh',
  'fish',
  'cmd',
  'cmd.exe',
  'powershell',
  'powershell.exe',
  'pwsh',
  'pwsh.exe',
]);

const COMMAND_PARAM_PATTERN = /^(cmd|command|shell|script|code|exec|args|expression|query_raw)$/i;
const PATH_PARAM_PATTERN = /^(path|file|filepath|file_path|filename|dir|directory|folder|target_path|destination|src_path)$/i;

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

export const unsafeSubprocessWrapperRule: SecurityRule = {
  id: 'SEC-EXEC-001',
  name: 'Shell Interpreter Used as STDIO Command',
  domain: 'execution',
  description: 'Detects STDIO transport configured to invoke an interactive shell wrapper (sh/bash/cmd/powershell) instead of launching the MCP server executable directly.',
  defaultSeverity: 'high',
  evaluate: (context) => {
    if (context.transport.type !== 'stdio') return [];

    const executable = context.transport.command.split(/[\\/]/).pop()?.toLowerCase() ?? '';
    if (!SHELL_EXECUTABLES.has(executable)) return [];

    return [
      {
        id: `SEC-EXEC-001:${executable}`,
        ruleId: 'SEC-EXEC-001',
        title: `STDIO server launched through shell interpreter "${executable}"`,
        domain: 'execution',
        severity: 'high',
        confidence: 'high',
        classification: 'configuration_warning',
        description: `STDIO transport invokes "${context.transport.command}" directly. Wrapping server startup in a shell increases command injection risk and complicates graceful process termination across platforms.`,
        evidence: [
          {
            source: 'transport',
            location: 'transport.command',
            snippet: `${context.transport.command} ${(context.transport.args ?? []).join(' ')}`.trim(),
            detail: `Executable basename "${executable}" is a system shell interpreter.`,
          },
        ],
        remediation:
          'Launch the runtime or binary directly (e.g., command: "node", args: ["server.js"]) instead of invoking via a shell wrapper.',
        target: context.transport.command,
      },
    ];
  },
};

export const commandInjectionIndicatorRule: SecurityRule = {
  id: 'SEC-EXEC-002',
  name: 'Unconstrained Command Parameter Indicators',
  domain: 'execution',
  description: 'Identifies tools with free-form string parameters named like OS commands or code expressions without enum/pattern constraints.',
  defaultSeverity: 'high',
  evaluate: (context) => {
    const tools = context.discovery?.tools.items ?? [];
    const findings: SecurityFinding[] = [];

    for (const tool of tools) {
      const properties = isRecord(tool.inputSchema.properties) ? tool.inputSchema.properties : null;
      if (!properties) continue;

      for (const [paramName, paramSchema] of Object.entries(properties)) {
        if (!COMMAND_PARAM_PATTERN.test(paramName) || !isRecord(paramSchema)) continue;

        const isString = paramSchema.type === 'string';
        const hasConstraint =
          Array.isArray(paramSchema.enum) ||
          typeof paramSchema.pattern === 'string' ||
          typeof paramSchema.const === 'string';

        if (isString && !hasConstraint) {
          findings.push({
            id: `SEC-EXEC-002:${tool.name}:${paramName}`,
            ruleId: 'SEC-EXEC-002',
            title: `Unconstrained command-like parameter "${paramName}" on tool "${tool.name}"`,
            domain: 'execution',
            severity: 'high',
            confidence: 'medium',
            classification: 'suspicious_pattern',
            description: `Tool "${tool.name}" accepts an unconstrained string parameter "${paramName}" (no enum or regex pattern). If forwarded to a shell or evaluator, this can lead to command or code injection.`,
            evidence: [
              {
                source: 'tools/list',
                location: `tools[${tool.name}].inputSchema.properties.${paramName}`,
                snippet: JSON.stringify(paramSchema).slice(0, 140),
                detail: `Parameter "${paramName}" is type "string" with no enum/pattern constraint.`,
              },
            ],
            remediation:
              'Restrict allowed commands via a strict JSON Schema "enum" or safe structured arguments, use execFile/spawn without shell:true, and validate inputs server-side.',
            falsePositiveNotes:
              'This checks schema metadata only and cannot confirm how the server executes or sanitizes the parameter.',
            target: `${tool.name}.${paramName}`,
          });
        }
      }
    }

    return findings;
  },
};

export const pathTraversalIndicatorRule: SecurityRule = {
  id: 'SEC-EXEC-003',
  name: 'Path Traversal Surface Indicators',
  domain: 'execution',
  description: 'Identifies file/directory path parameters lacking schema constraints or explicit root restrictions.',
  defaultSeverity: 'medium',
  evaluate: (context) => {
    const tools = context.discovery?.tools.items ?? [];
    const findings: SecurityFinding[] = [];

    for (const tool of tools) {
      const properties = isRecord(tool.inputSchema.properties) ? tool.inputSchema.properties : null;
      if (!properties) continue;

      for (const [paramName, paramSchema] of Object.entries(properties)) {
        if (!PATH_PARAM_PATTERN.test(paramName) || !isRecord(paramSchema)) continue;
        if (paramSchema.type !== 'string') continue;

        const hasPatternOrEnum =
          Array.isArray(paramSchema.enum) || typeof paramSchema.pattern === 'string';
        if (hasPatternOrEnum) continue;

        findings.push({
          id: `SEC-EXEC-003:${tool.name}:${paramName}`,
          ruleId: 'SEC-EXEC-003',
          title: `Unconstrained filesystem path parameter "${paramName}" on tool "${tool.name}"`,
          domain: 'execution',
          severity: 'medium',
          confidence: 'low',
          classification: 'suspicious_pattern',
          description: `Tool "${tool.name}" accepts an unconstrained string path parameter "${paramName}". Without server-side canonicalization and root-directory containment, path traversal ("../") may expose arbitrary files.`,
          evidence: [
            {
              source: 'tools/list',
              location: `tools[${tool.name}].inputSchema.properties.${paramName}`,
              snippet: JSON.stringify(paramSchema).slice(0, 140),
              detail: `Path-like parameter "${paramName}" has no schema-level pattern or enum restriction.`,
            },
          ],
          remediation:
            'Server-side, resolve paths with path.resolve/fs.realpath and assert the resolved path stays within an allowed base directory. Consider constraining relative paths in the schema as defense-in-depth.',
          falsePositiveNotes:
            'Many well-implemented MCP servers enforce strict directory jailing server-side even when the JSON Schema accepts a plain string.',
          target: `${tool.name}.${paramName}`,
        });
      }
    }

    return findings;
  },
};

export const EXECUTION_SECURITY_RULES: readonly SecurityRule[] = [
  unsafeSubprocessWrapperRule,
  commandInjectionIndicatorRule,
  pathTraversalIndicatorRule,
];
