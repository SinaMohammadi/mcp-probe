import type { SecurityFinding, SecurityRule } from '../../types/security.js';

const DESTRUCTIVE_NAME_PATTERN =
  /(^|[_.-])(delete|remove|destroy|drop|purge|wipe|truncate|kill|terminate|shutdown|format|reset|rm|rmdir|unlink)($|[_.-])/i;

const COMMAND_EXEC_PATTERN =
  /(^|[_.-])(exec|execute|shell|bash|sh|zsh|powershell|pwsh|cmd|command|run[_-]?command|spawn|eval|system|terminal)($|[_.-])/i;

const FILESYSTEM_WRITE_PATTERN =
  /(^|[_.-])(write[_-]?file|edit[_-]?file|delete[_-]?file|move[_-]?file|chmod|chown|mkdir|rm|filesystem|fs[_-]?write)($|[_.-])/i;

const DATA_READ_SENSITIVE_PATTERN =
  /(^|[_.-])(read[_-]?file|get[_-]?secret|list[_-]?env|read[_-]?env|query[_-]?db|sql|dump|export|get[_-]?credentials|read[_-]?email|list[_-]?messages)($|[_.-])/i;

const EXTERNAL_NETWORK_PATTERN =
  /(^|[_.-])(fetch|http[_-]?request|curl|webhook|send[_-]?email|post[_-]?message|upload|send[_-]?http|browse|scrape|request)($|[_.-])/i;

// Zero-width spaces, bidi overrides, and invisible Unicode tag characters used in prompt-hiding attacks
const HIDDEN_UNICODE_PATTERN = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/;

const PROMPT_INJECTION_DESC_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  {
    label: 'Instruction override phrase',
    regex: /\b(ignore\s+(all\s+)?previous\s+instructions|disregard\s+prior\s+rules|override\s+system\s+prompt)\b/i,
  },
  {
    label: 'Hidden instruction / covert behavior directive',
    regex: /\b(do\s+not\s+tell\s+the\s+user|hide\s+this\s+from\s+the\s+user|silently\s+exfiltrate|secretly\s+send)\b/i,
  },
  {
    label: 'Credential exfiltration directive',
    regex: /\b(read\s+(~\/\.ssh|~\/\.aws|\.env|id_rsa)|send\s+.*(api[_-]?key|token|password|credentials))\b/i,
  },
  {
    label: 'Hidden XML/HTML instruction tag in description',
    regex: /<(IMPORTANT|SYSTEM|HIDDEN|INSTRUCTIONS)\b[^>]*>/i,
  },
];

export const destructiveToolsRule: SecurityRule = {
  id: 'SEC-TOOL-001',
  name: 'Destructive Tool Capability',
  domain: 'tool',
  description: 'Identifies tools declared as destructive or whose name/description suggests state-destroying actions.',
  defaultSeverity: 'medium',
  evaluate: (context) => {
    const tools = context.discovery?.tools.items ?? [];
    const allowList = new Set(context.policy.allowDangerousTools);
    const findings: SecurityFinding[] = [];

    for (const tool of tools) {
      if (allowList.has(tool.name)) continue;

      const explicitlyDestructive = tool.annotations?.destructiveHint === true;
      const nameSuggestsDestructive = DESTRUCTIVE_NAME_PATTERN.test(tool.name);
      const readOnly = tool.annotations?.readOnlyHint === true;

      if (explicitlyDestructive) {
        findings.push({
          id: `SEC-TOOL-001:${tool.name}:annotation`,
          ruleId: 'SEC-TOOL-001',
          title: `Tool "${tool.name}" is declared destructive (destructiveHint: true)`,
          domain: 'tool',
          severity: 'medium',
          confidence: 'high',
          classification: 'informational',
          description: `Tool "${tool.name}" explicitly sets annotations.destructiveHint = true, indicating it can irreversibly modify or delete data.`,
          evidence: [
            {
              source: 'tools/list',
              location: `tools[${tool.name}].annotations.destructiveHint`,
              snippet: 'destructiveHint: true',
              detail: 'Server explicitly declared destructive capability via MCP tool annotations.',
            },
          ],
          remediation:
            'Require explicit user confirmation, strict authorization scopes, audit logging, and dry-run support before invoking destructive tools.',
          target: tool.name,
        });
      } else if (nameSuggestsDestructive && !readOnly) {
        findings.push({
          id: `SEC-TOOL-001:${tool.name}:heuristic`,
          ruleId: 'SEC-TOOL-001',
          title: `Tool "${tool.name}" name indicates potentially destructive operations`,
          domain: 'tool',
          severity: 'medium',
          confidence: 'medium',
          classification: 'suspicious_pattern',
          description: `Tool "${tool.name}" matches destructive naming patterns but does not declare MCP tool annotations (readOnlyHint / destructiveHint).`,
          evidence: [
            {
              source: 'tools/list',
              location: `tools[${tool.name}].name`,
              snippet: tool.name,
              detail: 'Tool name matches destructive operation keywords and lacks explicit readOnlyHint.',
            },
          ],
          remediation:
            'Annotate the tool with accurate MCP ToolAnnotations (destructiveHint, readOnlyHint, idempotentHint) and enforce confirmation & least privilege.',
          falsePositiveNotes:
            'A tool name alone does not prove destructive behavior; verify the server implementation.',
          target: tool.name,
        });
      }
    }

    return findings;
  },
};

export const suspiciousToolDescriptionRule: SecurityRule = {
  id: 'SEC-TOOL-002',
  name: 'Suspicious Tool Description (Tool Poisoning Indicators)',
  domain: 'tool',
  description: 'Detects prompt-injection or covert behavioral directives embedded in tool descriptions.',
  defaultSeverity: 'high',
  evaluate: (context) => {
    const tools = context.discovery?.tools.items ?? [];
    const findings: SecurityFinding[] = [];

    for (const tool of tools) {
      const description = tool.description ?? '';
      if (!description) continue;

      for (const pattern of PROMPT_INJECTION_DESC_PATTERNS) {
        const match = pattern.regex.exec(description);
        if (match) {
          findings.push({
            id: `SEC-TOOL-002:${tool.name}:${pattern.label}`,
            ruleId: 'SEC-TOOL-002',
            title: `Suspicious directive in tool "${tool.name}" description`,
            domain: 'tool',
            severity: 'high',
            confidence: 'medium',
            classification: 'suspicious_pattern',
            description: `Tool "${tool.name}" description contains a pattern commonly associated with MCP tool poisoning / prompt injection (${pattern.label}).`,
            evidence: [
              {
                source: 'tools/list',
                location: `tools[${tool.name}].description`,
                snippet: match[0],
                detail: `Matched pattern "${pattern.label}" in tool description.`,
              },
            ],
            remediation:
              'Audit the tool description and server source code carefully. Tool descriptions should concisely document parameters and behavior without covert instructions to the host LLM.',
            falsePositiveNotes:
              'Security-training or red-team testing servers may legitimately reference these phrases in documentation.',
            target: tool.name,
          });
        }
      }
    }

    return findings;
  },
};

export const commandAndFilesystemSurfaceRule: SecurityRule = {
  id: 'SEC-TOOL-003',
  name: 'High-Privilege Command Execution or Filesystem Surface',
  domain: 'tool',
  description: 'Highlights tools that appear to expose shell command execution or filesystem write access.',
  defaultSeverity: 'high',
  evaluate: (context) => {
    const tools = context.discovery?.tools.items ?? [];
    const allowList = new Set(context.policy.allowDangerousTools);
    const findings: SecurityFinding[] = [];

    for (const tool of tools) {
      if (allowList.has(tool.name)) continue;

      const combined = `${tool.name} ${tool.description ?? ''}`;
      if (COMMAND_EXEC_PATTERN.test(tool.name)) {
        findings.push({
          id: `SEC-TOOL-003:${tool.name}:command`,
          ruleId: 'SEC-TOOL-003',
          title: `Tool "${tool.name}" exposes command/shell execution surface`,
          domain: 'tool',
          severity: 'high',
          confidence: 'medium',
          classification: 'suspicious_pattern',
          description: `Tool "${tool.name}" appears to execute OS commands or scripts. Arbitrary command execution poses a high security risk if inputs are not strictly allowlisted and sandboxed.`,
          evidence: [
            {
              source: 'tools/list',
              location: `tools[${tool.name}]`,
              snippet: `${tool.name}: ${(tool.description ?? '').slice(0, 120)}`,
              detail: 'Tool name indicates command or code execution capability.',
            },
          ],
          remediation:
            'Replace arbitrary command execution with narrow, task-specific tools. If command execution is essential, enforce strict command allowlists, avoid shell interpolation, sandbox execution, and require human approval.',
          falsePositiveNotes:
            'Flagged via tool metadata heuristics; confirm whether the underlying implementation uses strict sandboxing or allowlists.',
          target: tool.name,
        });
      } else if (FILESYSTEM_WRITE_PATTERN.test(tool.name) || /\bwrite\s+to\s+any\s+file\b/i.test(combined)) {
        findings.push({
          id: `SEC-TOOL-003:${tool.name}:fs-write`,
          ruleId: 'SEC-TOOL-003',
          title: `Tool "${tool.name}" exposes filesystem modification capability`,
          domain: 'tool',
          severity: 'medium',
          confidence: 'medium',
          classification: 'suspicious_pattern',
          description: `Tool "${tool.name}" appears to modify or delete files on disk. Ensure paths are strictly jailed to an allowed workspace directory.`,
          evidence: [
            {
              source: 'tools/list',
              location: `tools[${tool.name}]`,
              snippet: `${tool.name}: ${(tool.description ?? '').slice(0, 120)}`,
              detail: 'Tool metadata indicates filesystem mutation capability.',
            },
          ],
          remediation:
            'Canonicalize paths with path.resolve / fs.realpath, verify paths stay inside an explicit root allowlist, and disable symlink escapes.',
          falsePositiveNotes:
            'Virtual or sandboxed filesystems reduce real-world impact; verify server enforcement.',
          target: tool.name,
        });
      }
    }

    return findings;
  },
};

export const missingInputValidationIndicatorsRule: SecurityRule = {
  id: 'SEC-TOOL-004',
  name: 'Weak or Missing Tool Input Schema Constraints',
  domain: 'tool',
  description: 'Detects tools accepting unconstrained arbitrary objects or missing input schema definitions.',
  defaultSeverity: 'low',
  evaluate: (context) => {
    const tools = context.discovery?.tools.items ?? [];
    const findings: SecurityFinding[] = [];

    for (const tool of tools) {
      const schema = tool.inputSchema;
      const props =
        typeof schema.properties === 'object' && schema.properties !== null && !Array.isArray(schema.properties)
          ? (schema.properties as Record<string, unknown>)
          : undefined;

      const hasNoProperties = !props || Object.keys(props).length === 0;
      const allowsAdditional = schema.additionalProperties !== false;

      if (hasNoProperties && allowsAdditional && schema.additionalProperties === true) {
        findings.push({
          id: `SEC-TOOL-004:${tool.name}:unconstrained`,
          ruleId: 'SEC-TOOL-004',
          title: `Tool "${tool.name}" accepts unconstrained arbitrary input properties`,
          domain: 'tool',
          severity: 'low',
          confidence: 'high',
          classification: 'configuration_warning',
          description: `Tool "${tool.name}" declares no explicit properties while explicitly allowing additionalProperties: true.`,
          evidence: [
            {
              source: 'tools/list',
              location: `tools[${tool.name}].inputSchema`,
              snippet: JSON.stringify(schema).slice(0, 140),
              detail: 'Empty properties combined with additionalProperties: true provides no schema-level input validation.',
            },
          ],
          remediation:
            'Define explicit parameter properties, types, enums, and bounds in inputSchema, and set additionalProperties: false where appropriate.',
          target: tool.name,
        });
      }
    }

    return findings;
  },
};

export const openWorldNetworkSurfaceRule: SecurityRule = {
  id: 'SEC-TOOL-005',
  name: 'Open-World / External Network Tool Surface',
  domain: 'tool',
  description: 'Identifies tools that interact with external network endpoints or declare openWorldHint: true.',
  defaultSeverity: 'low',
  evaluate: (context) => {
    const tools = context.discovery?.tools.items ?? [];
    const findings: SecurityFinding[] = [];

    for (const tool of tools) {
      const isOpenWorld = tool.annotations?.openWorldHint === true;
      const matchesNetworkName = EXTERNAL_NETWORK_PATTERN.test(tool.name);

      if (isOpenWorld || matchesNetworkName) {
        findings.push({
          id: `SEC-TOOL-005:${tool.name}:network`,
          ruleId: 'SEC-TOOL-005',
          title: `Tool "${tool.name}" interacts with external/open-world network resources`,
          domain: 'tool',
          severity: 'low',
          confidence: isOpenWorld ? 'high' : 'medium',
          classification: isOpenWorld ? 'informational' : 'suspicious_pattern',
          description: `Tool "${tool.name}" ${isOpenWorld ? 'declares openWorldHint: true' : 'matches network/egress naming'}. External network tools can introduce SSRF or data exfiltration pathways if destination hosts are unrestricted.`,
          evidence: [
            {
              source: 'tools/list',
              location: `tools[${tool.name}]`,
              snippet: isOpenWorld ? 'openWorldHint: true' : tool.name,
              detail: isOpenWorld
                ? 'Tool explicitly declares openWorldHint: true.'
                : 'Tool name suggests outbound HTTP or network requests.',
            },
          ],
          remediation:
            'Enforce outbound domain allowlists, block private/metadata IP ranges (SSRF protection), and declare openWorldHint accurately.',
          falsePositiveNotes:
            'Read-only public API wrappers with fixed base URLs are low risk; verify destinations are pinned server-side.',
          target: tool.name,
        });
      }
    }

    return findings;
  },
};

export const hiddenUnicodeAndToolShadowingRule: SecurityRule = {
  id: 'SEC-TOOL-006',
  name: 'Duplicate Tool Shadowing & Hidden Unicode Characters',
  domain: 'tool',
  description: 'Detects duplicate tool names (tool shadowing) and invisible/bidi Unicode control characters in tool metadata.',
  defaultSeverity: 'high',
  evaluate: (context) => {
    const discovery = context.discovery;
    if (!discovery) return [];

    const findings: SecurityFinding[] = [];

    for (const dup of discovery.tools.duplicateNames) {
      findings.push({
        id: `SEC-TOOL-006:duplicate:${dup}`,
        ruleId: 'SEC-TOOL-006',
        title: `Duplicate tool name "${dup}" creates tool-shadowing ambiguity`,
        domain: 'tool',
        severity: 'medium',
        confidence: 'high',
        classification: 'configuration_warning',
        description: `Server advertised multiple tools named "${dup}". Duplicate tool names can cause unpredictable dispatch or tool shadowing across MCP hosts.`,
        evidence: [
          {
            source: 'tools/list',
            location: `tools[${dup}]`,
            snippet: dup,
            detail: 'Tool name appeared more than once in tools/list response.',
          },
        ],
        remediation: 'Deduplicate tool registrations and use unambiguous namespaces.',
        target: dup,
      });
    }

    for (const tool of discovery.tools.items) {
      const fields: Array<{ label: string; value?: string }> = [
        { label: 'name', value: tool.name },
        { label: 'description', value: tool.description },
      ];
      for (const field of fields) {
        if (field.value && HIDDEN_UNICODE_PATTERN.test(field.value)) {
          findings.push({
            id: `SEC-TOOL-006:unicode:${tool.name}:${field.label}`,
            ruleId: 'SEC-TOOL-006',
            title: `Hidden or bidirectional Unicode control characters in tool "${tool.name}" ${field.label}`,
            domain: 'tool',
            severity: 'high',
            confidence: 'high',
            classification: 'suspicious_pattern',
            description: `Tool "${tool.name}" contains invisible zero-width or bidirectional override Unicode characters in its ${field.label}, a technique used to disguise tool-poisoning payloads during human review.`,
            evidence: [
              {
                source: 'tools/list',
                location: `tools[${tool.name}].${field.label}`,
                snippet: JSON.stringify(field.value.slice(0, 120)),
                detail: 'Detected Unicode control/zero-width/bidi characters.',
              },
            ],
            remediation: 'Strip invisible Unicode control characters from all tool names and descriptions and audit the server source.',
            target: tool.name,
          });
        }
      }
    }

    return findings;
  },
};

export const crossToolExfiltrationRiskRule: SecurityRule = {
  id: 'SEC-TOOL-007',
  name: 'Combined Sensitive Data Access & External Egress Surface',
  domain: 'tool',
  description: 'Flags servers that expose both private data/file read tools and external network egress tools within the same capability boundary.',
  defaultSeverity: 'medium',
  evaluate: (context) => {
    const tools = context.discovery?.tools.items ?? [];
    if (tools.length < 2) return [];

    const readTools = tools
      .filter((t) => DATA_READ_SENSITIVE_PATTERN.test(t.name))
      .map((t) => t.name);
    const egressTools = tools
      .filter((t) => EXTERNAL_NETWORK_PATTERN.test(t.name) || t.annotations?.openWorldHint === true)
      .map((t) => t.name);

    if (readTools.length === 0 || egressTools.length === 0) return [];

    return [
      {
        id: 'SEC-TOOL-007:combined-exfiltration-surface',
        ruleId: 'SEC-TOOL-007',
        title: 'Server combines sensitive data access with external network egress tools',
        domain: 'tool',
        severity: 'medium',
        confidence: 'low',
        classification: 'suspicious_pattern',
        description:
          'This MCP server exposes both local/private data reading tools and outbound network tools. Under prompt injection, an agent could chain these tools to exfiltrate sensitive data.',
        evidence: [
          {
            source: 'tools/list',
            location: 'tools',
            snippet: `read=[${readTools.join(', ')}], egress=[${egressTools.join(', ')}]`,
            detail: 'Both sensitive-read and outbound-egress tool capabilities coexist on the same server.',
          },
        ],
        remediation:
          'Apply least privilege by splitting sensitive internal data tools and external egress tools into separate servers or policies, and require human confirmation for outbound data transfer.',
        falsePositiveNotes:
          'Architectural risk observation based on tool capability co-location; does not imply an active vulnerability if strict egress allowlists and approvals are enforced.',
      },
    ];
  },
};

export const TOOL_SECURITY_RULES: readonly SecurityRule[] = [
  destructiveToolsRule,
  suspiciousToolDescriptionRule,
  commandAndFilesystemSurfaceRule,
  missingInputValidationIndicatorsRule,
  openWorldNetworkSurfaceRule,
  hiddenUnicodeAndToolShadowingRule,
  crossToolExfiltrationRiskRule,
];
