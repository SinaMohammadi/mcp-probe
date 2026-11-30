import type { SecurityFinding, SecurityRule } from '../../types/security.js';
import { validateJsonSchemaDefinition } from '../../validation/json-schema-validator.js';

const MUTATING_TOOL_NAME_PATTERN =
  /(^|[_.-])(delete|remove|destroy|drop|purge|wipe|write|create|update|insert|modify|patch|put|set|reset|exec|run)($|[_.-])/i;

const LIMIT_PARAM_PATTERN = /^(limit|max|max_results|count|page_size|pageSize|per_page|perPage|top|take|batch_size|batchSize)$/i;

const VALID_URI_SCHEME_PATTERN = /^[a-zA-Z][a-zA-Z0-9+.-]*:/;

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

export const declaredCapabilityFailureRule: SecurityRule = {
  id: 'BUG-PROTO-001',
  name: 'Declared MCP Capability Failed During Discovery',
  domain: 'reliability',
  description: 'Detects when a server advertises tools, resources, or prompts in initialize capabilities but fails when queried.',
  defaultSeverity: 'high',
  evaluate: (context) => {
    const discovery = context.discovery;
    if (!discovery) return [];

    const findings: SecurityFinding[] = [];
    const checks = [
      { name: 'tools', method: 'tools/list', status: discovery.tools.status },
      { name: 'resources', method: 'resources/list', status: discovery.resources.status },
      { name: 'prompts', method: 'prompts/list', status: discovery.prompts.status },
    ];

    for (const item of checks) {
      if (item.status.supported && item.status.attempted && !item.status.succeeded) {
        findings.push({
          id: `BUG-PROTO-001:${item.name}`,
          ruleId: 'BUG-PROTO-001',
          title: `Advertised capability "${item.name}" failed on ${item.method}`,
          domain: 'reliability',
          severity: 'high',
          confidence: 'high',
          classification: 'confirmed_vulnerability',
          description: `The server declared "${item.name}" support during MCP initialization, but calling ${item.method} failed (${item.status.error ?? 'unknown error'}).`,
          evidence: [
            {
              source: item.method,
              location: `capabilities.${item.name}`,
              snippet: item.status.error?.slice(0, 140),
              detail: `${item.method} failed despite being advertised in serverCapabilities.`,
            },
          ],
          remediation: `Implement the ${item.method} handler cleanly or remove "${item.name}" from declared serverCapabilities.`,
          target: item.method,
        });
      }
    }

    return findings;
  },
};

export const missingServerIdentityRule: SecurityRule = {
  id: 'BUG-PROTO-002',
  name: 'Missing or Placeholder Server Identity Metadata',
  domain: 'reliability',
  description: 'Flags MCP servers that omit serverInfo name/version or report placeholder versions like 0.0.0.',
  defaultSeverity: 'low',
  evaluate: (context) => {
    const protocol = context.discovery?.protocol ?? context.diagnostics?.protocol;
    if (!protocol) return [];

    const info = protocol.serverInfo;
    if (!info || !info.name.trim() || !info.version.trim()) {
      return [
        {
          id: 'BUG-PROTO-002:missing-info',
          ruleId: 'BUG-PROTO-002',
          title: 'MCP server omitted serverInfo name or version during initialize',
          domain: 'reliability',
          severity: 'low',
          confidence: 'high',
          classification: 'configuration_warning',
          description:
            'Server initialization response lacked a complete serverInfo.name or serverInfo.version, complicating debugging, audit trails, and version compatibility checks.',
          evidence: [
            {
              source: 'initialize',
              location: 'protocol.serverInfo',
              snippet: JSON.stringify(info ?? null),
              detail: 'Missing or empty serverInfo name/version.',
            },
          ],
          remediation: 'Provide a descriptive package name and valid semantic version in MCP Server constructor metadata.',
        },
      ];
    }

    if (/^(0\.0\.0|dev|unknown|todo|placeholder)$/i.test(info.version.trim())) {
      return [
        {
          id: 'BUG-PROTO-002:placeholder-version',
          ruleId: 'BUG-PROTO-002',
          title: `MCP server reports placeholder version "${info.version}"`,
          domain: 'reliability',
          severity: 'info',
          confidence: 'high',
          classification: 'informational',
          description: `Server "${info.name}" reports a non-release placeholder version "${info.version}".`,
          evidence: [
            {
              source: 'initialize',
              location: 'protocol.serverInfo.version',
              snippet: `${info.name}@${info.version}`,
              detail: 'Placeholder version string detected.',
            },
          ],
          remediation: 'Inject the real package.json version into MCP server metadata at build or startup time.',
        },
      ];
    }

    return [];
  },
};

export const contradictoryToolAnnotationsRule: SecurityRule = {
  id: 'BUG-TOOL-001',
  name: 'Contradictory or Misleading MCP Tool Annotations',
  domain: 'reliability',
  description: 'Detects logically impossible MCP ToolAnnotations (such as readOnlyHint: true with destructiveHint: true) or readOnlyHint on mutating tool names.',
  defaultSeverity: 'medium',
  evaluate: (context) => {
    const tools = context.discovery?.tools.items ?? [];
    const findings: SecurityFinding[] = [];

    for (const tool of tools) {
      const ann = tool.annotations;
      if (!ann) continue;

      if (ann.readOnlyHint === true && ann.destructiveHint === true) {
        findings.push({
          id: `BUG-TOOL-001:contradiction:${tool.name}`,
          ruleId: 'BUG-TOOL-001',
          title: `Contradictory annotations on tool "${tool.name}" (readOnlyHint & destructiveHint both true)`,
          domain: 'reliability',
          severity: 'medium',
          confidence: 'high',
          classification: 'configuration_warning',
          description: `Tool "${tool.name}" declares both readOnlyHint: true and destructiveHint: true. MCP clients rely on these hints for auto-approval vs confirmation prompts.`,
          evidence: [
            {
              source: 'tools/list',
              location: `tools[${tool.name}].annotations`,
              snippet: JSON.stringify(ann),
              detail: 'readOnlyHint and destructiveHint cannot both be true.',
            },
          ],
          remediation: 'Set readOnlyHint: false when destructiveHint: true, or destructiveHint: false for genuinely read-only tools.',
          target: tool.name,
        });
      } else if (ann.readOnlyHint === true && MUTATING_TOOL_NAME_PATTERN.test(tool.name)) {
        findings.push({
          id: `BUG-TOOL-001:misleading-readonly:${tool.name}`,
          ruleId: 'BUG-TOOL-001',
          title: `Tool "${tool.name}" has mutating name but declares readOnlyHint: true`,
          domain: 'reliability',
          severity: 'medium',
          confidence: 'medium',
          classification: 'suspicious_pattern',
          description: `Tool "${tool.name}" is marked readOnlyHint: true even though its name suggests state mutation. Incorrect readOnlyHint can cause MCP hosts to auto-approve mutating calls without user confirmation.`,
          evidence: [
            {
              source: 'tools/list',
              location: `tools[${tool.name}].annotations.readOnlyHint`,
              snippet: `${tool.name} (readOnlyHint: true)`,
              detail: 'Mutating verb in tool name conflicts with readOnlyHint: true.',
            },
          ],
          remediation: 'Verify whether the tool modifies any external/local state; if so, remove readOnlyHint: true.',
          falsePositiveNotes: 'Dry-run or preview tools (e.g., preview_delete) may legitimately be read-only.',
          target: tool.name,
        });
      }
    }

    return findings;
  },
};

export const brokenToolSchemaBugRule: SecurityRule = {
  id: 'BUG-TOOL-002',
  name: 'Malformed or Non-Compliant Tool JSON Schema',
  domain: 'reliability',
  description: 'Detects schema bugs (missing required properties, inverted numeric/length bounds, invalid regexes, non-object root) that break LLM tool-calling.',
  defaultSeverity: 'medium',
  evaluate: (context) => {
    const tools = context.discovery?.tools.items ?? [];
    const findings: SecurityFinding[] = [];

    for (const tool of tools) {
      const schemaIssues = validateJsonSchemaDefinition(tool.inputSchema, {
        toolName: tool.name,
        requireRootObject: true,
        checkDescriptions: false,
      }).filter((i) => i.severity === 'error');

      if (schemaIssues.length === 0) continue;

      findings.push({
        id: `BUG-TOOL-002:${tool.name}`,
        ruleId: 'BUG-TOOL-002',
        title: `Tool "${tool.name}" has ${schemaIssues.length} JSON Schema defect(s)`,
        domain: 'reliability',
        severity: 'medium',
        confidence: 'high',
        classification: 'configuration_warning',
        description: `Tool "${tool.name}" exposes an invalid JSON Schema that many MCP hosts and LLM APIs will reject at runtime.`,
        evidence: schemaIssues.slice(0, 5).map((issue) => ({
          source: 'tools/list',
          location: `tools[${tool.name}].${issue.path}`,
          detail: `${issue.code}: ${issue.message}`,
        })),
        remediation:
          'Fix all reported JSON Schema errors (ensure root type is "object", all required keys exist in properties, and regex/range bounds are valid).',
        target: tool.name,
      });
    }

    return findings;
  },
};

export const excessiveToolContextBloatRule: SecurityRule = {
  id: 'BUG-TOOL-003',
  name: 'Excessive Tool Count or Oversized Tool Descriptions (Context Bloat)',
  domain: 'reliability',
  description: 'Flags servers exposing very large tool inventories (>40 tools) or oversized tool descriptions (>1,500 chars) that degrade LLM tool selection accuracy.',
  defaultSeverity: 'low',
  evaluate: (context) => {
    const tools = context.discovery?.tools.items ?? [];
    const findings: SecurityFinding[] = [];

    if (tools.length > 40) {
      findings.push({
        id: 'BUG-TOOL-003:tool-count',
        ruleId: 'BUG-TOOL-003',
        title: `Large tool surface (${tools.length} tools) may degrade LLM tool selection and inflate token cost`,
        domain: 'reliability',
        severity: 'low',
        confidence: 'high',
        classification: 'informational',
        description: `Server exposes ${tools.length} tools simultaneously. Very large tool registries consume significant prompt context and increase tool-selection mistakes.`,
        evidence: [
          {
            source: 'tools/list',
            location: 'tools.length',
            snippet: `${tools.length} tools`,
            detail: 'Exceeds recommended soft threshold of 40 tools per MCP server.',
          },
        ],
        remediation: 'Group related operations into cohesive tools or split responsibilities across focused MCP servers.',
      });
    }

    for (const tool of tools) {
      const descLen = tool.description?.length ?? 0;
      if (descLen > 1_500) {
        findings.push({
          id: `BUG-TOOL-003:desc-len:${tool.name}`,
          ruleId: 'BUG-TOOL-003',
          title: `Oversized description on tool "${tool.name}" (${descLen} characters)`,
          domain: 'reliability',
          severity: 'low',
          confidence: 'high',
          classification: 'configuration_warning',
          description: `Tool "${tool.name}" has a ${descLen}-character description, inflating token overhead on every request and increasing surface area for hidden prompt instructions.`,
          evidence: [
            {
              source: 'tools/list',
              location: `tools[${tool.name}].description`,
              snippet: `${descLen} chars`,
              detail: 'Description exceeds 1,500 characters.',
            },
          ],
          remediation: 'Keep tool descriptions concise (<500 chars) and move detailed documentation to MCP resources or parameter descriptions.',
          target: tool.name,
        });
      }
    }

    return findings;
  },
};

export const unboundedLimitAndArrayParamsRule: SecurityRule = {
  id: 'BUG-TOOL-004',
  name: 'Unbounded Limit or Array Parameters (Resource Exhaustion Risk)',
  domain: 'reliability',
  description: 'Detects pagination/limit numeric parameters lacking a "maximum" bound or array inputs lacking "maxItems".',
  defaultSeverity: 'low',
  evaluate: (context) => {
    const tools = context.discovery?.tools.items ?? [];
    const findings: SecurityFinding[] = [];

    for (const tool of tools) {
      const props = isRecord(tool.inputSchema.properties) ? tool.inputSchema.properties : null;
      if (!props) continue;

      for (const [paramName, paramSchema] of Object.entries(props)) {
        if (!isRecord(paramSchema)) continue;

        const isNumeric = paramSchema.type === 'number' || paramSchema.type === 'integer';
        if (isNumeric && LIMIT_PARAM_PATTERN.test(paramName) && paramSchema.maximum === undefined) {
          findings.push({
            id: `BUG-TOOL-004:limit:${tool.name}:${paramName}`,
            ruleId: 'BUG-TOOL-004',
            title: `Unbounded limit parameter "${paramName}" on tool "${tool.name}"`,
            domain: 'reliability',
            severity: 'low',
            confidence: 'medium',
            classification: 'configuration_warning',
            description: `Tool "${tool.name}" declares numeric limit parameter "${paramName}" without a JSON Schema "maximum", risking unbounded database/API responses or OOM errors.`,
            evidence: [
              {
                source: 'tools/list',
                location: `tools[${tool.name}].inputSchema.properties.${paramName}`,
                snippet: JSON.stringify(paramSchema).slice(0, 120),
                detail: 'Numeric pagination/limit parameter has no "maximum" constraint.',
              },
            ],
            remediation: 'Add explicit "minimum" (e.g. 1) and "maximum" (e.g. 100) schema bounds and enforce the cap server-side.',
            target: `${tool.name}.${paramName}`,
          });
        }

        if (paramSchema.type === 'array' && paramSchema.maxItems === undefined) {
          findings.push({
            id: `BUG-TOOL-004:array:${tool.name}:${paramName}`,
            ruleId: 'BUG-TOOL-004',
            title: `Unbounded array parameter "${paramName}" on tool "${tool.name}"`,
            domain: 'reliability',
            severity: 'info',
            confidence: 'low',
            classification: 'informational',
            description: `Array parameter "${paramName}" on tool "${tool.name}" has no "maxItems" constraint.`,
            evidence: [
              {
                source: 'tools/list',
                location: `tools[${tool.name}].inputSchema.properties.${paramName}`,
                snippet: JSON.stringify(paramSchema).slice(0, 120),
                detail: 'Array input does not specify maxItems.',
              },
            ],
            remediation: 'Set a reasonable "maxItems" cap in the schema and enforce it server-side.',
            target: `${tool.name}.${paramName}`,
          });
        }
      }
    }

    return findings;
  },
};

export const invalidResourceAndTemplateRule: SecurityRule = {
  id: 'BUG-RES-001',
  name: 'Invalid Resource URIs, Duplicate URIs, or Malformed URI Templates',
  domain: 'reliability',
  description: 'Detects malformed or duplicate resource URIs and unbalanced braces in resource URI templates.',
  defaultSeverity: 'medium',
  evaluate: (context) => {
    const resources = context.discovery?.resources.items ?? [];
    const templates = context.discovery?.resources.templates ?? [];
    const findings: SecurityFinding[] = [];

    const seenUris = new Set<string>();
    for (const res of resources) {
      if (!VALID_URI_SCHEME_PATTERN.test(res.uri)) {
        findings.push({
          id: `BUG-RES-001:invalid-uri:${res.name}`,
          ruleId: 'BUG-RES-001',
          title: `Resource "${res.name}" has invalid URI without a valid scheme`,
          domain: 'reliability',
          severity: 'medium',
          confidence: 'high',
          classification: 'configuration_warning',
          description: `Resource "${res.name}" declares URI "${res.uri}", which does not start with a valid RFC 3986 URI scheme (e.g., file://, https://, custom://).`,
          evidence: [
            {
              source: 'resources/list',
              location: `resources[${res.name}].uri`,
              snippet: res.uri,
              detail: 'URI does not match ^[a-zA-Z][a-zA-Z0-9+.-]*:',
            },
          ],
          remediation: 'Use valid RFC 3986 URIs with an explicit scheme for every MCP resource.',
          target: res.name,
        });
      }

      if (seenUris.has(res.uri)) {
        findings.push({
          id: `BUG-RES-001:duplicate-uri:${res.uri}`,
          ruleId: 'BUG-RES-001',
          title: `Duplicate resource URI "${res.uri}"`,
          domain: 'reliability',
          severity: 'low',
          confidence: 'high',
          classification: 'configuration_warning',
          description: `Multiple resources share the identical URI "${res.uri}".`,
          evidence: [
            {
              source: 'resources/list',
              location: `resources[${res.name}].uri`,
              snippet: res.uri,
              detail: 'Duplicate resource URI detected.',
            },
          ],
          remediation: 'Assign unique URIs to each resource.',
          target: res.name,
        });
      }
      seenUris.add(res.uri);
    }

    for (const tpl of templates) {
      const openCount = (tpl.uriTemplate.match(/\{/g) ?? []).length;
      const closeCount = (tpl.uriTemplate.match(/\}/g) ?? []).length;
      const hasEmptyPlaceholder = /\{\s*\}/.test(tpl.uriTemplate);

      if (openCount !== closeCount || hasEmptyPlaceholder || !VALID_URI_SCHEME_PATTERN.test(tpl.uriTemplate)) {
        findings.push({
          id: `BUG-RES-001:malformed-template:${tpl.name}`,
          ruleId: 'BUG-RES-001',
          title: `Malformed resource URI template on "${tpl.name}"`,
          domain: 'reliability',
          severity: 'medium',
          confidence: 'high',
          classification: 'configuration_warning',
          description: `Resource template "${tpl.name}" has a malformed RFC 6570 uriTemplate ("${tpl.uriTemplate}").`,
          evidence: [
            {
              source: 'resources/templates/list',
              location: `resourceTemplates[${tpl.name}].uriTemplate`,
              snippet: tpl.uriTemplate,
              detail: 'Unbalanced braces, empty placeholder, or missing URI scheme.',
            },
          ],
          remediation: 'Use valid RFC 6570 URI templates with a valid scheme and non-empty {variable} placeholders.',
          target: tpl.name,
        });
      }
    }

    return findings;
  },
};

export const promptDefinitionBugsRule: SecurityRule = {
  id: 'BUG-PROMPT-001',
  name: 'Prompt Definition Defects (Duplicates or Missing Metadata)',
  domain: 'reliability',
  description: 'Detects duplicate prompt names, duplicate argument names within a prompt, or prompts missing descriptions.',
  defaultSeverity: 'low',
  evaluate: (context) => {
    const prompts = context.discovery?.prompts.items ?? [];
    const findings: SecurityFinding[] = [];
    const seenPrompts = new Set<string>();

    for (const prompt of prompts) {
      if (seenPrompts.has(prompt.name)) {
        findings.push({
          id: `BUG-PROMPT-001:duplicate-prompt:${prompt.name}`,
          ruleId: 'BUG-PROMPT-001',
          title: `Duplicate prompt name "${prompt.name}"`,
          domain: 'reliability',
          severity: 'medium',
          confidence: 'high',
          classification: 'configuration_warning',
          description: `Server advertised multiple prompts named "${prompt.name}".`,
          evidence: [
            {
              source: 'prompts/list',
              location: `prompts[${prompt.name}]`,
              snippet: prompt.name,
              detail: 'Duplicate prompt name detected.',
            },
          ],
          remediation: 'Ensure every MCP prompt has a unique name.',
          target: prompt.name,
        });
      }
      seenPrompts.add(prompt.name);

      const seenArgs = new Set<string>();
      for (const arg of prompt.arguments) {
        if (seenArgs.has(arg.name)) {
          findings.push({
            id: `BUG-PROMPT-001:duplicate-arg:${prompt.name}:${arg.name}`,
            ruleId: 'BUG-PROMPT-001',
            title: `Duplicate argument "${arg.name}" in prompt "${prompt.name}"`,
            domain: 'reliability',
            severity: 'medium',
            confidence: 'high',
            classification: 'configuration_warning',
            description: `Prompt "${prompt.name}" defines argument "${arg.name}" more than once.`,
            evidence: [
              {
                source: 'prompts/list',
                location: `prompts[${prompt.name}].arguments`,
                snippet: arg.name,
                detail: 'Duplicate prompt argument name.',
              },
            ],
            remediation: 'Remove duplicate argument definitions from the prompt.',
            target: `${prompt.name}.${arg.name}`,
          });
        }
        seenArgs.add(arg.name);
      }

      if (!prompt.description || prompt.description.trim().length === 0) {
        findings.push({
          id: `BUG-PROMPT-001:missing-desc:${prompt.name}`,
          ruleId: 'BUG-PROMPT-001',
          title: `Prompt "${prompt.name}" is missing a description`,
          domain: 'reliability',
          severity: 'info',
          confidence: 'high',
          classification: 'informational',
          description: `Prompt "${prompt.name}" omits a human-readable description.`,
          evidence: [
            {
              source: 'prompts/list',
              location: `prompts[${prompt.name}].description`,
              detail: 'Missing prompt description.',
            },
          ],
          remediation: 'Add a concise description so MCP clients can present the prompt clearly to users.',
          target: prompt.name,
        });
      }
    }

    return findings;
  },
};

export const RELIABILITY_AND_BUG_RULES: readonly SecurityRule[] = [
  declaredCapabilityFailureRule,
  missingServerIdentityRule,
  contradictoryToolAnnotationsRule,
  brokenToolSchemaBugRule,
  excessiveToolContextBloatRule,
  unboundedLimitAndArrayParamsRule,
  invalidResourceAndTemplateRule,
  promptDefinitionBugsRule,
];
