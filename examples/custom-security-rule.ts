import { MCPProbe, type SecurityRule } from '@sinamoohammadi/mcp-probe';

const requireReadOnlyAnnotationsRule: SecurityRule = {
  id: 'ORG-SEC-001',
  name: 'Require Explicit MCP Tool Annotations',
  domain: 'tool',
  description: 'Organization policy requiring every tool to declare readOnlyHint or destructiveHint.',
  defaultSeverity: 'low',
  evaluate: (context) => {
    const tools = context.discovery?.tools.items ?? [];
    return tools
      .filter((t) => t.annotations?.readOnlyHint === undefined && t.annotations?.destructiveHint === undefined)
      .map((tool) => ({
        id: `ORG-SEC-001:${tool.name}`,
        ruleId: 'ORG-SEC-001',
        title: `Tool "${tool.name}" does not declare MCP safety annotations`,
        domain: 'tool' as const,
        severity: 'low' as const,
        confidence: 'high' as const,
        classification: 'configuration_warning' as const,
        description: `Tool "${tool.name}" omits both readOnlyHint and destructiveHint.`,
        evidence: [
          {
            source: 'tools/list',
            location: `tools[${tool.name}].annotations`,
            detail: 'annotations.readOnlyHint and annotations.destructiveHint are undefined.',
          },
        ],
        remediation: 'Declare MCP ToolAnnotations on all production tools.',
        target: tool.name,
      }));
  },
};

const probe = new MCPProbe({
  transport: {
    type: 'http',
    url: 'http://localhost:3000/mcp',
  },
});

probe.registerSecurityRule(requireReadOnlyAnnotationsRule);
export { probe };
