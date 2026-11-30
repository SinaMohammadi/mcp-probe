import type { SecuritySeverity } from '../types/config.js';
import type { ProbeReport } from '../types/report.js';
import type { SecurityFinding } from '../types/security.js';
import { PACKAGE_NAME, PACKAGE_VERSION } from '../utils/version.js';
import { sanitizeReport } from './sanitize.js';

type SarifLevel = 'error' | 'warning' | 'note';

const severityToSarifLevel = (severity: SecuritySeverity): SarifLevel => {
  switch (severity) {
    case 'critical':
    case 'high':
      return 'error';
    case 'medium':
      return 'warning';
    case 'low':
    case 'info':
      return 'note';
  }
};

const severityToSecurityScore = (severity: SecuritySeverity): string => {
  switch (severity) {
    case 'critical':
      return '9.5';
    case 'high':
      return '7.8';
    case 'medium':
      return '5.5';
    case 'low':
      return '3.0';
    case 'info':
      return '1.0';
  }
};

export interface SarifLog {
  $schema: string;
  version: '2.1.0';
  runs: Array<{
    tool: {
      driver: {
        name: string;
        version: string;
        informationUri: string;
        rules: Array<{
          id: string;
          name: string;
          shortDescription: { text: string };
          fullDescription: { text: string };
          help: { text: string };
          properties: {
            tags: string[];
            'security-severity': string;
          };
        }>;
      };
    };
    results: Array<{
      ruleId: string;
      level: SarifLevel;
      message: { text: string };
      locations: Array<{
        physicalLocation: {
          artifactLocation: { uri: string };
        };
        logicalLocations?: Array<{ name: string; fullyQualifiedName: string }>;
      }>;
      properties: {
        severity: SecuritySeverity;
        confidence: SecurityFinding['confidence'];
        classification: SecurityFinding['classification'];
        domain: SecurityFinding['domain'];
        remediation: string;
      };
    }>;
  }>;
}

export const buildSarifLog = (rawReport: ProbeReport): SarifLog => {
  const report = sanitizeReport(rawReport);
  const findings = report.security?.findings ?? [];
  const rulesMap = new Map<string, SecurityFinding>();
  for (const finding of findings) {
    if (!rulesMap.has(finding.ruleId)) {
      rulesMap.set(finding.ruleId, finding);
    }
  }

  const rules = [...rulesMap.values()].map((f) => ({
    id: f.ruleId,
    name: f.title,
    shortDescription: { text: f.title },
    fullDescription: { text: f.description },
    help: { text: f.remediation },
    properties: {
      tags: ['security', 'mcp', f.domain, f.classification],
      'security-severity': severityToSecurityScore(f.severity),
    },
  }));

  const results = findings.map((f) => {
    const primaryEvidence = f.evidence[0];
    const evidenceSummary = f.evidence
      .map((e) => `${e.location}: ${e.detail}`)
      .join(' | ');

    return {
      ruleId: f.ruleId,
      level: severityToSarifLevel(f.severity),
      message: {
        text: `${f.title}. ${f.description}${evidenceSummary ? ` Evidence: ${evidenceSummary}` : ''}`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: primaryEvidence?.source === 'configuration' ? 'mcp-probe.config.json' : report.target,
            },
          },
          logicalLocations: [
            {
              name: f.target ?? primaryEvidence?.location ?? report.target,
              fullyQualifiedName: primaryEvidence?.location ?? report.target,
            },
          ],
        },
      ],
      properties: {
        severity: f.severity,
        confidence: f.confidence,
        classification: f.classification,
        domain: f.domain,
        remediation: f.remediation,
      },
    };
  });

  // Also include schema validation errors in SARIF for static-analysis CI pipelines
  if (report.validation) {
    for (const issue of report.validation.issues) {
      if (issue.severity !== 'error') continue;
      if (!rules.some((r) => r.id === issue.code)) {
        rules.push({
          id: issue.code,
          name: issue.code,
          shortDescription: { text: `MCP Schema Validation: ${issue.code}` },
          fullDescription: { text: issue.message },
          help: { text: issue.suggestion ?? 'Fix the tool JSON Schema definition.' },
          properties: {
            tags: ['schema', 'mcp', 'validation'],
            'security-severity': '4.0',
          },
        });
      }
      results.push({
        ruleId: issue.code,
        level: 'error',
        message: { text: `[${issue.toolName ?? 'schema'}] ${issue.path}: ${issue.message}` },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: report.target },
            },
            logicalLocations: [
              {
                name: issue.toolName ?? 'schema',
                fullyQualifiedName: `${issue.toolName ?? 'schema'}.${issue.path}`,
              },
            ],
          },
        ],
        properties: {
          severity: 'medium',
          confidence: 'high',
          classification: 'configuration_warning',
          domain: 'tool',
          remediation: issue.suggestion ?? 'Correct the invalid JSON Schema.',
        },
      });
    }
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: PACKAGE_NAME,
            version: PACKAGE_VERSION,
            informationUri: 'https://github.com/SinaMohammadi/mcp-probe',
            rules,
          },
        },
        results,
      },
    ],
  };
};

export const formatSarifReport = (report: ProbeReport): string =>
  JSON.stringify(buildSarifLog(report), null, 2);
