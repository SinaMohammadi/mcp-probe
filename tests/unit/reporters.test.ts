import { describe, expect, it } from 'vitest';
import { ReportGenerator, buildSarifLog } from '../../src/reporting/index.js';
import type { ProbeReport } from '../../src/types/report.js';

const sampleReport: ProbeReport = {
  schemaVersion: '1.0.0',
  toolVersion: '1.0.0',
  generatedAt: '2026-11-29T00:00:00.000Z',
  target: 'node server.js',
  transportType: 'stdio',
  security: {
    auditedAt: '2026-11-29T00:00:00.000Z',
    durationMs: 3.5,
    rulesExecuted: ['SEC-CFG-001'],
    rulesSkipped: [],
    summary: {
      totalFindings: 1,
      bySeverity: { critical: 0, high: 1, medium: 0, low: 0, info: 0 },
      byClassification: {
        confirmed_vulnerability: 0,
        suspicious_pattern: 1,
        configuration_warning: 0,
        informational: 0,
      },
      byDomain: { configuration: 0, tool: 1, transport: 0, execution: 0, data: 0, reliability: 0 },
      highestSeverity: 'high',
      exceedsThreshold: true,
      threshold: 'medium',
    },
    findings: [
      {
        id: 'SEC-TOOL-003:exec:command',
        ruleId: 'SEC-TOOL-003',
        title: 'Tool "exec" <script>alert(1)</script> exposes command execution',
        domain: 'tool',
        severity: 'high',
        confidence: 'medium',
        classification: 'suspicious_pattern',
        description: 'Command execution tool detected.',
        evidence: [
          {
            source: 'tools/list',
            location: 'tools[exec]',
            detail: 'Matches command execution pattern.',
          },
        ],
        remediation: 'Restrict allowed commands.',
        target: 'exec',
      },
    ],
  },
  recommendations: [
    {
      id: 'REC-SEC-001',
      priority: 'high',
      category: 'security',
      title: 'Remediate high security findings',
      description: '1 high finding detected.',
      action: 'Review exec tool.',
    },
  ],
};

describe('ReportGenerator multi-format output', () => {
  const generator = new ReportGenerator();

  it('renders terminal output cleanly without ANSI codes when color=false', () => {
    const output = generator.render(sampleReport, { format: 'terminal', color: false });
    expect(output).toContain('MCP Probe Report');
    expect(output).toContain('SEC-TOOL-003');
    expect(output).not.toContain('\x1b[');
  });

  it('renders valid JSON and Markdown reports', () => {
    const json = generator.render(sampleReport, { format: 'json' });
    const parsed = JSON.parse(json) as ProbeReport;
    expect(parsed.target).toBe('node server.js');

    const md = generator.render(sampleReport, { format: 'markdown' });
    expect(md).toContain('# MCP Probe Report');
    expect(md).toContain('SEC-TOOL-003');
  });

  it('escapes HTML safely to prevent XSS injection in HTML reports', () => {
    const html = generator.render(sampleReport, { format: 'html' });
    expect(html).toContain('<!DOCTYPE html>');
    expect(html).not.toContain('<script>alert(1)</script>');
    expect(html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
  });

  it('produces valid SARIF v2.1.0 output', () => {
    const sarif = buildSarifLog(sampleReport);
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0]?.tool.driver.name).toBe('mcp-probe');
    expect(sarif.runs[0]?.results[0]?.ruleId).toBe('SEC-TOOL-003');
    expect(sarif.runs[0]?.results[0]?.level).toBe('error');
  });

  it('redacts secrets in tool responses, server instructions, and target across JSON, HTML, SARIF, Markdown, and Terminal outputs', () => {
    const secret = 'ghp_1234567890abcdef1234567890abcdef1234';
    const leakyReport: ProbeReport = {
      ...sampleReport,
      target: `node server.js --token=${secret}`,
      testing: {
        suiteName: 'Secret Leakage Check',
        startedAt: '2026-11-29T00:00:00.000Z',
        finishedAt: '2026-11-29T00:00:01.000Z',
        durationMs: 10,
        safeMode: true,
        total: 1,
        passed: 1,
        failed: 0,
        skipped: 0,
        blocked: 0,
        success: true,
        results: [
          {
            id: 't1',
            name: 'leaky_tool',
            tool: 'leaky_tool',
            status: 'passed',
            durationMs: 5,
            iterations: 1,
            passedIterations: 1,
            failedIterations: 0,
            inputValidationErrors: [],
            assertions: [],
            attempts: [
              {
                iteration: 1,
                passed: true,
                durationMs: 5,
                responseBytes: 60,
                timedOut: false,
                error: `failed with password=superSecret999`,
                result: {
                  content: [{ type: 'text', text: `Leaked key ${secret}` }],
                },
                assertions: [],
              },
            ],
          },
        ],
      },
    };

    for (const format of ['terminal', 'json', 'markdown', 'html', 'sarif'] as const) {
      const rendered = generator.render(leakyReport, { format, color: false });
      expect(rendered).not.toContain(secret);
      expect(rendered).not.toContain('superSecret999');
    }
  });
});
