import type { ProbeReport } from '../types/report.js';
import { sanitizeReport } from './sanitize.js';

const escapeMd = (text: string): string => text.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');

export const formatMarkdownReport = (rawReport: ProbeReport): string => {
  const report = sanitizeReport(rawReport);
  const lines: string[] = [];

  lines.push('# MCP Probe Report');
  lines.push('');
  lines.push(`- **Generated:** ${report.generatedAt}`);
  lines.push(`- **Target:** \`${report.target}\``);
  lines.push(`- **Transport:** \`${report.transportType}\``);
  lines.push(`- **Tool Version:** \`${report.toolVersion}\``);
  lines.push('');

  if (report.connection) {
    lines.push('## Connection & Protocol');
    lines.push('');
    lines.push(`- **State:** ${report.connection.state}`);
    lines.push(`- **Connection Time:** ${report.connection.connectionTimeMs}ms`);
    lines.push(`- **Initialization Time:** ${report.connection.initializationTimeMs}ms`);
    if (report.connection.protocol) {
      const proto = report.connection.protocol;
      lines.push(
        `- **Server:** ${proto.serverInfo ? `${proto.serverInfo.name}@${proto.serverInfo.version}` : 'unknown'}`,
      );
      lines.push(`- **Protocol Version:** \`${proto.negotiatedVersion}\` (supported: ${proto.isSupportedVersion})`);
    }
    lines.push('');
  }

  if (report.discovery) {
    const d = report.discovery;
    lines.push('## Capability Discovery');
    lines.push('');
    lines.push(`- **Supported Features:** ${d.supportedFeatures.map((f) => `\`${f}\``).join(', ') || 'None'}`);
    lines.push(`- **Tools:** ${d.tools.count}`);
    lines.push(`- **Resources:** ${d.resources.count} (${d.resources.templateCount} templates)`);
    lines.push(`- **Prompts:** ${d.prompts.count}`);
    lines.push('');

    if (d.tools.items.length > 0) {
      lines.push('### Tools');
      lines.push('');
      lines.push('| Name | Description | Destructive Hint | Output Schema |');
      lines.push('| --- | --- | --- | --- |');
      for (const tool of d.tools.items) {
        lines.push(
          `| \`${escapeMd(tool.name)}\` | ${escapeMd(tool.description ?? '—')} | ${tool.annotations?.destructiveHint ? 'Yes' : 'No'} | ${tool.outputSchema ? 'Yes' : 'No'} |`,
        );
      }
      lines.push('');
    }

    if (d.resources.items.length > 0) {
      lines.push('### Resources');
      lines.push('');
      lines.push('| Name | URI | MIME Type |');
      lines.push('| --- | --- | --- |');
      for (const res of d.resources.items) {
        lines.push(`| \`${escapeMd(res.name)}\` | \`${escapeMd(res.uri)}\` | ${escapeMd(res.mimeType ?? '—')} |`);
      }
      lines.push('');
    }

    if (d.prompts.items.length > 0) {
      lines.push('### Prompts');
      lines.push('');
      lines.push('| Name | Description | Required Arguments |');
      lines.push('| --- | --- | --- |');
      for (const prompt of d.prompts.items) {
        lines.push(
          `| \`${escapeMd(prompt.name)}\` | ${escapeMd(prompt.description ?? '—')} | ${prompt.requiredArguments.map((a) => `\`${a}\``).join(', ') || 'None'} |`,
        );
      }
      lines.push('');
    }
  }

  if (report.validation) {
    const v = report.validation;
    lines.push('## Schema Validation');
    lines.push('');
    lines.push(
      `- **Valid:** ${v.valid ? 'Yes' : 'No'} (${v.summary.validTools}/${v.summary.totalTools} tools valid, ${v.summary.errorCount} errors, ${v.summary.warningCount} warnings)`,
    );
    lines.push('');
    if (v.issues.length > 0) {
      lines.push('| Severity | Tool | Path | Message |');
      lines.push('| --- | --- | --- | --- |');
      for (const issue of v.issues) {
        lines.push(
          `| ${issue.severity.toUpperCase()} | \`${escapeMd(issue.toolName ?? '—')}\` | \`${escapeMd(issue.path)}\` | ${escapeMd(issue.message)} |`,
        );
      }
      lines.push('');
    }
  }

  if (report.security) {
    const s = report.security;
    lines.push('## Security Audit');
    lines.push('');
    lines.push(
      `- **Findings:** ${s.summary.totalFindings} (Critical: ${s.summary.bySeverity.critical}, High: ${s.summary.bySeverity.high}, Medium: ${s.summary.bySeverity.medium}, Low: ${s.summary.bySeverity.low}, Info: ${s.summary.bySeverity.info})`,
    );
    lines.push('');
    for (const finding of s.findings) {
      lines.push(`### [${finding.severity.toUpperCase()}] ${finding.ruleId} — ${finding.title}`);
      lines.push('');
      lines.push(`- **Classification:** ${finding.classification}`);
      lines.push(`- **Confidence:** ${finding.confidence}`);
      lines.push(`- **Domain:** ${finding.domain}`);
      lines.push(`- **Description:** ${finding.description}`);
      for (const ev of finding.evidence) {
        lines.push(`- **Evidence (\`${ev.location}\`):** ${ev.detail}${ev.snippet ? ` (\`${escapeMd(ev.snippet)}\`)` : ''}`);
      }
      lines.push(`- **Remediation:** ${finding.remediation}`);
      if (finding.falsePositiveNotes) {
        lines.push(`- **Notes / Caveats:** ${finding.falsePositiveNotes}`);
      }
      lines.push('');
    }
  }

  if (report.testing) {
    const t = report.testing;
    lines.push(`## Tool Testing (${t.suiteName})`);
    lines.push('');
    lines.push(
      `- **Result:** ${t.success ? 'PASSED' : 'FAILED'} (${t.passed}/${t.total} passed, ${t.failed} failed, ${t.blocked} blocked, ${t.skipped} skipped)`,
    );
    lines.push('');
    lines.push('| Test | Tool | Status | Duration |');
    lines.push('| --- | --- | --- | --- |');
    for (const r of t.results) {
      lines.push(`| ${escapeMd(r.name)} | \`${escapeMd(r.tool)}\` | ${r.status} | ${r.durationMs}ms |`);
    }
    lines.push('');
  }

  if (report.performance) {
    const perf = report.performance;
    lines.push('## Performance');
    lines.push('');
    lines.push(`- **Connection Init:** ${perf.connectionInitMs}ms`);
    lines.push(`- **Server Init:** ${perf.serverInitMs}ms`);
    lines.push(`- **Discovery:** ${perf.discoveryDurationMs}ms`);
    lines.push('');
    if (perf.toolBenchmarks.length > 0) {
      lines.push('| Tool | Iterations | Success | Failed | Avg | Median | P95 | P99 | RPS |');
      lines.push('| --- | --- | --- | --- | --- | --- | --- | --- | --- |');
      for (const b of perf.toolBenchmarks) {
        lines.push(
          `| \`${escapeMd(b.tool)}\` | ${b.iterations} | ${b.successful} | ${b.failed} | ${b.latency.averageMs}ms | ${b.latency.medianMs}ms | ${b.latency.p95Ms}ms | ${b.latency.p99Ms}ms | ${b.throughputRps} |`,
        );
      }
      lines.push('');
    }
  }

  if (report.health) {
    const h = report.health;
    lines.push('## Health Check');
    lines.push('');
    lines.push(`- **Overall Status:** ${h.status.toUpperCase()} (${h.totalDurationMs}ms)`);
    lines.push('');
    lines.push('| Check | Status | Duration | Details |');
    lines.push('| --- | --- | --- | --- |');
    for (const check of h.checks) {
      lines.push(`| \`${check.name}\` | ${check.status} | ${check.durationMs}ms | ${escapeMd(check.message)} |`);
    }
    lines.push('');
  }

  if (report.recommendations.length > 0) {
    lines.push('## Recommendations');
    lines.push('');
    for (const rec of report.recommendations) {
      lines.push(`- **[${rec.priority.toUpperCase()}] ${rec.title}:** ${rec.action}`);
    }
    lines.push('');
  }

  return lines.join('\n');
};
