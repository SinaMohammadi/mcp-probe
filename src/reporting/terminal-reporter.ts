import type { SecuritySeverity } from '../types/config.js';
import type { ProbeReport } from '../types/report.js';
import { sanitizeReport } from './sanitize.js';

export interface TerminalReporterOptions {
  color?: boolean;
}

const ANSI = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  blue: '\x1b[34m',
  magenta: '\x1b[35m',
  cyan: '\x1b[36m',
  gray: '\x1b[90m',
};

const createPainter = (useColor: boolean) => ({
  bold: (s: string) => (useColor ? `${ANSI.bold}${s}${ANSI.reset}` : s),
  dim: (s: string) => (useColor ? `${ANSI.dim}${s}${ANSI.reset}` : s),
  red: (s: string) => (useColor ? `${ANSI.red}${s}${ANSI.reset}` : s),
  green: (s: string) => (useColor ? `${ANSI.green}${s}${ANSI.reset}` : s),
  yellow: (s: string) => (useColor ? `${ANSI.yellow}${s}${ANSI.reset}` : s),
  blue: (s: string) => (useColor ? `${ANSI.blue}${s}${ANSI.reset}` : s),
  magenta: (s: string) => (useColor ? `${ANSI.magenta}${s}${ANSI.reset}` : s),
  cyan: (s: string) => (useColor ? `${ANSI.cyan}${s}${ANSI.reset}` : s),
  gray: (s: string) => (useColor ? `${ANSI.gray}${s}${ANSI.reset}` : s),
});

const colorSeverity = (
  severity: SecuritySeverity,
  paint: ReturnType<typeof createPainter>,
): string => {
  const label = severity.toUpperCase().padEnd(8);
  switch (severity) {
    case 'critical':
      return paint.bold(paint.red(label));
    case 'high':
      return paint.red(label);
    case 'medium':
      return paint.yellow(label);
    case 'low':
      return paint.cyan(label);
    case 'info':
      return paint.gray(label);
  }
};

export const formatTerminalReport = (
  rawReport: ProbeReport,
  options: TerminalReporterOptions = {},
): string => {
  const report = sanitizeReport(rawReport);
  const useColor = options.color ?? (process.stdout.isTTY && !process.env.NO_COLOR);
  const p = createPainter(useColor);
  const lines: string[] = [];

  lines.push(p.bold(p.cyan('MCP Probe Report')));
  lines.push(p.gray(`Generated: ${report.generatedAt} | Target: ${report.target} (${report.transportType})`));
  lines.push('');

  // Connection & Protocol
  if (report.connection) {
    lines.push(p.bold('1. Connection & Protocol'));
    lines.push(`   State:       ${report.connection.state}`);
    lines.push(`   Connect:     ${report.connection.connectionTimeMs}ms (init ${report.connection.initializationTimeMs}ms)`);
    if (report.connection.protocol) {
      const proto = report.connection.protocol;
      const serverName = proto.serverInfo
        ? `${proto.serverInfo.name}@${proto.serverInfo.version}`
        : 'unknown';
      lines.push(`   Server:      ${serverName}`);
      lines.push(
        `   Protocol:    ${proto.negotiatedVersion} ${proto.isSupportedVersion ? p.green('(supported)') : p.yellow('(unsupported)')}`,
      );
    }
    if (report.connection.sessionId) {
      lines.push(`   Session ID:  ${report.connection.sessionId}`);
    }
    lines.push('');
  }

  // Discovery
  if (report.discovery) {
    const d = report.discovery;
    lines.push(p.bold('2. Capability Discovery'));
    lines.push(`   Features:    ${d.supportedFeatures.length > 0 ? d.supportedFeatures.join(', ') : '(none declared)'}`);
    lines.push(`   Tools:       ${d.tools.count}${d.tools.duplicateNames.length > 0 ? p.red(` (duplicates: ${d.tools.duplicateNames.join(', ')})`) : ''}`);
    lines.push(`   Resources:   ${d.resources.count} (${d.resources.templateCount} templates)`);
    lines.push(`   Prompts:     ${d.prompts.count}`);
    if (d.tools.items.length > 0) {
      lines.push('   Tool Inventory:');
      for (const tool of d.tools.items) {
        const badges: string[] = [];
        if (tool.annotations?.readOnlyHint) badges.push('read-only');
        if (tool.annotations?.destructiveHint) badges.push('destructive');
        if (tool.outputSchema) badges.push('outputSchema');
        const badgeText = badges.length > 0 ? ` [${badges.join(', ')}]` : '';
        lines.push(`     - ${p.bold(tool.name)}${badgeText}: ${tool.description ?? p.dim('(no description)')}`);
      }
    }
    lines.push('');
  }

  // Schema Validation
  if (report.validation) {
    const v = report.validation;
    lines.push(p.bold('3. Schema Validation'));
    lines.push(
      `   ${v.valid ? p.green('✓') : p.red('✗')} Tool schema validation (${v.summary.validTools}/${v.summary.totalTools} valid)`,
    );
    lines.push(
      `   ${v.summary.errorCount === 0 ? p.green('✓') : p.red('✗')} Errors: ${v.summary.errorCount}`,
    );
    lines.push(
      `   ${v.summary.warningCount === 0 ? p.green('✓') : p.yellow('⚠')} Warnings: ${v.summary.warningCount}`,
    );
    for (const issue of v.issues) {
      const symbol =
        issue.severity === 'error'
          ? p.red('✗')
          : issue.severity === 'warning'
            ? p.yellow('⚠')
            : p.cyan('ℹ');
      lines.push(
        `     ${symbol} [${issue.toolName ?? 'schema'}] ${issue.path}: ${issue.message}`,
      );
    }
    lines.push('');
  }

  // Security Audit
  if (report.security) {
    const s = report.security;
    lines.push(p.bold('4. Security Audit'));
    lines.push(
      `   Summary: CRITICAL=${s.summary.bySeverity.critical} HIGH=${s.summary.bySeverity.high} MEDIUM=${s.summary.bySeverity.medium} LOW=${s.summary.bySeverity.low} INFO=${s.summary.bySeverity.info}`,
    );
    if (s.findings.length === 0) {
      lines.push(`   ${p.green('✓')} No security findings detected across ${s.rulesExecuted.length} rule(s).`);
    } else {
      for (const finding of s.findings) {
        lines.push(
          `   ${colorSeverity(finding.severity, p)} [${finding.ruleId}] ${p.bold(finding.title)} (${finding.classification}, confidence: ${finding.confidence})`,
        );
        lines.push(`            ${finding.description}`);
        for (const ev of finding.evidence) {
          lines.push(p.gray(`            Evidence: ${ev.source} @ ${ev.location} — ${ev.detail}`));
        }
        lines.push(p.dim(`            Remediation: ${finding.remediation}`));
      }
    }
    lines.push('');
  }

  // Tool Testing
  if (report.testing) {
    const t = report.testing;
    lines.push(p.bold(`5. Tool Tests (${t.suiteName})`));
    lines.push(
      `   Total: ${t.total} | Passed: ${p.green(String(t.passed))} | Failed: ${p.red(String(t.failed))} | Blocked: ${p.yellow(String(t.blocked))} | Skipped: ${t.skipped}`,
    );
    for (const res of t.results) {
      const icon =
        res.status === 'passed'
          ? p.green('✓')
          : res.status === 'failed'
            ? p.red('✗')
            : p.yellow('⚠');
      lines.push(`   ${icon} ${res.name} (${res.tool}) — ${res.status} (${res.durationMs}ms)`);
      if (res.skipReason) {
        lines.push(p.yellow(`     Reason: ${res.skipReason}`));
      }
      for (const assertion of res.assertions) {
        if (!assertion.passed) {
          lines.push(p.red(`     Assertion failed [${assertion.name}]: ${assertion.message}`));
        }
      }
    }
    lines.push('');
  }

  // Performance
  if (report.performance) {
    const perf = report.performance;
    lines.push(p.bold('6. Performance Report'));
    lines.push(
      `   Connection Init: ${perf.connectionInitMs}ms | Server Init: ${perf.serverInitMs}ms | Discovery: ${perf.discoveryDurationMs}ms`,
    );
    for (const b of perf.toolBenchmarks) {
      lines.push('');
      lines.push(`   Tool: ${p.bold(b.tool)}`);
      lines.push(`   Iterations: ${b.iterations} (concurrency: ${b.concurrency})`);
      lines.push(`   Successful: ${p.green(String(b.successful))} | Failed: ${b.failed > 0 ? p.red(String(b.failed)) : '0'} | Timed out: ${b.timedOut}`);
      lines.push(`   Average: ${b.latency.averageMs}ms | Median: ${b.latency.medianMs}ms | P95: ${b.latency.p95Ms}ms | P99: ${b.latency.p99Ms}ms`);
      lines.push(`   Throughput: ${b.throughputRps} req/s | Avg Response Size: ${b.responseSize.averageBytes} bytes`);
    }
    lines.push('');
  }

  // Health
  if (report.health) {
    const h = report.health;
    const statusText =
      h.status === 'healthy'
        ? p.green(h.status.toUpperCase())
        : h.status === 'degraded'
          ? p.yellow(h.status.toUpperCase())
          : p.red(h.status.toUpperCase());
    lines.push(p.bold('7. Health Check'));
    lines.push(`   Overall Status: ${statusText} (${h.totalDurationMs}ms)`);
    for (const check of h.checks) {
      const icon =
        check.status === 'healthy'
          ? p.green('✓')
          : check.status === 'degraded'
            ? p.yellow('⚠')
            : p.red('✗');
      lines.push(`   ${icon} ${check.name}: ${check.message}`);
    }
    lines.push('');
  }

  // Recommendations
  if (report.recommendations.length > 0) {
    lines.push(p.bold('Recommendations'));
    for (const rec of report.recommendations) {
      const badge =
        rec.priority === 'high'
          ? p.red('[HIGH]')
          : rec.priority === 'medium'
            ? p.yellow('[MEDIUM]')
            : p.cyan('[LOW]');
      lines.push(`   ${badge} ${p.bold(rec.title)}: ${rec.action}`);
    }
    lines.push('');
  }

  return lines.join('\n');
};
