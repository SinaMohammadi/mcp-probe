import type { ProbeReport } from '../types/report.js';
import { sanitizeReport } from './sanitize.js';

const escapeHtml = (input: string): string =>
  input
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');

export const formatHtmlReport = (rawReport: ProbeReport): string => {
  const report = sanitizeReport(rawReport);
  const sections: string[] = [];

  if (report.connection) {
    const proto = report.connection.protocol;
    sections.push(`
      <section class="card">
        <h2>Connection &amp; Protocol</h2>
        <div class="grid">
          <div class="stat"><span class="label">State</span><strong>${escapeHtml(report.connection.state)}</strong></div>
          <div class="stat"><span class="label">Connection Time</span><strong>${report.connection.connectionTimeMs}ms</strong></div>
          <div class="stat"><span class="label">Protocol</span><strong>${escapeHtml(proto?.negotiatedVersion ?? 'unknown')}</strong></div>
          <div class="stat"><span class="label">Server</span><strong>${escapeHtml(proto?.serverInfo ? `${proto.serverInfo.name}@${proto.serverInfo.version}` : 'unknown')}</strong></div>
        </div>
      </section>
    `);
  }

  if (report.discovery) {
    const toolRows = report.discovery.tools.items
      .map(
        (t) => `<tr>
          <td><code>${escapeHtml(t.name)}</code></td>
          <td>${escapeHtml(t.description ?? '—')}</td>
          <td>${t.annotations?.destructiveHint ? '<span class="badge warn">destructive</span>' : '<span class="badge ok">standard</span>'}</td>
        </tr>`,
      )
      .join('');

    sections.push(`
      <section class="card">
        <h2>Capability Discovery</h2>
        <div class="grid">
          <div class="stat"><span class="label">Tools</span><strong>${report.discovery.tools.count}</strong></div>
          <div class="stat"><span class="label">Resources</span><strong>${report.discovery.resources.count}</strong></div>
          <div class="stat"><span class="label">Templates</span><strong>${report.discovery.resources.templateCount}</strong></div>
          <div class="stat"><span class="label">Prompts</span><strong>${report.discovery.prompts.count}</strong></div>
        </div>
        ${toolRows ? `<table><thead><tr><th>Tool</th><th>Description</th><th>Risk Annotation</th></tr></thead><tbody>${toolRows}</tbody></table>` : ''}
      </section>
    `);
  }

  if (report.validation) {
    const issueRows = report.validation.issues
      .map(
        (i) => `<tr>
          <td><span class="badge ${i.severity === 'error' ? 'crit' : i.severity === 'warning' ? 'warn' : 'info'}">${escapeHtml(i.severity.toUpperCase())}</span></td>
          <td><code>${escapeHtml(i.toolName ?? '—')}</code></td>
          <td><code>${escapeHtml(i.path)}</code></td>
          <td>${escapeHtml(i.message)}</td>
        </tr>`,
      )
      .join('');

    sections.push(`
      <section class="card">
        <h2>Schema Validation</h2>
        <p>Valid tools: <strong>${report.validation.summary.validTools}/${report.validation.summary.totalTools}</strong> | Errors: <strong>${report.validation.summary.errorCount}</strong> | Warnings: <strong>${report.validation.summary.warningCount}</strong></p>
        ${issueRows ? `<table><thead><tr><th>Severity</th><th>Tool</th><th>Path</th><th>Message</th></tr></thead><tbody>${issueRows}</tbody></table>` : '<p class="ok-text">All discovered tool schemas passed validation.</p>'}
      </section>
    `);
  }

  if (report.security) {
    const findingCards = report.security.findings
      .map(
        (f) => `<div class="finding sev-${escapeHtml(f.severity)}">
          <div class="finding-header">
            <span class="badge sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity.toUpperCase())}</span>
            <strong>${escapeHtml(f.ruleId)} — ${escapeHtml(f.title)}</strong>
            <span class="meta">${escapeHtml(f.classification)} · confidence: ${escapeHtml(f.confidence)}</span>
          </div>
          <p>${escapeHtml(f.description)}</p>
          <ul>${f.evidence.map((e) => `<li><strong>${escapeHtml(e.location)}:</strong> ${escapeHtml(e.detail)}${e.snippet ? ` <code>${escapeHtml(e.snippet)}</code>` : ''}</li>`).join('')}</ul>
          <p class="remediation"><strong>Remediation:</strong> ${escapeHtml(f.remediation)}</p>
        </div>`,
      )
      .join('');

    sections.push(`
      <section class="card">
        <h2>Security Audit</h2>
        <div class="grid">
          <div class="stat"><span class="label">Critical</span><strong>${report.security.summary.bySeverity.critical}</strong></div>
          <div class="stat"><span class="label">High</span><strong>${report.security.summary.bySeverity.high}</strong></div>
          <div class="stat"><span class="label">Medium</span><strong>${report.security.summary.bySeverity.medium}</strong></div>
          <div class="stat"><span class="label">Low / Info</span><strong>${report.security.summary.bySeverity.low + report.security.summary.bySeverity.info}</strong></div>
        </div>
        ${findingCards || '<p class="ok-text">No security findings detected.</p>'}
      </section>
    `);
  }

  if (report.testing) {
    const testRows = report.testing.results
      .map(
        (r) => `<tr>
          <td>${escapeHtml(r.name)}</td>
          <td><code>${escapeHtml(r.tool)}</code></td>
          <td><span class="badge ${r.status === 'passed' ? 'ok' : r.status === 'failed' ? 'crit' : 'warn'}">${escapeHtml(r.status)}</span></td>
          <td>${r.durationMs}ms</td>
        </tr>`,
      )
      .join('');

    sections.push(`
      <section class="card">
        <h2>Tool Testing — ${escapeHtml(report.testing.suiteName)}</h2>
        <p>Passed: <strong>${report.testing.passed}</strong> | Failed: <strong>${report.testing.failed}</strong> | Blocked: <strong>${report.testing.blocked}</strong> | Skipped: <strong>${report.testing.skipped}</strong></p>
        <table><thead><tr><th>Test</th><th>Tool</th><th>Status</th><th>Duration</th></tr></thead><tbody>${testRows}</tbody></table>
      </section>
    `);
  }

  if (report.performance) {
    const benchRows = report.performance.toolBenchmarks
      .map(
        (b) => `<tr>
          <td><code>${escapeHtml(b.tool)}</code></td>
          <td>${b.iterations}</td>
          <td>${b.successful}/${b.failed}</td>
          <td>${b.latency.averageMs}ms</td>
          <td>${b.latency.medianMs}ms</td>
          <td>${b.latency.p95Ms}ms</td>
          <td>${b.latency.p99Ms}ms</td>
          <td>${b.throughputRps} req/s</td>
        </tr>`,
      )
      .join('');

    sections.push(`
      <section class="card">
        <h2>Performance Report</h2>
        <div class="grid">
          <div class="stat"><span class="label">Connection Init</span><strong>${report.performance.connectionInitMs}ms</strong></div>
          <div class="stat"><span class="label">Server Init</span><strong>${report.performance.serverInitMs}ms</strong></div>
          <div class="stat"><span class="label">Discovery</span><strong>${report.performance.discoveryDurationMs}ms</strong></div>
        </div>
        ${benchRows ? `<table><thead><tr><th>Tool</th><th>Iterations</th><th>OK/Fail</th><th>Avg</th><th>Median</th><th>P95</th><th>P99</th><th>Throughput</th></tr></thead><tbody>${benchRows}</tbody></table>` : ''}
      </section>
    `);
  }

  if (report.health) {
    const checkRows = report.health.checks
      .map(
        (c) => `<tr>
          <td><code>${escapeHtml(c.name)}</code></td>
          <td><span class="badge ${c.status === 'healthy' ? 'ok' : c.status === 'degraded' ? 'warn' : 'crit'}">${escapeHtml(c.status)}</span></td>
          <td>${c.durationMs}ms</td>
          <td>${escapeHtml(c.message)}</td>
        </tr>`,
      )
      .join('');

    sections.push(`
      <section class="card">
        <h2>Health Check — ${escapeHtml(report.health.status.toUpperCase())}</h2>
        <table><thead><tr><th>Check</th><th>Status</th><th>Duration</th><th>Message</th></tr></thead><tbody>${checkRows}</tbody></table>
      </section>
    `);
  }

  if (report.recommendations.length > 0) {
    const recItems = report.recommendations
      .map(
        (r) => `<li><strong>[${escapeHtml(r.priority.toUpperCase())}] ${escapeHtml(r.title)}:</strong> ${escapeHtml(r.action)}</li>`,
      )
      .join('');
    sections.push(`<section class="card"><h2>Recommendations</h2><ul>${recItems}</ul></section>`);
  }

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>MCP Probe Report — ${escapeHtml(report.target)}</title>
<style>
  :root { color-scheme: light dark; --bg: #0f172a; --card: #1e293b; --text: #e2e8f0; --muted: #94a3b8; --border: #334155; }
  body { font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); margin: 0; padding: 2rem; line-height: 1.5; }
  main { max-width: 1080px; margin: 0 auto; }
  header { margin-bottom: 1.5rem; }
  h1 { margin: 0 0 0.25rem; font-size: 1.75rem; }
  h2 { margin-top: 0; font-size: 1.2rem; border-bottom: 1px solid var(--border); padding-bottom: 0.5rem; }
  .subtitle { color: var(--muted); font-size: 0.9rem; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 1.25rem; margin-bottom: 1.25rem; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 0.75rem; margin-bottom: 1rem; }
  .stat { background: rgba(15, 23, 42, 0.5); border: 1px solid var(--border); border-radius: 8px; padding: 0.75rem; }
  .stat .label { display: block; color: var(--muted); font-size: 0.75rem; text-transform: uppercase; }
  .stat strong { font-size: 1.1rem; }
  table { width: 100%; border-collapse: collapse; margin-top: 0.75rem; font-size: 0.9rem; }
  th, td { text-align: left; padding: 0.55rem; border-bottom: 1px solid var(--border); }
  th { color: var(--muted); font-weight: 600; }
  code { background: rgba(148, 163, 184, 0.15); padding: 0.1rem 0.35rem; border-radius: 4px; font-size: 0.85em; }
  .badge { display: inline-block; padding: 0.15rem 0.5rem; border-radius: 999px; font-size: 0.75rem; font-weight: 600; }
  .badge.ok { background: #14532d; color: #86efac; }
  .badge.warn, .badge.sev-medium { background: #713f12; color: #fde047; }
  .badge.crit, .badge.sev-critical, .badge.sev-high { background: #7f1d1d; color: #fca5a5; }
  .badge.info, .badge.sev-low, .badge.sev-info { background: #1e3a8a; color: #93c5fd; }
  .finding { border-left: 4px solid var(--border); padding: 0.75rem 1rem; margin: 0.75rem 0; background: rgba(15, 23, 42, 0.45); border-radius: 6px; }
  .finding.sev-critical, .finding.sev-high { border-left-color: #ef4444; }
  .finding.sev-medium { border-left-color: #eab308; }
  .finding-header { display: flex; flex-wrap: wrap; align-items: center; gap: 0.5rem; }
  .meta { color: var(--muted); font-size: 0.8rem; }
  .remediation { color: #cbd5e1; font-size: 0.9rem; }
  .ok-text { color: #86efac; }
</style>
</head>
<body>
<main>
  <header>
    <h1>MCP Probe Report</h1>
    <div class="subtitle">Target: <code>${escapeHtml(report.target)}</code> (${escapeHtml(report.transportType)}) · Generated: ${escapeHtml(report.generatedAt)} · v${escapeHtml(report.toolVersion)}</div>
  </header>
  ${sections.join('\n')}
</main>
</body>
</html>`;
};
