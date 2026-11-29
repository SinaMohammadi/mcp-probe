import type { ProbeReport, Recommendation } from '../types/report.js';

export const generateRecommendations = (
  report: Omit<ProbeReport, 'recommendations'>,
): Recommendation[] => {
  const recommendations: Recommendation[] = [];

  if (report.discovery) {
    if (!report.discovery.protocol.isSupportedVersion) {
      recommendations.push({
        id: 'REC-PROTO-001',
        priority: 'high',
        category: 'protocol',
        title: 'Upgrade MCP protocol version',
        description: `Server negotiated protocol version "${report.discovery.protocol.negotiatedVersion}", which is outside the currently supported versions.`,
        action: 'Update the server to a recent official MCP SDK release.',
      });
    }

    if (report.discovery.tools.duplicateNames.length > 0) {
      recommendations.push({
        id: 'REC-SCHEMA-001',
        priority: 'high',
        category: 'schema',
        title: 'Resolve duplicate tool names',
        description: `Duplicate tool names detected: ${report.discovery.tools.duplicateNames.join(', ')}.`,
        action: 'Ensure every registered MCP tool has a globally unique identifier.',
      });
    }
  }

  if (report.validation && !report.validation.valid) {
    recommendations.push({
      id: 'REC-SCHEMA-002',
      priority: 'high',
      category: 'schema',
      title: 'Fix invalid JSON Schema definitions',
      description: `${report.validation.summary.invalidTools} tool(s) have schema validation errors (${report.validation.summary.errorCount} total error(s)).`,
      action: 'Review the schema validation errors and ensure every inputSchema is a valid JSON Schema object with root type "object".',
    });
  }

  if (report.validation && report.validation.summary.warningCount > 0) {
    recommendations.push({
      id: 'REC-SCHEMA-003',
      priority: 'low',
      category: 'schema',
      title: 'Add missing tool and parameter descriptions',
      description: `${report.validation.summary.warningCount} schema quality warning(s) were detected (such as missing descriptions or untyped properties).`,
      action: 'Document all tools and input properties clearly to improve LLM tool-selection accuracy.',
    });
  }

  if (report.security) {
    const criticalOrHigh =
      report.security.summary.bySeverity.critical + report.security.summary.bySeverity.high;
    if (criticalOrHigh > 0) {
      recommendations.push({
        id: 'REC-SEC-001',
        priority: 'high',
        category: 'security',
        title: 'Remediate critical/high security findings',
        description: `Security audit identified ${report.security.summary.bySeverity.critical} critical and ${report.security.summary.bySeverity.high} high severity finding(s).`,
        action: 'Address confirmed vulnerabilities first (exposed credentials, plaintext remote HTTP, TLS overrides), then review high-risk tool patterns.',
      });
    }
  }

  if (report.performance) {
    for (const bench of report.performance.toolBenchmarks) {
      if (bench.errorRate > 0) {
        recommendations.push({
          id: `REC-PERF-ERR-${bench.tool}`,
          priority: 'high',
          category: 'reliability',
          title: `Investigate errors during "${bench.tool}" benchmark`,
          description: `Tool "${bench.tool}" failed ${bench.failed}/${bench.iterations} calls (${bench.errorRate}% error rate, ${bench.timeoutRate}% timeout rate).`,
          action: 'Inspect server error logs, increase timeouts if appropriate, and add retry/rate-limit handling.',
        });
      }
      if (bench.latency.p95Ms > 2_000) {
        recommendations.push({
          id: `REC-PERF-LAT-${bench.tool}`,
          priority: 'medium',
          category: 'performance',
          title: `Optimize high P95 latency on "${bench.tool}"`,
          description: `Tool "${bench.tool}" P95 latency reached ${bench.latency.p95Ms}ms (median ${bench.latency.medianMs}ms).`,
          action: 'Profile downstream dependencies, add caching, or stream incremental progress for long-running operations.',
        });
      }
    }
  }

  if (report.health && report.health.status !== 'healthy') {
    recommendations.push({
      id: 'REC-HEALTH-001',
      priority: report.health.status === 'unhealthy' ? 'high' : 'medium',
      category: 'reliability',
      title: `Server health check reported "${report.health.status}"`,
      description: 'One or more health checks failed or exceeded acceptable latency.',
      action: 'Inspect failed health checks and server stderr logs to stabilize startup, discovery, and ping responsiveness.',
    });
  }

  return recommendations;
};
