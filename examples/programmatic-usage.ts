import { MCPProbe } from '@sinamoohammadi/mcp-probe';

const run = async (): Promise<void> => {
  const probe = new MCPProbe({
    transport: {
      type: 'stdio',
      command: 'node',
      args: ['server.js'],
    },
    security: {
      enabled: true,
      severityThreshold: 'medium',
      failOnSeverity: 'high',
    },
  });

  try {
    const report = await probe.inspect({ includeHealth: true });

    console.log('Discovered tools:', report.discovery?.tools.count ?? 0);
    console.log('Schema valid:', report.validation?.valid);
    console.log('Security findings:', report.security?.summary.totalFindings ?? 0);
    console.log('Health status:', report.health?.status);

    const html = probe.formatReport(report, 'html');
    console.log('Generated HTML report bytes:', Buffer.byteLength(html, 'utf8'));
  } finally {
    await probe.close();
  }
};

void run();
