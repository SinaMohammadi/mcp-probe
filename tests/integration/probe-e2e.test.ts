import { describe, expect, it } from 'vitest';
import { MCPProbe } from '../../src/probe.js';
import { mockServerTransport } from './helpers.js';

describe('MCPProbe end-to-end inspection & reporting', () => {
  it('runs complete inspect() workflow and renders all report formats', async () => {
    const probe = new MCPProbe({
      transport: mockServerTransport('dangerous-server.ts'),
    });

    try {
      const report = await probe.inspect({
        includeHealth: true,
      });

      expect(report.discovery?.tools.count).toBe(4);
      expect(report.security?.findings.length).toBeGreaterThan(0);
      expect(report.health?.status).toBe('healthy');
      expect(report.recommendations.length).toBeGreaterThan(0);

      const terminal = probe.formatReport(report, 'terminal', false);
      const json = probe.formatReport(report, 'json');
      const md = probe.formatReport(report, 'markdown');
      const html = probe.formatReport(report, 'html');
      const sarif = probe.formatReport(report, 'sarif');

      expect(terminal).toContain('MCP Probe Report');
      expect(JSON.parse(json)).toHaveProperty('schemaVersion', '1.0.0');
      expect(md).toContain('## Security Audit');
      expect(html).toContain('<!DOCTYPE html>');
      expect(JSON.parse(sarif)).toHaveProperty('version', '2.1.0');
    } finally {
      await probe.close();
    }
  });
});
