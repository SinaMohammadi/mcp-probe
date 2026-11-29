import { describe, expect, it } from 'vitest';
import { MCPProbe } from '../../src/probe.js';
import { mockServerTransport } from './helpers.js';

describe('DiscoveryEngine & SchemaValidator integration', () => {
  it('discovers tools, resources, templates, prompts, and protocol metadata on healthy server', async () => {
    const probe = new MCPProbe({
      transport: mockServerTransport('healthy-server.ts'),
    });

    try {
      const discovery = await probe.discover();
      expect(discovery.protocol.serverInfo?.name).toBe('mock-healthy-server');
      expect(discovery.supportedFeatures).toContain('tools');
      expect(discovery.supportedFeatures).toContain('resources');
      expect(discovery.supportedFeatures).toContain('prompts');
      expect(discovery.tools.count).toBe(2);
      expect(discovery.resources.count).toBe(1);
      expect(discovery.resources.templateCount).toBe(1);
      expect(discovery.prompts.count).toBe(1);
      expect(discovery.prompts.items[0]?.requiredArguments).toEqual(['city']);
    } finally {
      await probe.close();
    }
  });

  it('detects invalid schemas, missing descriptions, and duplicate tool names', async () => {
    const probe = new MCPProbe({
      transport: mockServerTransport('invalid-schema-server.ts'),
    });

    try {
      const { discovery, validation } = await probe.validate();
      expect(discovery.tools.duplicateNames).toContain('dup_tool');
      expect(validation.valid).toBe(false);
      expect(validation.summary.errorCount).toBeGreaterThan(0);

      const issueCodes = validation.issues.map((i) => i.code);
      expect(issueCodes).toContain('TOOL_DUPLICATE_NAME');
      expect(issueCodes).toContain('TOOL_MISSING_DESCRIPTION');
      expect(issueCodes).toContain('SCHEMA_REQUIRED_UNDEFINED_PROPERTY');
      expect(issueCodes).toContain('SCHEMA_INVERTED_RANGE');
    } finally {
      await probe.close();
    }
  });
});
