import { defineConfig } from '@sinamoohammadi/mcp-probe';

export default defineConfig({
  server: {
    transport: 'http',
    url: 'http://localhost:3000/mcp',
    allowLocalhost: true,
    allowPrivateNetwork: false,
  },
  inspection: {
    discoverTools: true,
    discoverResources: true,
    discoverPrompts: true,
    validateSchemas: true,
  },
  security: {
    enabled: true,
    severityThreshold: 'medium',
    failOnSeverity: 'high',
    requireAuthForRemote: true,
    requireTlsForRemote: true,
  },
  performance: {
    enabled: true,
    timeout: 15_000,
    iterations: 50,
    warmupIterations: 5,
    concurrency: 1,
  },
});
