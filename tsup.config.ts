import { defineConfig } from 'tsup';

export default defineConfig({
  entry: {
    index: 'src/index.ts',
    'client/index': 'src/client/index.ts',
    'connection/index': 'src/connection/index.ts',
    'discovery/index': 'src/discovery/index.ts',
    'validation/index': 'src/validation/index.ts',
    'security/index': 'src/security/index.ts',
    'testing/index': 'src/testing/index.ts',
    'performance/index': 'src/performance/index.ts',
    'health/index': 'src/health/index.ts',
    'reporting/index': 'src/reporting/index.ts',
    'configuration/index': 'src/configuration/index.ts',
    'project/index': 'src/project/index.ts',
    'cli/index': 'src/cli/index.ts',
  },
  format: ['esm'],
  target: 'node20',
  dts: true,
  sourcemap: true,
  clean: true,
  splitting: true,
  treeshake: true,
  shims: false,
  outDir: 'dist',
  external: ['@modelcontextprotocol/sdk', 'commander', 'zod'],
});
