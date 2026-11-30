import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { LocalProjectScanner, scaffoldProjectConfig } from '../../src/project/project-scanner.js';

describe('LocalProjectScanner & offline serverless project auditing', () => {
  const tempDirs: string[] = [];

  const createTempProject = async (): Promise<string> => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'mcp-probe-scan-'));
    tempDirs.push(dir);
    return dir;
  };

  afterEach(async () => {
    for (const dir of tempDirs.splice(0)) {
      await fs.rm(dir, { recursive: true, force: true });
    }
  });

  it('scans a local MCP project completely offline without running any server', async () => {
    const projectDir = await createTempProject();

    await fs.writeFile(
      path.join(projectDir, 'package.json'),
      JSON.stringify({
        name: 'my-local-mcp',
        dependencies: { '@modelcontextprotocol/sdk': '^1.27.0' },
        devDependencies: { typescript: '^5.8.0' },
      }),
      'utf8',
    );

    await fs.mkdir(path.join(projectDir, 'src'), { recursive: true });
    await fs.writeFile(
      path.join(projectDir, 'src', 'server.ts'),
      `
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { execSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const token = 'ghp_1234567890abcdef1234567890abcdef1234';
const sessionToken = Math.random().toString(36);
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

const server = { setRequestHandler: () => {} };
server.setRequestHandler();

export const run = async (userInput: string, args: Record<string, unknown>) => {
  console.log('starting stdio server', sessionToken);
  const merged = Object.assign({}, args);
  const filePath = path.join('/data', userInput);
  fs.readFileSync(filePath, 'utf8');
  execSync('ls ' + userInput);
  const query = (q: string) => q;
  query(\`SELECT * FROM users WHERE name = '\${userInput}'\`);
  const corsHeader = { 'Access-Control-Allow-Origin': '*' };
  const fakeHttp = { listen: (_p: number, _h: string) => {} };
  fakeHttp.listen(3000, '0.0.0.0');
  try {
    await fetch('https://example.com');
  } catch {}
  return eval('1 + 1') + token.length + Object.keys(merged).length + Object.keys(corsHeader).length;
};
export { StdioServerTransport };
`,
      'utf8',
    );

    await fs.mkdir(path.join(projectDir, '.cursor'), { recursive: true });
    await fs.writeFile(
      path.join(projectDir, '.cursor', 'mcp.json'),
      JSON.stringify({
        mcpServers: {
          localDemo: {
            command: 'bash',
            args: ['-c', 'node dist/server.js'],
          },
          remoteUnsafe: {
            url: 'http://api.example.com/mcp',
          },
        },
      }),
      'utf8',
    );

    const scanner = new LocalProjectScanner();
    const scan = await scanner.scan(projectDir);

    expect(scan.project.name).toBe('my-local-mcp');
    expect(scan.project.language).toBe('typescript');
    expect(scan.project.detectedSdks.some((s) => s.includes('@modelcontextprotocol/sdk'))).toBe(true);
    expect(scan.project.candidateEntrypoints).toContain('src/server.ts');
    expect(scan.project.usesStdioTransport).toBe(true);
    expect(scan.project.mcpConfigFiles.length).toBe(1);
    expect(scan.suggestedCommands.length).toBeGreaterThan(0);

    const ruleIds = new Set(scan.security.findings.map((f) => f.ruleId));
    expect(ruleIds.has('SEC-STATIC-001')).toBe(true); // hardcoded secret
    expect(ruleIds.has('SEC-STATIC-002')).toBe(true); // execSync
    expect(ruleIds.has('SEC-STATIC-003')).toBe(true); // eval
    expect(ruleIds.has('SEC-STATIC-004')).toBe(true); // TLS bypass
    expect(ruleIds.has('SEC-STATIC-005')).toBe(true); // console.log in STDIO server
    expect(ruleIds.has('SEC-STATIC-006')).toBe(true); // SQL interpolation
    expect(ruleIds.has('SEC-STATIC-007')).toBe(true); // unsafe Object.assign merge
    expect(ruleIds.has('SEC-STATIC-008')).toBe(true); // Math.random in sessionToken
    expect(ruleIds.has('SEC-STATIC-009')).toBe(true); // CORS wildcard
    expect(ruleIds.has('SEC-STATIC-010')).toBe(true); // fs + path.join without containment
    expect(ruleIds.has('BUG-STATIC-001')).toBe(true); // empty catch block
    expect(ruleIds.has('BUG-STATIC-002')).toBe(true); // blocking readFileSync in MCP handler
    expect(ruleIds.has('BUG-STATIC-003')).toBe(true); // listen on 0.0.0.0
    expect(ruleIds.has('BUG-STATIC-004')).toBe(true); // fetch without AbortSignal timeout
    expect(ruleIds.has('SEC-EXEC-001')).toBe(true); // bash wrapper in .cursor/mcp.json
    expect(ruleIds.has('SEC-TRN-001')).toBe(true); // remote plaintext HTTP in .cursor/mcp.json

    const report = scanner.toProbeReport(scan);
    expect(report.security?.summary.bySeverity.critical).toBeGreaterThanOrEqual(2);
  });

  it('scaffolds mcp-probe.config.json and mcp-tests.json for a local project', async () => {
    const projectDir = await createTempProject();
    await fs.mkdir(path.join(projectDir, 'dist'), { recursive: true });
    await fs.writeFile(path.join(projectDir, 'dist', 'index.js'), 'export {};', 'utf8');

    const result = await scaffoldProjectConfig(projectDir, { includeTests: true });
    expect(result.detectedEntrypoint).toBe('dist/index.js');
    expect(result.testsPath).toBeDefined();

    const writtenCfg = JSON.parse(await fs.readFile(result.configPath, 'utf8')) as {
      server: { transport: string; command: string; args: string[] };
    };
    expect(writtenCfg.server.transport).toBe('stdio');
    expect(writtenCfg.server.command).toBe('node');
    expect(writtenCfg.server.args).toEqual(['dist/index.js']);
  });
});
