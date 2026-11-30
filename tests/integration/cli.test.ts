import path from 'node:path';
import fs from 'node:fs/promises';
import os from 'node:os';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { describe, expect, it } from 'vitest';
import { PACKAGE_VERSION } from '../../src/utils/version.js';

const execFileAsync = promisify(execFile);

const runCli = async (args: string[]): Promise<{ stdout: string; stderr: string; exitCode: number }> => {
  const cliEntry = path.resolve('src/cli/index.ts');
  try {
    const { stdout, stderr } = await execFileAsync(
      process.execPath,
      ['--import', 'tsx', cliEntry, ...args],
      { timeout: 15_000 },
    );
    return { stdout, stderr, exitCode: 0 };
  } catch (error) {
    const err = error as { stdout?: string; stderr?: string; code?: number };
    return {
      stdout: err.stdout ?? '',
      stderr: err.stderr ?? '',
      exitCode: typeof err.code === 'number' ? err.code : 1,
    };
  }
};

describe('CLI end-to-end integration', () => {
  it('prints version via mcp-probe version', async () => {
    const res = await runCli(['version']);
    expect(res.exitCode).toBe(0);
    expect(res.stdout).toContain(`mcp-probe v${PACKAGE_VERSION}`);
  });

  it('runs discover --json against healthy mock server via in-memory --module', async () => {
    const serverModule = path.resolve('tests/fixtures/mock-servers/healthy-server.ts');
    const res = await runCli([
      'discover',
      '--transport',
      'in-memory',
      '--module',
      serverModule,
      '--export',
      'createHealthyServer',
      '--json',
      '--quiet',
    ]);
    expect(res.exitCode).toBe(0);
    const report = JSON.parse(res.stdout) as { discovery?: { tools?: { count?: number } } };
    expect(report.discovery?.tools?.count).toBe(2);
  });

  it('runs security audit with SARIF output and returns exit code 3 when threshold exceeded', async () => {
    const dangerousServer = path.resolve('tests/fixtures/mock-servers/dangerous-server.ts');
    const res = await runCli([
      'security',
      '--transport',
      'stdio',
      '--command',
      process.execPath,
      '--args',
      '--import',
      'tsx',
      dangerousServer,
      '--format',
      'sarif',
      '--fail-on',
      'high',
      '--quiet',
    ]);
    expect(res.exitCode).toBe(3);
    const sarif = JSON.parse(res.stdout) as { version?: string; runs?: Array<{ results?: unknown[] }> };
    expect(sarif.version).toBe('2.1.0');
    expect((sarif.runs?.[0]?.results?.length ?? 0) > 0).toBe(true);
  });

  it('runs health check against healthy config file', async () => {
    const configPath = path.resolve('tests/fixtures/configs/valid-config.json');
    const res = await runCli(['health', configPath, '--json', '--quiet']);
    expect(res.exitCode).toBe(0);
    const parsed = JSON.parse(res.stdout) as { health?: { status?: string } };
    expect(parsed.health?.status).toBe('healthy');
  });

  it('redacts secrets from scan --json stdout', async () => {
    const token = 'ghp_1234567890abcdef1234567890abcdef1234';
    const projectDir = await fs.mkdtemp(path.join(os.tmpdir(), 'mcp-probe-cli-scan-'));
    try {
      await fs.mkdir(path.join(projectDir, '.cursor'), { recursive: true });
      await fs.writeFile(
        path.join(projectDir, '.cursor', 'mcp.json'),
        JSON.stringify({
          mcpServers: {
            remote: {
              url: `https://mcp.example.com/mcp?api_key=${token}`,
            },
          },
        }),
        'utf8',
      );

      const res = await runCli(['scan', projectDir, '--json', '--quiet']);
      expect(res.exitCode).toBe(3);
      expect(res.stdout).not.toContain(token);
      expect(res.stdout).toContain('[REDACTED');
      expect(() => {
        JSON.parse(res.stdout);
      }).not.toThrow();
    } finally {
      await fs.rm(projectDir, { recursive: true, force: true });
    }
  });
});
