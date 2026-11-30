import fs from 'node:fs/promises';
import path from 'node:path';
import { loadMcpClientConfigFile, mcpClientEntryToTransport } from '../configuration/index.js';
import { generateRecommendations } from '../reporting/recommendations.js';
import { SecurityAuditor } from '../security/security-auditor.js';
import type { SecurityPolicyConfig, SecuritySeverity } from '../types/config.js';
import type { ProbeReport } from '../types/report.js';
import type { SecurityAuditReport, SecurityFinding } from '../types/security.js';
import { detectSecretsInText } from '../utils/redact.js';
import { roundMetric } from '../utils/stats.js';
import { PACKAGE_VERSION } from '../utils/version.js';

export interface DetectedMcpConfigFile {
  path: string;
  serverNames: string[];
}

export interface LocalProjectInfo {
  rootDir: string;
  name?: string;
  language: 'typescript' | 'javascript' | 'python' | 'unknown';
  detectedSdks: string[];
  candidateEntrypoints: string[];
  mcpConfigFiles: DetectedMcpConfigFile[];
  usesStdioTransport: boolean;
  filesScanned: number;
}

export interface LocalProjectScanReport {
  scannedAt: string;
  durationMs: number;
  project: LocalProjectInfo;
  security: SecurityAuditReport;
  suggestedCommands: string[];
}

export interface LocalProjectScanOptions {
  maxFiles?: number;
  maxFileSizeBytes?: number;
  security?: SecurityPolicyConfig;
  ignoreDirs?: string[];
}

const DEFAULT_IGNORE_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  'coverage',
  '.next',
  '.turbo',
  '.venv',
  'venv',
  '__pycache__',
  '.pytest_cache',
]);

const SCANNABLE_EXTENSIONS = new Set([
  '.ts',
  '.tsx',
  '.mts',
  '.cts',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.py',
]);

const MCP_CLIENT_CONFIG_CANDIDATES = [
  '.cursor/mcp.json',
  'mcp.json',
  'claude_desktop_config.json',
  '.vscode/mcp.json',
];

const ENTRYPOINT_CANDIDATES = [
  'dist/index.js',
  'dist/server.js',
  'build/index.js',
  'build/server.js',
  'src/index.ts',
  'src/server.ts',
  'src/mcp.ts',
  'index.ts',
  'server.ts',
  'index.js',
  'server.js',
  'server.py',
  'main.py',
  'src/server.py',
];

const SHELL_EXEC_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: 'child_process exec/execSync', regex: /\b(?:exec|execSync)\s*\(/ },
  { label: 'spawn with shell: true', regex: /\bshell\s*:\s*true\b/ },
  { label: 'Python os.system / subprocess shell=True', regex: /\b(?:os\.system\s*\(|shell\s*=\s*True)/ },
];

const DYNAMIC_EVAL_PATTERN = /\b(?:eval\s*\(|new\s+Function\s*\()/;
const TLS_BYPASS_PATTERN =
  /(?:NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"`]?0|rejectUnauthorized\s*:\s*false|\bverify\s*=\s*False\b)/;
const STDIO_TRANSPORT_HINT = /\b(?:StdioServerTransport|stdio_server|FastMCP)\b/;
const CONSOLE_LOG_PATTERN = /\bconsole\.log\s*\(/;
const RAW_SQL_INTERPOLATION_PATTERN =
  /\b(?:query|execute)\s*\(\s*`[^`]*\b(?:SELECT|INSERT|UPDATE|DELETE|DROP)\b[^`]*\$\{/i;
const INSECURE_RANDOM_SECRET_PATTERN =
  /(?:token|secret|password|passwd|api[_-]?key|session|nonce)[^\n;]{0,60}Math\.random\s*\(|Math\.random\s*\([^\n;]{0,60}(?:token|secret|password|api[_-]?key|session|nonce)/i;
const WILDCARD_CORS_PATTERN =
  /(?:Access-Control-Allow-Origin['"`\s,:]+['"`]\*['"`]|\bcors\s*\(\s*\))/i;
const FS_OP_PATTERN = /\b(?:readFile|writeFile|appendFile|unlink|rm|rmdir|mkdir|rename|copyFile)(?:Sync)?\s*\(/;
const PATH_JOIN_PATTERN = /\bpath\.join\s*\(/;
const PATH_CONTAINMENT_GUARD_PATTERN = /\b(?:path\.resolve|realpath|startsWith\s*\()/;
const EMPTY_CATCH_PATTERN = /\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}/;
const SYNC_FS_IN_HANDLER_PATTERN = /\b(?:readFileSync|writeFileSync|readdirSync|statSync|unlinkSync|rmSync)\s*\(/;
const MCP_HANDLER_HINT = /\b(?:setRequestHandler|registerTool|\.tool\s*\(|CallToolRequestSchema)\b/;
const WILDCARD_LISTEN_PATTERN = /\.listen\s*\([^)]*['"`]0\.0\.0\.0['"`]/;
const FETCH_CALL_PATTERN = /\bfetch\s*\(\s*([^)]*)\)/;
const PROTOTYPE_POLLUTION_PATTERN = /\b(?:__proto__|constructor\s*\[\s*['"`]prototype['"`]\s*\])|Object\.assign\s*\(\s*\{\s*\}\s*,\s*(?:req\.body|args|params|input)\b/;

const fileExists = async (targetPath: string): Promise<boolean> => {
  try {
    await fs.access(targetPath);
    return true;
  } catch {
    return false;
  }
};

const findLineNumber = (content: string, index: number): number =>
  content.slice(0, index).split(/\r?\n/).length;

export class LocalProjectScanner {
  public async scan(
    projectDir: string,
    options: LocalProjectScanOptions = {},
  ): Promise<LocalProjectScanReport> {
    const start = performance.now();
    const rootDir = path.resolve(projectDir);
    const maxFiles = options.maxFiles ?? 300;
    const maxFileSizeBytes = options.maxFileSizeBytes ?? 512 * 1024;
    const ignoreDirs = new Set([...DEFAULT_IGNORE_DIRS, ...(options.ignoreDirs ?? [])]);

    const detectedSdks = new Set<string>();
    let projectName: string | undefined;
    let language: LocalProjectInfo['language'] = 'unknown';
    const candidateEntrypoints = new Set<string>();

    // 1. Inspect package.json if present
    const pkgPath = path.join(rootDir, 'package.json');
    if (await fileExists(pkgPath)) {
      try {
        const rawPkg = JSON.parse(await fs.readFile(pkgPath, 'utf8')) as {
          name?: string;
          main?: string;
          bin?: string | Record<string, string>;
          dependencies?: Record<string, string>;
          devDependencies?: Record<string, string>;
        };
        projectName = rawPkg.name;
        const allDeps = { ...rawPkg.dependencies, ...rawPkg.devDependencies };
        if ('typescript' in allDeps) {
          language = 'typescript';
        } else {
          language = 'javascript';
        }
        for (const depName of Object.keys(allDeps)) {
          if (depName.includes('modelcontextprotocol') || depName.includes('fastmcp') || depName === 'mcp') {
            detectedSdks.add(`${depName}@${allDeps[depName] ?? 'unknown'}`);
          }
        }
        if (typeof rawPkg.main === 'string') {
          const resolvedMain = path.join(rootDir, rawPkg.main);
          if (await fileExists(resolvedMain)) {
            candidateEntrypoints.add(rawPkg.main);
          }
        }
        if (typeof rawPkg.bin === 'string') {
          candidateEntrypoints.add(rawPkg.bin);
        } else if (rawPkg.bin && typeof rawPkg.bin === 'object') {
          for (const binTarget of Object.values(rawPkg.bin)) {
            candidateEntrypoints.add(binTarget);
          }
        }
      } catch {
        // Ignore malformed package.json
      }
    }

    // 2. Inspect Python project markers if present
    const pyprojectPath = path.join(rootDir, 'pyproject.toml');
    const requirementsPath = path.join(rootDir, 'requirements.txt');
    if (await fileExists(pyprojectPath)) {
      const text = await fs.readFile(pyprojectPath, 'utf8');
      if (language === 'unknown') language = 'python';
      if (/\bmcp\b/i.test(text)) detectedSdks.add('mcp (python)');
      if (/fastmcp/i.test(text)) detectedSdks.add('fastmcp (python)');
    } else if (await fileExists(requirementsPath)) {
      const text = await fs.readFile(requirementsPath, 'utf8');
      if (language === 'unknown') language = 'python';
      if (/^\s*mcp\b/im.test(text)) detectedSdks.add('mcp (python)');
      if (/^\s*fastmcp\b/im.test(text)) detectedSdks.add('fastmcp (python)');
    }

    // 3. Detect common entrypoint files
    for (const candidate of ENTRYPOINT_CANDIDATES) {
      if (await fileExists(path.join(rootDir, candidate))) {
        candidateEntrypoints.add(candidate);
      }
    }

    // 4. Inspect MCP client configuration files (.cursor/mcp.json, mcp.json, etc.)
    const findings: SecurityFinding[] = [];
    const mcpConfigFiles: DetectedMcpConfigFile[] = [];
    const auditor = new SecurityAuditor({ policy: options.security });

    for (const relConfig of MCP_CLIENT_CONFIG_CANDIDATES) {
      const absConfig = path.join(rootDir, relConfig);
      if (!(await fileExists(absConfig))) continue;
      try {
        const loaded = await loadMcpClientConfigFile(absConfig);
        mcpConfigFiles.push({
          path: relConfig,
          serverNames: loaded.serverNames,
        });

        for (const [serverName, entry] of Object.entries(loaded.config.mcpServers)) {
          const transport = mcpClientEntryToTransport(entry);
          const configAudit = auditor.audit({
            transport,
            rawConfig: { mcpServers: { [serverName]: entry } },
          });
          for (const f of configAudit.findings) {
            findings.push({
              ...f,
              id: `${relConfig}:${serverName}:${f.id}`,
              target: `${relConfig}#${serverName}`,
            });
          }
        }
      } catch {
        // Ignore files that don't match mcpServers schema
      }
    }

    // 5. Recursively scan source files statically (without running any code!)
    const sourceFiles = await this.collectSourceFiles(rootDir, ignoreDirs, maxFiles);
    let usesStdioTransport = false;

    for (const absFile of sourceFiles) {
      let stat;
      try {
        stat = await fs.stat(absFile);
      } catch {
        continue;
      }
      if (stat.size > maxFileSizeBytes) continue;

      let content: string;
      try {
        content = await fs.readFile(absFile, 'utf8');
      } catch {
        continue;
      }

      const relPath = path.relative(rootDir, absFile).replace(/\\/g, '/');
      const fileUsesStdio = STDIO_TRANSPORT_HINT.test(content);
      if (fileUsesStdio) {
        usesStdioTransport = true;
      }

      // SEC-STATIC-001: Hardcoded secrets
      const secrets = detectSecretsInText(content);
      for (const secret of secrets) {
        findings.push({
          id: `SEC-STATIC-001:${relPath}:${secret.patternId}`,
          ruleId: 'SEC-STATIC-001',
          title: `Hardcoded ${secret.label} detected in "${relPath}"`,
          domain: 'data',
          severity: 'critical',
          confidence: 'high',
          classification: 'confirmed_vulnerability',
          description: `Source file "${relPath}" contains a literal ${secret.label}.`,
          evidence: [
            {
              source: 'static-scan',
              location: relPath,
              snippet: secret.redactedMatch,
              detail: `Matched high-confidence secret pattern "${secret.patternId}".`,
            },
          ],
          remediation: 'Remove the hardcoded secret from source control, load it from environment variables, and rotate the credential.',
          falsePositiveNotes: 'Synthetic fixture tokens in test files can trigger this rule.',
          target: relPath,
        });
      }

      // SEC-STATIC-002: Shell execution patterns
      for (const pattern of SHELL_EXEC_PATTERNS) {
        const match = pattern.regex.exec(content);
        if (match) {
          const line = findLineNumber(content, match.index);
          findings.push({
            id: `SEC-STATIC-002:${relPath}:${line}:${pattern.label}`,
            ruleId: 'SEC-STATIC-002',
            title: `Unsafe shell execution pattern (${pattern.label}) in "${relPath}"`,
            domain: 'execution',
            severity: 'high',
            confidence: 'medium',
            classification: 'suspicious_pattern',
            description: `Detected ${pattern.label} at ${relPath}:${line}. Invoking a shell with untrusted MCP tool arguments can cause OS command injection.`,
            evidence: [
              {
                source: 'static-scan',
                location: `${relPath}:${line}`,
                snippet: match[0],
                detail: `Matched ${pattern.label}.`,
              },
            ],
            remediation: 'Use execFile/spawn with explicit argument arrays and shell: false, and strictly validate/allowlist arguments.',
            falsePositiveNotes: 'Static pattern match; safe if inputs are strictly hardcoded constants.',
            target: `${relPath}:${line}`,
          });
        }
      }

      // SEC-STATIC-003: Dynamic eval / new Function
      const evalMatch = DYNAMIC_EVAL_PATTERN.exec(content);
      if (evalMatch) {
        const line = findLineNumber(content, evalMatch.index);
        findings.push({
          id: `SEC-STATIC-003:${relPath}:${line}`,
          ruleId: 'SEC-STATIC-003',
          title: `Dynamic code evaluation (${evalMatch[0].trim()}) in "${relPath}"`,
          domain: 'execution',
          severity: 'high',
          confidence: 'medium',
          classification: 'suspicious_pattern',
          description: `Detected dynamic code evaluation at ${relPath}:${line}. Passing tool input into eval or new Function enables arbitrary code execution.`,
          evidence: [
            {
              source: 'static-scan',
              location: `${relPath}:${line}`,
              snippet: evalMatch[0],
              detail: 'Dynamic JS evaluation primitive detected.',
            },
          ],
          remediation: 'Replace eval/new Function with safe parsers, expression evaluators, or isolated sandboxes.',
          target: `${relPath}:${line}`,
        });
      }

      // SEC-STATIC-004: TLS bypass
      const tlsMatch = TLS_BYPASS_PATTERN.exec(content);
      if (tlsMatch) {
        const line = findLineNumber(content, tlsMatch.index);
        findings.push({
          id: `SEC-STATIC-004:${relPath}:${line}`,
          ruleId: 'SEC-STATIC-004',
          title: `TLS certificate verification disabled in "${relPath}"`,
          domain: 'transport',
          severity: 'critical',
          confidence: 'high',
          classification: 'confirmed_vulnerability',
          description: `Detected TLS certificate validation bypass at ${relPath}:${line}.`,
          evidence: [
            {
              source: 'static-scan',
              location: `${relPath}:${line}`,
              snippet: tlsMatch[0],
              detail: 'TLS validation bypass configuration detected in source code.',
            },
          ],
          remediation: 'Re-enable TLS certificate validation and configure trusted CA certificates properly.',
          target: `${relPath}:${line}`,
        });
      }

      // SEC-STATIC-005: console.log in STDIO MCP server (protocol corruption bug!)
      if (fileUsesStdio) {
        const logMatch = CONSOLE_LOG_PATTERN.exec(content);
        if (logMatch) {
          const line = findLineNumber(content, logMatch.index);
          findings.push({
            id: `SEC-STATIC-005:${relPath}:${line}`,
            ruleId: 'SEC-STATIC-005',
            title: `console.log() used inside STDIO MCP server "${relPath}"`,
            domain: 'configuration',
            severity: 'medium',
            confidence: 'high',
            classification: 'configuration_warning',
            description: `STDIO MCP servers communicate JSON-RPC frames over stdout. Writing logs via console.log() at ${relPath}:${line} corrupts the protocol stream and breaks MCP clients.`,
            evidence: [
              {
                source: 'static-scan',
                location: `${relPath}:${line}`,
                snippet: 'console.log(...)',
                detail: 'File references STDIO transport and calls console.log().',
              },
            ],
            remediation: 'Replace console.log() with console.error() or a stderr-only logger in STDIO MCP servers.',
            target: `${relPath}:${line}`,
          });
        }
      }

      // SEC-STATIC-006: Raw SQL template interpolation
      const sqlMatch = RAW_SQL_INTERPOLATION_PATTERN.exec(content);
      if (sqlMatch) {
        const line = findLineNumber(content, sqlMatch.index);
        findings.push({
          id: `SEC-STATIC-006:${relPath}:${line}`,
          ruleId: 'SEC-STATIC-006',
          title: `Interpolated SQL string in database query call in "${relPath}"`,
          domain: 'execution',
          severity: 'high',
          confidence: 'medium',
          classification: 'suspicious_pattern',
          description: `Detected template-literal interpolation inside a SQL query at ${relPath}:${line}, which can enable SQL injection if user/tool parameters are interpolated.`,
          evidence: [
            {
              source: 'static-scan',
              location: `${relPath}:${line}`,
              snippet: sqlMatch[0].slice(0, 120),
              detail: 'Template interpolation inside SQL query string.',
            },
          ],
          remediation: 'Use parameterized queries / prepared statements ($1, ?) instead of string interpolation.',
          target: `${relPath}:${line}`,
        });
      }

      // SEC-STATIC-007: Prototype pollution / unsafe merge
      const protoMatch = PROTOTYPE_POLLUTION_PATTERN.exec(content);
      if (protoMatch) {
        const line = findLineNumber(content, protoMatch.index);
        findings.push({
          id: `SEC-STATIC-007:${relPath}:${line}`,
          ruleId: 'SEC-STATIC-007',
          title: `Potential prototype pollution / unvalidated object merge in "${relPath}"`,
          domain: 'execution',
          severity: 'medium',
          confidence: 'low',
          classification: 'suspicious_pattern',
          description: `Detected direct object merge of raw input or prototype property access at ${relPath}:${line}.`,
          evidence: [
            {
              source: 'static-scan',
              location: `${relPath}:${line}`,
              snippet: protoMatch[0].slice(0, 120),
              detail: 'Unsafe object merge or prototype reference detected.',
            },
          ],
          remediation: 'Validate inputs with Zod/JSON Schema and copy only allowlisted properties into clean objects (Object.create(null)).',
          target: `${relPath}:${line}`,
        });
      }

      // SEC-STATIC-008: Insecure Math.random() for secrets/tokens/sessions
      const randMatch = INSECURE_RANDOM_SECRET_PATTERN.exec(content);
      if (randMatch) {
        const line = findLineNumber(content, randMatch.index);
        findings.push({
          id: `SEC-STATIC-008:${relPath}:${line}`,
          ruleId: 'SEC-STATIC-008',
          title: `Insecure Math.random() used in credential/session logic in "${relPath}"`,
          domain: 'data',
          severity: 'high',
          confidence: 'medium',
          classification: 'suspicious_pattern',
          description: `Detected Math.random() near token/secret/session generation at ${relPath}:${line}. Math.random() is predictable and not cryptographically secure.`,
          evidence: [
            {
              source: 'static-scan',
              location: `${relPath}:${line}`,
              snippet: randMatch[0].slice(0, 120),
              detail: 'Predictable PRNG used in security-sensitive context.',
            },
          ],
          remediation: 'Use node:crypto randomBytes() or randomUUID() for tokens, session IDs, nonces, and secrets.',
          target: `${relPath}:${line}`,
        });
      }

      // SEC-STATIC-009: Unrestricted CORS wildcard in HTTP MCP server
      const corsMatch = WILDCARD_CORS_PATTERN.exec(content);
      if (corsMatch) {
        const line = findLineNumber(content, corsMatch.index);
        findings.push({
          id: `SEC-STATIC-009:${relPath}:${line}`,
          ruleId: 'SEC-STATIC-009',
          title: `Unrestricted CORS wildcard detected in "${relPath}"`,
          domain: 'transport',
          severity: 'high',
          confidence: 'medium',
          classification: 'configuration_warning',
          description: `Permissive CORS ("*" or default cors()) at ${relPath}:${line} allows arbitrary browser origins to call your HTTP MCP server.`,
          evidence: [
            {
              source: 'static-scan',
              location: `${relPath}:${line}`,
              snippet: corsMatch[0],
              detail: 'Wildcard or unrestricted CORS configuration detected.',
            },
          ],
          remediation: 'Restrict CORS to an explicit Origin allowlist and validate Host/Origin headers per MCP Streamable HTTP security guidelines.',
          target: `${relPath}:${line}`,
        });
      }

      // SEC-STATIC-010: Filesystem ops using path.join without containment guard
      const fsOpMatch = FS_OP_PATTERN.exec(content);
      if (fsOpMatch && PATH_JOIN_PATTERN.test(content) && !PATH_CONTAINMENT_GUARD_PATTERN.test(content)) {
        const line = findLineNumber(content, fsOpMatch.index);
        findings.push({
          id: `SEC-STATIC-010:${relPath}:${line}`,
          ruleId: 'SEC-STATIC-010',
          title: `Filesystem operation with path.join() lacks visible root containment check in "${relPath}"`,
          domain: 'execution',
          severity: 'medium',
          confidence: 'low',
          classification: 'suspicious_pattern',
          description: `File "${relPath}" performs filesystem I/O with path.join() without a path.resolve()/realpath + startsWith() base-directory check, which may permit "../" path traversal.`,
          evidence: [
            {
              source: 'static-scan',
              location: `${relPath}:${line}`,
              snippet: fsOpMatch[0],
              detail: 'fs operation + path.join() found with no path.resolve/realpath containment guard in file.',
            },
          ],
          remediation: 'Canonicalize target paths with path.resolve/fs.realpath and assert they start with the allowed root directory + path.sep.',
          falsePositiveNotes: 'Containment checks may live in a helper module imported by this file.',
          target: `${relPath}:${line}`,
        });
      }

      // BUG-STATIC-001: Empty catch blocks silently swallowing errors
      const emptyCatchMatch = EMPTY_CATCH_PATTERN.exec(content);
      if (emptyCatchMatch) {
        const line = findLineNumber(content, emptyCatchMatch.index);
        findings.push({
          id: `BUG-STATIC-001:${relPath}:${line}`,
          ruleId: 'BUG-STATIC-001',
          title: `Empty catch block silently swallows errors in "${relPath}"`,
          domain: 'reliability',
          severity: 'low',
          confidence: 'high',
          classification: 'configuration_warning',
          description: `An empty catch block at ${relPath}:${line} hides runtime failures instead of logging to stderr or returning a structured MCP error (isError: true).`,
          evidence: [
            {
              source: 'static-scan',
              location: `${relPath}:${line}`,
              snippet: emptyCatchMatch[0],
              detail: 'Empty catch block detected.',
            },
          ],
          remediation: 'Handle the error explicitly, log sanitized diagnostics to stderr, or return an MCP error result with isError: true.',
          target: `${relPath}:${line}`,
        });
      }

      // BUG-STATIC-002: Blocking synchronous fs I/O inside MCP handler file
      if (MCP_HANDLER_HINT.test(content)) {
        const syncFsMatch = SYNC_FS_IN_HANDLER_PATTERN.exec(content);
        if (syncFsMatch) {
          const line = findLineNumber(content, syncFsMatch.index);
          findings.push({
            id: `BUG-STATIC-002:${relPath}:${line}`,
            ruleId: 'BUG-STATIC-002',
            title: `Synchronous blocking filesystem call (${syncFsMatch[0].trim()}) in MCP server handler "${relPath}"`,
            domain: 'reliability',
            severity: 'low',
            confidence: 'medium',
            classification: 'configuration_warning',
            description: `Blocking synchronous I/O at ${relPath}:${line} stalls the Node.js event loop and degrades responsiveness across concurrent MCP requests.`,
            evidence: [
              {
                source: 'static-scan',
                location: `${relPath}:${line}`,
                snippet: syncFsMatch[0].trim(),
                detail: 'Synchronous fs.*Sync call inside a file defining MCP handlers.',
              },
            ],
            remediation: 'Use async node:fs/promises APIs (readFile, writeFile, readdir, stat) inside MCP tool/resource handlers.',
            target: `${relPath}:${line}`,
          });
        }
      }

      // BUG-STATIC-003: Binding HTTP MCP server to 0.0.0.0 wildcard interface
      const listenMatch = WILDCARD_LISTEN_PATTERN.exec(content);
      if (listenMatch) {
        const line = findLineNumber(content, listenMatch.index);
        findings.push({
          id: `BUG-STATIC-003:${relPath}:${line}`,
          ruleId: 'BUG-STATIC-003',
          title: `Server binds to wildcard network interface 0.0.0.0 in "${relPath}"`,
          domain: 'transport',
          severity: 'medium',
          confidence: 'medium',
          classification: 'configuration_warning',
          description: `Binding to 0.0.0.0 at ${relPath}:${line} exposes the MCP HTTP server to every network interface on the host instead of localhost only.`,
          evidence: [
            {
              source: 'static-scan',
              location: `${relPath}:${line}`,
              snippet: listenMatch[0].slice(0, 100),
              detail: 'HTTP server listen() binds to 0.0.0.0.',
            },
          ],
          remediation: 'Bind local MCP servers strictly to 127.0.0.1 / ::1. For remote deployments, require TLS and OAuth 2.1 / Bearer authentication.',
          target: `${relPath}:${line}`,
        });
      }

      // BUG-STATIC-004: Outbound fetch() without AbortSignal timeout
      const fetchMatch = FETCH_CALL_PATTERN.exec(content);
      if (fetchMatch && !/\bsignal\b|AbortSignal\.timeout|AbortController/.test(content)) {
        const line = findLineNumber(content, fetchMatch.index);
        findings.push({
          id: `BUG-STATIC-004:${relPath}:${line}`,
          ruleId: 'BUG-STATIC-004',
          title: `Outbound fetch() without request timeout/AbortSignal in "${relPath}"`,
          domain: 'reliability',
          severity: 'low',
          confidence: 'medium',
          classification: 'configuration_warning',
          description: `File "${relPath}" invokes fetch() at line ${line} without an AbortSignal timeout, risking indefinitely hung MCP tool calls if upstream APIs stall.`,
          evidence: [
            {
              source: 'static-scan',
              location: `${relPath}:${line}`,
              snippet: fetchMatch[0].slice(0, 100),
              detail: 'fetch() detected with no AbortSignal / AbortController timeout in file.',
            },
          ],
          remediation: 'Pass { signal: AbortSignal.timeout(10_000) } (or an AbortController tied to MCP cancellation) to all outbound fetch() calls.',
          target: `${relPath}:${line}`,
        });
      }
    }

    const projectInfo: LocalProjectInfo = {
      rootDir,
      name: projectName,
      language,
      detectedSdks: [...detectedSdks],
      candidateEntrypoints: [...candidateEntrypoints],
      mcpConfigFiles,
      usesStdioTransport,
      filesScanned: sourceFiles.length,
    };

    const threshold: SecuritySeverity = options.security?.severityThreshold ?? 'medium';
    const securityReport = this.buildStaticSecurityReport(findings, start, threshold);
    const suggestedCommands = this.buildSuggestedCommands(projectInfo);

    return {
      scannedAt: new Date().toISOString(),
      durationMs: roundMetric(performance.now() - start),
      project: projectInfo,
      security: securityReport,
      suggestedCommands,
    };
  }

  public toProbeReport(scan: LocalProjectScanReport): ProbeReport {
    const base: Omit<ProbeReport, 'recommendations'> = {
      schemaVersion: '1.0.0',
      toolVersion: PACKAGE_VERSION,
      generatedAt: scan.scannedAt,
      target: scan.project.rootDir,
      transportType: 'in-memory',
      security: scan.security,
    };

    return {
      ...base,
      recommendations: generateRecommendations(base),
    };
  }

  private buildStaticSecurityReport(
    findings: SecurityFinding[],
    startMs: number,
    threshold: SecuritySeverity,
  ): SecurityAuditReport {
    const bySeverity: Record<SecuritySeverity, number> = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0,
    };
    const byClassification: SecurityAuditReport['summary']['byClassification'] = {
      confirmed_vulnerability: 0,
      suspicious_pattern: 0,
      configuration_warning: 0,
      informational: 0,
    };
    const byDomain: SecurityAuditReport['summary']['byDomain'] = {
      configuration: 0,
      tool: 0,
      transport: 0,
      execution: 0,
      data: 0,
      reliability: 0,
    };

    const weights: Record<SecuritySeverity, number> = {
      info: 0,
      low: 1,
      medium: 2,
      high: 3,
      critical: 4,
    };

    findings.sort((a, b) => weights[b.severity] - weights[a.severity]);

    let highest: SecuritySeverity | null = null;
    for (const f of findings) {
      bySeverity[f.severity] += 1;
      byClassification[f.classification] += 1;
      byDomain[f.domain] += 1;
      if (highest === null || weights[f.severity] > weights[highest]) {
        highest = f.severity;
      }
    }

    const exceedsThreshold = findings.some(
      (f) => f.severity !== 'info' && weights[f.severity] >= weights[threshold],
    );

    return {
      auditedAt: new Date().toISOString(),
      durationMs: roundMetric(performance.now() - startMs),
      rulesExecuted: [
        'SEC-STATIC-001',
        'SEC-STATIC-002',
        'SEC-STATIC-003',
        'SEC-STATIC-004',
        'SEC-STATIC-005',
        'SEC-STATIC-006',
        'SEC-STATIC-007',
        'SEC-STATIC-008',
        'SEC-STATIC-009',
        'SEC-STATIC-010',
        'BUG-STATIC-001',
        'BUG-STATIC-002',
        'BUG-STATIC-003',
        'BUG-STATIC-004',
      ],
      rulesSkipped: [],
      summary: {
        totalFindings: findings.length,
        bySeverity,
        byClassification,
        byDomain,
        highestSeverity: highest,
        exceedsThreshold,
        threshold,
      },
      findings,
    };
  }

  private buildSuggestedCommands(info: LocalProjectInfo): string[] {
    const commands: string[] = [];
    const entry = info.candidateEntrypoints[0];

    if (info.mcpConfigFiles.length > 0) {
      const firstCfg = info.mcpConfigFiles[0];
      const firstServer = firstCfg?.serverNames[0];
      if (firstCfg && firstServer) {
        commands.push(
          `npx @sinamoohammadi/mcp-probe inspect --mcp-config ${firstCfg.path} --server ${firstServer}`,
        );
      }
    }

    if (entry) {
      if (entry.endsWith('.js') || entry.endsWith('.mjs') || entry.endsWith('.cjs')) {
        commands.push(`npx @sinamoohammadi/mcp-probe inspect --transport stdio --command node --args ${entry}`);
        commands.push(`npx @sinamoohammadi/mcp-probe inspect --transport in-memory --module ${entry}`);
      } else if (entry.endsWith('.ts') || entry.endsWith('.mts')) {
        commands.push(`npx @sinamoohammadi/mcp-probe inspect --transport stdio --command node --args --import tsx ${entry}`);
      } else if (entry.endsWith('.py')) {
        commands.push(`npx @sinamoohammadi/mcp-probe inspect --transport stdio --command python --args ${entry}`);
      }
    }

    return commands;
  }

  private async collectSourceFiles(
    rootDir: string,
    ignoreDirs: Set<string>,
    maxFiles: number,
  ): Promise<string[]> {
    const collected: string[] = [];

    const walk = async (dir: string): Promise<void> => {
      if (collected.length >= maxFiles) return;
      let entries;
      try {
        entries = await fs.readdir(dir, { withFileTypes: true });
      } catch {
        return;
      }

      for (const entry of entries) {
        if (collected.length >= maxFiles) break;
        const fullPath = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          if (ignoreDirs.has(entry.name)) continue;
          await walk(fullPath);
        } else if (entry.isFile()) {
          const ext = path.extname(entry.name).toLowerCase();
          if (SCANNABLE_EXTENSIONS.has(ext)) {
            collected.push(fullPath);
          }
        }
      }
    };

    await walk(rootDir);
    return collected;
  }
}

export interface ScaffoldResult {
  configPath: string;
  testsPath?: string;
  detectedEntrypoint?: string;
}

export const scaffoldProjectConfig = async (
  projectDir: string,
  options: { includeTests?: boolean; force?: boolean } = {},
): Promise<ScaffoldResult> => {
  const rootDir = path.resolve(projectDir);
  const scanner = new LocalProjectScanner();
  const scan = await scanner.scan(rootDir);
  const entry = scan.project.candidateEntrypoints[0];

  const serverBlock =
    entry?.endsWith('.py')
      ? { transport: 'stdio' as const, command: 'python', args: [entry] }
      : entry?.endsWith('.ts')
        ? { transport: 'stdio' as const, command: 'node', args: ['--import', 'tsx', entry] }
        : {
            transport: 'stdio' as const,
            command: 'node',
            args: [entry ?? './dist/index.js'],
          };

  const configObject = {
    server: serverBlock,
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
    },
    performance: {
      enabled: true,
      timeout: 15000,
    },
  };

  const configPath = path.join(rootDir, 'mcp-probe.config.json');
  if (!options.force && (await fileExists(configPath))) {
    throw new Error(`Configuration file already exists: ${configPath}. Pass --force to overwrite.`);
  }
  await fs.writeFile(configPath, `${JSON.stringify(configObject, null, 2)}\n`, 'utf8');

  let testsPath: string | undefined;
  if (options.includeTests) {
    testsPath = path.join(rootDir, 'mcp-tests.json');
    if (options.force || !(await fileExists(testsPath))) {
      const sampleSuite = {
        name: `${scan.project.name ?? 'Local MCP'} Tool Tests`,
        safeMode: true,
        tests: [
          {
            id: 'example-tool-test',
            name: 'Replace with one of your discovered tools',
            tool: 'your_tool_name',
            input: {},
            expect: { success: true },
            skip: true,
          },
        ],
      };
      await fs.writeFile(testsPath, `${JSON.stringify(sampleSuite, null, 2)}\n`, 'utf8');
    }
  }

  return {
    configPath,
    testsPath,
    detectedEntrypoint: entry,
  };
};
