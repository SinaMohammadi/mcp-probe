# mcp-probe

Diagnostic, testing, security auditing, and performance profiling toolkit for [Model Context Protocol](https://modelcontextprotocol.io) servers.

`mcp-probe` is a Node.js 20+ CLI and a typed ESM library. It speaks MCP through the official `@modelcontextprotocol/sdk`. It can inspect a running server, scan a project without starting one, and fail a CI job on high-severity findings.

The package is not on npm yet. The intended public name is `mcp-probe`, and the source repository is [github.com/SinaMohammadi/mcp-probe](https://github.com/SinaMohammadi/mcp-probe). Publish it from this machine with `pnpm release:check`, then `pnpm release`. The steps are in [docs/publishing.md](https://github.com/SinaMohammadi/mcp-probe/blob/main/docs/publishing.md).

## What it checks

| Area | What you get |
| --- | --- |
| Connection | STDIO without a shell, Streamable HTTP, or an in-process server module |
| Discovery | Protocol version, tools, resources, resource templates, and prompts |
| Schemas | Structural JSON Schema audit plus a check of a candidate tool input |
| Security | Rule findings with severity, confidence, evidence, and a remediation |
| Tests | Explicit tool cases, safe mode, timeouts, retries, and output assertions |
| Performance | Init and discovery timing, plus opt-in tool benchmarks (avg, median, P95, P99) |
| Health | Connect, protocol, discovery, ping stability, and unexpected process exit |
| Reports | Terminal, JSON, Markdown, HTML, and SARIF 2.1.0 |

Security rules look at configuration, tool metadata, transport, execution patterns, response text, and local source. They do not prove a finding is exploitable. A default audit does not call tools. Runtime samples are recorded only when you run an explicit test suite.

## Requirements

- Node.js 20 or newer
- npm 10 or newer

## Run this repository before it is published

```bash
git clone https://github.com/SinaMohammadi/mcp-probe.git
cd mcp-probe
npm ci
npm run build
node dist/cli/index.js --help
```

During development you can skip the build:

```bash
npx tsx src/cli/index.ts inspect --transport stdio --command node --args server.js --health --no-color
```

`npm run prepublishOnly` is the same gate the publish uses: typecheck, lint, test, then build.

## Install after publish

```bash
npm install -D mcp-probe
npx mcp-probe --help
```

## Choose a target

STDIO server:

```bash
npx mcp-probe inspect --transport stdio --command node --args server.js --health
```

Streamable HTTP. Localhost is allowed. Private-network addresses are blocked unless you opt in:

```bash
npx mcp-probe inspect --transport http --url http://127.0.0.1:3000/mcp --health
npx mcp-probe inspect --transport http --url http://10.0.0.5:3000/mcp --allow-private-network
```

In-memory import of a local module. No socket and no child process:

```bash
npx mcp-probe inspect --transport in-memory --module ./dist/server.js
```

A server entry already declared in `.cursor/mcp.json`, `mcp.json`, `claude_desktop_config.json`, or `.vscode/mcp.json`:

```bash
npx mcp-probe inspect --mcp-config .cursor/mcp.json --server my-local-mcp
```

Offline scan of a project directory. No server is started:

```bash
npx mcp-probe scan . --fail-on high
npx mcp-probe scan . --format json --output mcp-scan.json
```

`scan --json` redacts known tokens before printing. Prefer `--output` when you want a file, and do not commit reports from a project that contains real credentials.

Scaffold a config from the project layout:

```bash
npx mcp-probe init --with-tests
```

## Configuration

`mcp-probe.config.json`:

```json
{
  "server": {
    "transport": "stdio",
    "command": "node",
    "args": ["./dist/server.js"]
  },
  "inspection": {
    "discoverTools": true,
    "discoverResources": true,
    "discoverPrompts": true,
    "validateSchemas": true
  },
  "security": {
    "enabled": true,
    "severityThreshold": "medium",
    "failOnSeverity": "high"
  },
  "performance": {
    "enabled": true,
    "timeout": 10000,
    "iterations": 25
  }
}
```

Pass arguments as an array. The STDIO command is not run through a shell. The child receives a small environment allow-list unless you set `inheritEnv` or pass `--inherit-env`. Do not put tokens in `args`. They show up in the operating system process list.

HTTP checks run on the URL you configure and again on each request and redirect. A public hostname that resolves to a loopback, private, link-local, or cloud-metadata address is rejected. `169.254.169.254` is always blocked.

## Tool tests

`mcp-tests.json`:

```json
{
  "name": "Weather MCP Server Regression Suite",
  "safeMode": true,
  "tests": [
    {
      "id": "get-weather-london",
      "tool": "get_weather",
      "input": { "city": "London", "unit": "celsius" },
      "expect": {
        "success": true,
        "containsText": "London",
        "maxDurationMs": 1000,
        "validateOutputSchema": true
      }
    },
    {
      "id": "get-weather-missing-city",
      "tool": "get_weather",
      "input": {},
      "expect": { "success": false, "isError": true }
    }
  ]
}
```

```bash
npx mcp-probe test ./mcp-tests.json --config ./mcp-probe.config.json
```

Safe mode is on by default. A tool marked destructive, or whose name looks destructive, is skipped until you allow it.

## Reports and exit codes

```bash
npx mcp-probe inspect ./mcp-probe.config.json --format html --output report.html
npx mcp-probe security ./mcp-probe.config.json --format sarif --output security.sarif --fail-on high
npx mcp-probe benchmark --tool get_weather --input "{\"city\":\"London\"}" --iterations 50
```

| Code | Meaning |
| --- | --- |
| 0 | Success |
| 1 | Runtime or connection error |
| 2 | Schema, test, benchmark, or health check failed |
| 3 | A security finding reached `--fail-on` (default `high`) |
| 4 | Configuration or security-policy error |

Reports pass through secret redaction for known token shapes (GitHub, AWS, Stripe, Slack, Bearer, `api_key=...`, and similar). A custom password that matches none of those patterns can still appear. Treat report files as sensitive and keep them out of git. `reports/` is gitignored.

## Programmatic API

```ts
import { MCPProbe } from 'mcp-probe';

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
  console.log(report.discovery?.tools.count);
  console.log(report.security?.summary.totalFindings);
  console.log(report.health?.status);
} finally {
  await probe.close();
}
```

Engines can be imported on their own: `MCPClient`, `ConnectionManager`, `DiscoveryEngine`, `SchemaValidator`, `SecurityAuditor`, `MCPTestRunner`, `PerformanceProfiler`, `HealthChecker`, `ReportGenerator`, and `LocalProjectScanner`.

Subpath exports match those areas: `mcp-probe/security`, `mcp-probe/testing`, `mcp-probe/project`, and the rest listed in `package.json` `"exports"`.

## CLI

| Command | Purpose |
| --- | --- |
| `inspect [config]` | Connect, discover, validate schemas, audit, and record init timing |
| `discover [config]` | List protocol info, tools, resources, templates, and prompts |
| `validate [config]` | Audit tool schemas, or check one payload with `--tool` and `--input` |
| `security [config]` | Rule audit. `--fail-on` sets the CI threshold |
| `test [tests.json]` | Run an explicit tool suite |
| `benchmark [config]` | Time one tool. Remote and destructive tools need extra flags |
| `health [config]` | Availability, protocol, discovery, and stability |
| `report [config]` | Full report, including health and optional `--tests` |
| `scan [directory]` | Static project audit. No server is started |
| `init [directory]` | Write `mcp-probe.config.json` and, with `--with-tests`, a starter suite |
| `version` | CLI and Node.js versions |

Shared flags include `--format`, `--output`, `--json`, `--no-color`, `--timeout`, `--verbose`, and `--quiet`. Server flags include `--transport`, `--command`, `--args`, `--url`, `--header`, `--mcp-config`, and `--server`.

## CI

```yaml
- run: npx mcp-probe security ./mcp-probe.config.json --format sarif --output mcp-security.sarif --fail-on high
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: mcp-security.sarif
```

A fuller GitHub Actions and GitLab example is in [docs/ci-cd.md](./docs/ci-cd.md).

## Documentation

- [Publish roadmap](https://github.com/SinaMohammadi/mcp-probe/blob/main/docs/publishing.md)
- [Installation](./docs/installation.md)
- [Quick start](./docs/quick-start.md)
- [CLI reference](./docs/cli-reference.md)
- [API reference](./docs/api-reference.md)
- [Configuration](./docs/configuration.md)
- [Security model and limitations](./docs/security.md)
- [Tool testing](./docs/testing.md)
- [Performance](./docs/performance.md)
- [Architecture](https://github.com/SinaMohammadi/mcp-probe/blob/main/docs/architecture.md)
- [CI/CD](./docs/ci-cd.md)
- [Troubleshooting](./docs/troubleshooting.md)
- [Contributing](https://github.com/SinaMohammadi/mcp-probe/blob/main/CONTRIBUTING.md)
- [Security policy](./SECURITY.md)

## License

MIT. See [LICENSE](./LICENSE).
