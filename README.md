# @sinamoohammadi/mcp-probe

Production-grade diagnostic, testing, security auditing, bug-finding, and performance profiling toolkit for **Model Context Protocol (MCP)** servers.

`@sinamoohammadi/mcp-probe` provides both a **CLI** (`mcp-probe`) and a strongly typed **Node.js / TypeScript programmatic API** built on the official `@modelcontextprotocol/sdk`.

## Key Capabilities

- **Connection Engine** — Official STDIO (safe process spawning without shell execution), Streamable HTTP, and In-Memory (`InMemoryTransport`) transports with lifecycle events, SSRF guards, timeouts, secret redaction, and graceful shutdown.
- **Serverless / Local Project Support** — Inspect local MCP servers directly in-memory (`--transport in-memory --module ...`), audit local MCP projects completely offline (`mcp-probe scan`), parse `.cursor/mcp.json` / `claude_desktop_config.json` (`--mcp-config`), and scaffold configs (`mcp-probe init`).
- **Capability Discovery** — Automatic paginated discovery of protocol metadata, tools, input/output schemas, tool annotations, resources, resource templates, and prompts.
- **Schema Validation** — Deep JSON Schema structure auditing (root object type, required/property integrity, enum/range bounds, missing descriptions, duplicates) and runtime tool-input validation.
- **Security & Bug Audit Engine** — 31 runtime rules + 14 static offline rules across Configuration, Tool, Transport, Execution, Data, and Reliability domains with severity levels (`CRITICAL` → `INFO`), classifications (`confirmed_vulnerability`, `suspicious_pattern`, `configuration_warning`, `informational`), confidence ratings, evidence, and remediation guidance.
- **Tool Testing Framework** — Explicit JSON/TS test suites with safe mode (blocks destructive tools unless explicitly authorized), schema validation, output/JSON/structuredContent assertions, timeouts, retries, and latency regression detection.
- **Performance Profiler** — Initialization, discovery, and tool execution benchmarking with average, median, P95, P99 latency, throughput, error/timeout rates, and response payload metrics.
- **Health Checks** — Machine-readable availability, initialization, protocol compatibility, discovery, stability ping, and unexpected-termination checks.
- **Multi-Format Reporting** — Sanitized Terminal (ANSI / `--no-color`), JSON, Markdown, self-contained HTML, and SARIF v2.1.0 reports for GitHub Code Scanning and CI/CD pipelines.

## Quick Start

### Install

```bash
# Install locally in your project
npm i @sinamoohammadi/mcp-probe

# Or install as a dev dependency
npm i -D @sinamoohammadi/mcp-probe

# Or install globally for the `mcp-probe` CLI
npm i -g @sinamoohammadi/mcp-probe

# Or run directly with npx (no install needed)
npx @sinamoohammadi/mcp-probe --help
```

### Inspect an MCP Server (CLI)

```bash
# Local MCP project WITHOUT running an HTTP server (in-memory module inspection)
npx @sinamoohammadi/mcp-probe inspect --transport in-memory --module ./dist/server.js

# Offline static security & bug audit of a local MCP project directory (no server started at all)
npx @sinamoohammadi/mcp-probe scan ./my-mcp-project

# Inspect a server directly from .cursor/mcp.json or claude_desktop_config.json
npx @sinamoohammadi/mcp-probe inspect --mcp-config .cursor/mcp.json --server my-local-mcp

# Auto-detect local MCP project and scaffold mcp-probe.config.json
npx @sinamoohammadi/mcp-probe init --with-tests

# STDIO server
npx @sinamoohammadi/mcp-probe inspect --transport stdio --command node --args server.js

# Streamable HTTP server
npx @sinamoohammadi/mcp-probe inspect --transport http --url http://localhost:3000/mcp

# Generate HTML or SARIF reports from a config file
npx @sinamoohammadi/mcp-probe inspect ./mcp-probe.config.json --format html --output report.html
npx @sinamoohammadi/mcp-probe security ./mcp-probe.config.json --format sarif --output security.sarif
```

### Programmatic API

```ts
import { MCPProbe } from '@sinamoohammadi/mcp-probe';

const probe = new MCPProbe({
  transport: {
    type: 'stdio',
    command: 'node',
    args: ['server.js'],
  },
});

try {
  const report = await probe.inspect({ includeHealth: true });
  console.log('Tools:', report.discovery?.tools.count);
  console.log('Security & bug findings:', report.security?.summary.totalFindings);
  console.log('Health:', report.health?.status);
} finally {
  await probe.close();
}
```

You can also import individual engines directly:

```ts
import {
  MCPClient,
  ConnectionManager,
  DiscoveryEngine,
  SchemaValidator,
  SecurityAuditor,
  PerformanceProfiler,
  MCPTestRunner,
  HealthChecker,
  LocalProjectScanner,
  ReportGenerator,
} from '@sinamoohammadi/mcp-probe';
```

## CLI Commands

| Command | Purpose |
| --- | --- |
| `mcp-probe inspect [config]` | Comprehensive inspection (connection, discovery, schema, security/bugs, performance) |
| `mcp-probe discover [config]` | Discover protocol info, tools, resources, templates, and prompts |
| `mcp-probe validate [config]` | Validate tool JSON Schemas or test an input payload (`--tool`, `--input`) |
| `mcp-probe security [config]` | Run the rule-based security & bug auditor (`--fail-on`, `--format sarif`) |
| `mcp-probe test [tests.json]` | Run an explicit MCP tool test suite (safe mode enabled by default) |
| `mcp-probe benchmark [config]` | Benchmark a specific tool (`--tool`, `--iterations`, `--concurrency`) |
| `mcp-probe health [config]` | Run health, protocol, discovery, and stability checks |
| `mcp-probe report [config]` | Generate a full all-in-one report including health & optional tests |
| `mcp-probe scan [directory]` | Offline static security, bug & configuration audit of a local MCP project (no server required) |
| `mcp-probe init [directory]` | Auto-detect local MCP project and scaffold `mcp-probe.config.json` |
| `mcp-probe version` | Print CLI and Node.js version info |

## Documentation

- [Installation Guide](./docs/installation.md)
- [Quick-Start Tutorial](./docs/quick-start.md)
- [CLI Reference](./docs/cli-reference.md)
- [Programmatic API Reference](./docs/api-reference.md)
- [Configuration Reference](./docs/configuration.md)
- [Security & Bug Auditing Rules](./docs/security.md)
- [Tool Testing Guide](./docs/testing.md)
- [Performance Profiling Guide](./docs/performance.md)
- [Architecture Overview](./docs/architecture.md)
- [CI/CD Integration](./docs/ci-cd.md)
- [Troubleshooting Guide](./docs/troubleshooting.md)
- [Contributing Guide](./CONTRIBUTING.md)
- [Security Policy](./SECURITY.md)

## License

MIT © mcp-probe contributors
