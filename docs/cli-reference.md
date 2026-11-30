# CLI Reference

Run via `npx @sinamoohammadi/mcp-probe <command>` or install with `npm i -g @sinamoohammadi/mcp-probe` and invoke `mcp-probe <command>`.

## Global / Shared Options

| Flag | Description |
| --- | --- |
| `-c, --config <path>` | Path to `mcp-probe.config.{json,js,ts}` |
| `--mcp-config <path>` | Path to standard MCP client config (`.cursor/mcp.json`, `claude_desktop_config.json`) |
| `--server <name>` | Server name inside `--mcp-config` `mcpServers` map |
| `-f, --format <format>` | Output format: `terminal`, `json`, `markdown`, `html`, `sarif` |
| `-o, --output <path>` | Write rendered report to file |
| `-v, --verbose` | Verbose diagnostic logging to stderr |
| `-q, --quiet` | Suppress spinners and non-essential logs |
| `--timeout <ms>` | Startup and request timeout in milliseconds |
| `--json` | Shorthand for `--format json` |
| `--no-color` | Disable ANSI terminal styling |
| `--transport <type>` | `stdio`, `http`, or `in-memory` |
| `--command <executable>` | Executable for STDIO transport |
| `--args <arg...>` | Arguments for STDIO transport |
| `--cwd <directory>` | Working directory for STDIO server |
| `--env <KEY=VALUE>` | Repeatable environment variable for STDIO server |
| `--inherit-env` | Inherit full parent process environment (off by default) |
| `--url <endpoint>` | Endpoint URL for Streamable HTTP transport |
| `--header <KEY:VALUE>` | Repeatable HTTP header |
| `--allow-private-network` | Opt-in to allow RFC1918 private network HTTP targets |
| `--module <path>` | Local JS/TS MCP server module path for serverless in-memory inspection |
| `--export <name>` | Named export in `--module` (defaults to `default`/`server`/`mcpServer`/`createServer`) |

## Commands

### `mcp-probe inspect [configPath]`
Runs connection, discovery, schema validation, security & bug audit, and performance initialization profiling.
- `--health`: Include health checks.
- `--tests <path>`: Run and attach a tool test suite.
- `--fail-on <severity>`: Exit with code `3` if security/bug findings reach this severity.

### `mcp-probe discover [configPath]`
Discovers negotiated protocol version, capabilities, tools, resources, templates, and prompts.

### `mcp-probe validate [configPath]`
Validates discovered tool schemas.
- `--tool <name>` and `--input <json>`: Validate a candidate JSON input payload against the discovered schema.

### `mcp-probe security [configPath]`
Runs the rule-based security & bug auditor.
- `--severity-threshold <level>`: Threshold tracked in summary (`critical|high|medium|low|info`).
- `--fail-on <level>`: Exit code `3` threshold (default `high`).

### `mcp-probe test [testConfigPath]`
Executes an explicit tool test suite.
- `--tests <path>`: Test suite file path.
- `--no-safe-mode`: Disable destructive-tool safe mode guard.

### `mcp-probe benchmark [configPath]`
Benchmarks an individual tool.
- `--tool <name>` (required)
- `--input <json>` (default `{}`)
- `--iterations <count>` (default `20`)
- `--warmup <count>` (default `0`)
- `--concurrency <count>` (default `1`)
- `--allow-remote`: Required to benchmark non-localhost HTTP servers.
- `--allow-destructive`: Required to benchmark potentially destructive tools.

### `mcp-probe health [configPath]`
Runs health checks (`--pings <count>`, `--max-latency <ms>`). Exits with code `2` if `unhealthy`.

### `mcp-probe report [configPath]`
Generates a full diagnostic report including health checks and optional `--tests`.

### `mcp-probe scan [directory]`
Statically audits a local MCP project directory without starting any server (scans source files and `.cursor/mcp.json`/`mcp.json`).
- `--fail-on <level>`: Exit code `3` threshold (default `high`).

### `mcp-probe init [directory]`
Detects the local MCP project structure and scaffolds `mcp-probe.config.json`.
- `--with-tests`: Also scaffold a starter `mcp-tests.json`.
- `--force`: Overwrite existing configuration files.

### `mcp-probe version`
Displays `mcp-probe` and Node.js versions.

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success |
| `1` | Runtime or connection error |
| `2` | Schema validation, tool test, benchmark, or health check failed |
| `3` | Security/bug audit findings reached configured `--fail-on` threshold |
| `4` | Configuration or security policy error |
