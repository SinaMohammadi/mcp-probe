# Changelog

All notable changes to `@sinamoohammadi/mcp-probe` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2026-11-30

### Added

- New `reliability` audit domain with 8 advanced runtime bug-detection rules (`BUG-PROTO-001`–`002`, `BUG-TOOL-001`–`004`, `BUG-RES-001`, `BUG-PROMPT-001`).
- 8 additional offline static security and bug rules in `LocalProjectScanner` (`SEC-STATIC-007`–`010`, `BUG-STATIC-001`–`004`).

### Changed

- Updated all documentation, CLI hints, and examples to reference `@sinamoohammadi/mcp-probe` (`npm i @sinamoohammadi/mcp-probe`).

## [1.0.1] - 2026-11-30

### Changed

- README no longer includes the unpublished-package notice.

## [1.0.0] - 2026-11-29

### Added

- Production ESM + strict TypeScript architecture targeting Node.js 20+.
- `ConnectionManager` and `MCPClient` supporting official STDIO and Streamable HTTP transports with lifecycle events, SSRF protection, safe child env filtering, secret redaction, timeouts, reconnection, and graceful cleanup.
- `DiscoveryEngine` with paginated discovery of tools, resources, resource templates, prompts, and protocol metadata.
- `SchemaValidator` with deep JSON Schema structure validation and runtime input/output validation.
- `SecurityAuditor` rule engine covering Configuration, Tool, Transport, Execution, and Data domains with confidence levels, evidence, classification distinctions, and remediation guidance.
- `MCPTestRunner` supporting JSON/TS test suites, safe mode destructive-tool protection, input pre-validation, rich assertions, timeouts, retries, and latency regression detection.
- `PerformanceProfiler` measuring initialization, discovery, and tool execution latency (avg, median, P95, P99), throughput, error/timeout rates, and response sizes with remote and destructive guards.
- `HealthChecker` providing machine-readable availability, protocol, discovery, ping stability, and unexpected-exit checks.
- `ReportGenerator` supporting Terminal, JSON, Markdown, XSS-safe HTML, and SARIF v2.1.0 reports.
- Full Commander.js CLI (`inspect`, `discover`, `validate`, `security`, `test`, `benchmark`, `health`, `report`, `version`) with CI-friendly exit codes.
- Comprehensive unit tests, integration tests, and 6 mock MCP test servers.
