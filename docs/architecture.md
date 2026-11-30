# Architecture Overview

`mcp-probe` follows Clean Architecture and Dependency Inversion with small, focused modules:

```
src/
├── types/          Pure TypeScript domain contracts (zero runtime logic)
├── utils/          Cross-cutting primitives (errors, SSRF network checks, secret redaction, percentiles, timeouts, logging)
├── configuration/  Zod config validation & .json/.js/.ts config loaders
├── connection/     Safe STDIO & Streamable HTTP transport factory + ConnectionManager lifecycle state machine
├── client/         MCPClient strongly-typed paginated wrapper around official @modelcontextprotocol/sdk Client
├── discovery/      DiscoveryEngine inspecting protocol, tools, resources, templates, and prompts
├── validation/     JSON Schema structural + runtime payload validator (SchemaValidator)
├── security/       Extensible SecurityRuleRegistry & SecurityAuditor with 5 built-in rule domains
├── testing/        MCPTestRunner & assertion engine with safe-mode destructive guards
├── performance/    PerformanceProfiler with percentile stats & remote/destructive safety guards
├── health/         HealthChecker producing machine-readable availability & stability reports
├── reporting/      Recommendations engine + Terminal, JSON, Markdown, HTML, SARIF v2.1.0 formatters
├── probe.ts       MCPProbe facade composing all engines
└── cli/            Commander.js CLI & deterministic CI exit codes
```

## Design Principles

- **Zero shell execution:** STDIO processes are spawned safely with validated executable names and explicit `args` arrays.
- **Official SDK compliance:** All MCP protocol messages use `@modelcontextprotocol/sdk` directly — no custom wire hacks or invented protocol capabilities.
- **Tree-shakeable ESM:** Subpath exports allow consumers to import only the engines they need.
