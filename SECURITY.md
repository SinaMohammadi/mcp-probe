# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| 1.x | Yes |

## Security Guarantees of `@sinamoohammadi/mcp-probe`

- **No arbitrary shell execution:** STDIO transports validate executables and spawn processes directly without `shell: true`.
- **Environment isolation by default:** Child STDIO processes receive only a minimal safe environment allowlist unless `inheritEnv: true` is explicitly configured.
- **SSRF protection:** Cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`, etc.) are always blocked, and private RFC1918/link-local addresses are blocked unless `allowPrivateNetwork: true` is explicitly set.
- **Secret redaction & deep report sanitization:** Known API key/token patterns, sensitive headers, CLI argument tokens, URL query secrets, and credential key/value pairs are redacted from stderr captures, diagnostics, logs, and all exported reports (Terminal, JSON, Markdown, HTML, SARIF).
- **Non-destructive auditing:** `SecurityAuditor` never automatically invokes tools. `MCPTestRunner` and `PerformanceProfiler` require explicit authorization before running potentially destructive tools or remote load benchmarks.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.
Report vulnerabilities privately to the maintainers via GitHub Security Advisories or email `security@mcp-probe.dev` with reproduction steps and impact details. We aim to acknowledge reports within 48 hours.
