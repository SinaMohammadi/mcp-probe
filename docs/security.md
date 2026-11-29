# Security Auditing Guide

`mcp-probe` includes a non-destructive, rule-based `SecurityAuditor` covering five domains:

1. **Configuration (`SEC-CFG-001` – `SEC-CFG-005`)** — Hardcoded credentials/API keys, full host `inheritEnv` leakage, private-network SSRF overrides, credentials passed via CLI arguments (visible in process tables), excessive timeouts (>120s).
2. **Tool (`SEC-TOOL-001` – `SEC-TOOL-007`)** — Destructive tool annotations/heuristics, prompt-injection / tool-poisoning phrases & XML tags in descriptions, command/filesystem mutation surface, unconstrained schemas, open-world/external network tool surface, duplicate tool shadowing & hidden/bidi Unicode control characters, and combined sensitive-read + external-egress exfiltration surface.
3. **Transport (`SEC-TRN-001` – `SEC-TRN-005`)** — Unencrypted remote HTTP, missing remote authentication headers, disabled TLS verification (`NODE_TLS_REJECT_UNAUTHORIZED=0`), IP literal endpoints, local Streamable HTTP Origin/Host validation advisory, weak Basic Auth schemes, and unsupported MCP protocol versions.
4. **Execution (`SEC-EXEC-001` – `SEC-EXEC-005`)** — Shell interpreters used as STDIO commands (`sh`, `bash`, `cmd`, `powershell`), unconstrained command-like parameters, unconstrained filesystem path parameters, raw SQL/database query parameters, and unconstrained URL/SSRF parameters.
5. **Data (`SEC-DATA-001` – `SEC-DATA-004`)** — Secrets in server instructions, resource metadata, stderr logs, or observed tool test outputs; verbose stack traces or host paths in error responses; sensitive resource URIs (`.env`, `/etc/passwd`, `~/.ssh`) & suspicious prompt metadata; PII patterns (SSN, payment cards) in observed outputs.
6. **Offline Static Local Project Scan (`SEC-STATIC-001` – `SEC-STATIC-006`)** — Scans local MCP project source files and `.cursor/mcp.json` / `mcp.json` without starting a server (hardcoded secrets, `exec`/`shell: true`, `eval`/`new Function`, TLS bypass, `console.log()` in STDIO servers corrupting JSON-RPC stdout, and SQL template interpolation).

## Findings Model

Every finding separates:
- **Severity:** `critical`, `high`, `medium`, `low`, `info`
- **Classification:** `confirmed_vulnerability`, `suspicious_pattern`, `configuration_warning`, `informational`
- **Confidence:** `high`, `medium`, `low`
- **Evidence:** Explicit source, location, redacted snippet, and rationale
- **Remediation:** Actionable fix guidance

## Limitations & Known False-Positive Scenarios

- **Metadata heuristics are not proofs of exploitability:** Rules like `SEC-TOOL-003`, `SEC-EXEC-002`, and `SEC-EXEC-003` inspect tool names, descriptions, and JSON Schemas. A server that strictly jails file paths or allowlists commands internally may still trigger a `suspicious_pattern` finding with `low`/`medium` confidence. Always verify server source code.
- **Non-destructive by design:** `SecurityAuditor` **never** invokes tools automatically during a security audit. Runtime data checks (`SEC-DATA-001`, `SEC-DATA-002`) only inspect passive metadata, stderr output, or responses explicitly observed during authorized `MCPTestRunner` runs.
- **Network authentication detection:** `SEC-TRN-002` checks whether HTTP auth headers are configured in the client transport. Remote servers secured via mTLS, VPC peering, or private mesh policies can disable or adjust `requireAuthForRemote`.
- **Synthetic test fixtures:** Dummy tokens matching real provider key prefixes (e.g. `ghp_...`, `sk_live_...`) will trigger `SEC-CFG-001` or `SEC-DATA-001`.
- **Informational findings do not fail CI builds by default:** Builds only fail when non-informational findings meet or exceed `failOnSeverity` (default `high`).
