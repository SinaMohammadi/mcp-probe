# Security Auditing Guide

`mcp-probe` includes a non-destructive, rule-based `SecurityAuditor` covering five domains:

1. **Configuration (`SEC-CFG-*`)** — Hardcoded credentials/API keys, full host `inheritEnv` leakage, private-network SSRF overrides.
2. **Tool (`SEC-TOOL-*`)** — Destructive tool annotations/heuristics, prompt-injection / tool-poisoning phrases in descriptions, command/filesystem mutation surface, unconstrained schemas.
3. **Transport (`SEC-TRN-*`)** — Unencrypted remote HTTP, missing remote authentication headers, disabled TLS verification (`NODE_TLS_REJECT_UNAUTHORIZED=0`), IP literal endpoints, local Streamable HTTP Origin/Host validation advisory.
4. **Execution (`SEC-EXEC-*`)** — Shell interpreters used as STDIO commands (`sh`, `bash`, `cmd`, `powershell`), unconstrained command-like parameters, unconstrained filesystem path parameters.
5. **Data (`SEC-DATA-*`)** — Secrets in server instructions, resource metadata, stderr logs, or observed tool test outputs; verbose stack traces or host paths in error responses.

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
