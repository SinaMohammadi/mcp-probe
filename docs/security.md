# Security & Bug Auditing Guide

`@sinamoohammadi/mcp-probe` includes a non-destructive, rule-based `SecurityAuditor` (31 runtime rules) and `LocalProjectScanner` (14 offline static rules) covering six domains:

1. **Configuration (`SEC-CFG-001` – `SEC-CFG-005`)** — Hardcoded credentials/API keys, full host `inheritEnv` leakage, private-network SSRF overrides, credentials passed via CLI arguments (visible in process tables), excessive timeouts (>120s).
2. **Tool (`SEC-TOOL-001` – `SEC-TOOL-007`)** — Destructive tool annotations/heuristics, prompt-injection / tool-poisoning phrases & XML tags (`<IMPORTANT>`, `<SYSTEM>`, `<HIDDEN>`) in descriptions, command/filesystem mutation surface, unconstrained schemas, open-world/external network tool surface, duplicate tool shadowing & hidden/bidi Unicode control characters, and combined sensitive-read + external-egress exfiltration surface.
3. **Transport (`SEC-TRN-001` – `SEC-TRN-005`)** — Unencrypted remote HTTP, missing remote authentication headers, disabled TLS verification (`NODE_TLS_REJECT_UNAUTHORIZED=0`), IP literal endpoints, local Streamable HTTP Origin/Host validation advisory, weak Basic Auth schemes, and unsupported MCP protocol versions.
4. **Execution (`SEC-EXEC-001` – `SEC-EXEC-005`)** — Shell interpreters used as STDIO commands (`sh`, `bash`, `cmd`, `powershell`), unconstrained command-like parameters, unconstrained filesystem path parameters, raw SQL/database query parameters, and unconstrained URL/SSRF parameters.
5. **Data (`SEC-DATA-001` – `SEC-DATA-004`)** — Secrets in server instructions, resource metadata, stderr logs, or observed tool test outputs; verbose stack traces or host paths in error responses; sensitive resource URIs (`.env`, `/etc/passwd`, `~/.ssh`) & suspicious prompt metadata; PII patterns (SSN, payment cards) in observed outputs.
6. **Reliability & Bug Detection (`BUG-PROTO-001` – `BUG-PROTO-002`, `BUG-TOOL-001` – `BUG-TOOL-004`, `BUG-RES-001`, `BUG-PROMPT-001`)** —
   - `BUG-PROTO-001`: Advertised MCP capability (`tools`/`resources`/`prompts`) failed during discovery.
   - `BUG-PROTO-002`: Missing or placeholder (`0.0.0` / `dev`) `serverInfo` identity metadata.
   - `BUG-TOOL-001`: Contradictory MCP `ToolAnnotations` (`readOnlyHint: true` with `destructiveHint: true` or mutating tool name).
   - `BUG-TOOL-002`: Broken JSON Schema defects (undefined `required` fields, inverted ranges, invalid regex, non-object root).
   - `BUG-TOOL-003`: Excessive tool count (>40 tools) or oversized tool descriptions (>1,500 chars) causing LLM context bloat.
   - `BUG-TOOL-004`: Unbounded numeric pagination limits (`limit`/`count`/`pageSize` without `maximum`) or arrays without `maxItems`.
   - `BUG-RES-001`: Invalid resource URIs (missing scheme), duplicate URIs, or malformed RFC 6570 URI templates.
   - `BUG-PROMPT-001`: Duplicate prompt names, duplicate prompt argument names, or missing prompt descriptions.
7. **Offline Static Local Project Scan (`SEC-STATIC-001` – `SEC-STATIC-010`, `BUG-STATIC-001` – `BUG-STATIC-004`)** — Scans local MCP project source files and `.cursor/mcp.json` / `mcp.json` without starting a server:
   - `SEC-STATIC-001`: Hardcoded secrets / API keys in source files.
   - `SEC-STATIC-002`: Unsafe shell execution (`exec`, `execSync`, `shell: true`, `os.system`).
   - `SEC-STATIC-003`: Dynamic code evaluation (`eval`, `new Function`).
   - `SEC-STATIC-004`: TLS certificate verification bypass (`NODE_TLS_REJECT_UNAUTHORIZED=0`, `rejectUnauthorized: false`, `verify=False`).
   - `SEC-STATIC-005`: `console.log()` in STDIO MCP server source files (corrupts JSON-RPC `stdout`).
   - `SEC-STATIC-006`: Template-interpolated SQL query strings.
   - `SEC-STATIC-007`: Prototype pollution / unsafe raw input object merges.
   - `SEC-STATIC-008`: Insecure `Math.random()` used in token/secret/session generation.
   - `SEC-STATIC-009`: Unrestricted CORS wildcard (`*` / default `cors()`).
   - `SEC-STATIC-010`: Filesystem I/O using `path.join()` without visible `path.resolve`/`realpath` containment guard.
   - `BUG-STATIC-001`: Empty `catch {}` blocks silently swallowing errors.
   - `BUG-STATIC-002`: Blocking synchronous filesystem I/O (`readFileSync`/`writeFileSync`) inside MCP server handlers.
   - `BUG-STATIC-003`: HTTP server binding to wildcard `0.0.0.0` interface.
   - `BUG-STATIC-004`: Outbound `fetch()` calls missing an `AbortSignal` timeout.

## Findings Model

Every finding separates:
- **Severity:** `critical`, `high`, `medium`, `low`, `info`
- **Classification:** `confirmed_vulnerability`, `suspicious_pattern`, `configuration_warning`, `informational`
- **Confidence:** `high`, `medium`, `low`
- **Evidence:** Explicit source, location, redacted snippet, and rationale
- **Remediation:** Actionable fix guidance

## Limitations & Known False-Positive Scenarios

- **Metadata heuristics are not proofs of exploitability:** Rules like `SEC-TOOL-003`, `SEC-EXEC-002`, and `SEC-EXEC-003` inspect tool names, descriptions, and JSON Schemas. A server that strictly jails file paths or allowlists commands internally may still trigger a `suspicious_pattern` finding with `low`/`medium` confidence. Always verify server source code.
- **Non-destructive by design:** `SecurityAuditor` **never** invokes tools automatically during a security audit. Runtime data checks (`SEC-DATA-001`, `SEC-DATA-002`, `SEC-DATA-004`) only inspect passive metadata, stderr output, or responses explicitly observed during authorized `MCPTestRunner` runs.
- **Network authentication detection:** `SEC-TRN-002` checks whether HTTP auth headers are configured in the client transport. Remote servers secured via mTLS, VPC peering, or private mesh policies can disable or adjust `requireAuthForRemote`.
- **Synthetic test fixtures:** Dummy tokens matching real provider key prefixes (e.g. `ghp_...`, `sk_live_...`) will trigger `SEC-CFG-001`, `SEC-DATA-001`, or `SEC-STATIC-001`.
- **Informational findings do not fail CI builds by default:** Builds only fail when non-informational findings meet or exceed `failOnSeverity` (default `high`).
