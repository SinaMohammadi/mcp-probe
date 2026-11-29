# Troubleshooting Guide

## STDIO server fails to connect or times out

- Verify the server writes **only** valid JSON-RPC frames to `stdout`. Debug logs must go to `stderr` (never `console.log()`).
- Re-run with `--verbose` to inspect captured stderr lines and lifecycle events.
- Increase startup timeout with `--timeout 30000`.
- Remember child processes do not inherit full host environment variables by default. Pass required variables via `--env KEY=VALUE` or `server.env`.

## HTTP endpoint blocked with `SecurityPolicyError`

- Cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`) are always blocked to prevent SSRF.
- Private RFC1918 addresses (`10.x.x.x`, `172.16-31.x.x`, `192.168.x.x`) are blocked by default. Pass `--allow-private-network` or set `server.allowPrivateNetwork: true` only when intentionally inspecting a trusted internal server.

## Tool test blocked in Safe Mode

- Tools with `annotations.destructiveHint: true` or destructive names are blocked by default. Add `"allowDestructive": true` to the specific test case after confirming the test environment is safe.

## Loading `mcp-probe.config.ts`

- Native TypeScript execution requires Node.js 22.6+ (`--experimental-strip-types`) or running via `tsx`. Alternatively, use `mcp-probe.config.json` or `mcp-probe.config.js` for zero-loader execution on Node 20+.
