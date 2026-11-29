# Configuration Reference

`mcp-probe` automatically discovers configuration files in the current working directory in this order:

1. `mcp-probe.config.json`
2. `mcp-probe.config.mjs`
3. `mcp-probe.config.js`
4. `mcp-probe.config.ts`
5. `mcp.config.json`

All configuration files are strictly validated with Zod prior to connecting to any server.

## Full Schema Example

```json
{
  "server": {
    "transport": "stdio",
    "command": "node",
    "args": ["dist/server.js"],
    "cwd": ".",
    "startupTimeoutMs": 15000,
    "inheritEnv": false
  },
  "timeout": 15000,
  "inspection": {
    "discoverTools": true,
    "discoverResources": true,
    "discoverPrompts": true,
    "validateSchemas": true
  },
  "security": {
    "enabled": true,
    "severityThreshold": "medium",
    "failOnSeverity": "high",
    "requireAuthForRemote": true,
    "requireTlsForRemote": true,
    "disabledRules": [],
    "allowDangerousTools": [],
    "inspectRuntimeData": true
  },
  "performance": {
    "enabled": true,
    "timeout": 10000,
    "iterations": 25,
    "warmupIterations": 2,
    "concurrency": 1,
    "allowRemoteBenchmark": false
  },
  "health": {
    "timeoutMs": 10000,
    "checkTools": true,
    "checkResources": true,
    "checkPrompts": true,
    "stabilityPings": 2,
    "maxAcceptableLatencyMs": 3000
  }
}
```

## Credential Hygiene

Do **not** store API keys, Bearer tokens, or passwords in checked-in JSON config files. Use `.js`/`.ts` configs reading `process.env.MY_TOKEN` or pass runtime headers via CLI flags in CI secrets.
