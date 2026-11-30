# Quick-Start Tutorial

## 1. Install `@sinamoohammadi/mcp-probe`

```bash
npm i -D @sinamoohammadi/mcp-probe
```

## 2. Scaffold or Create a Configuration File

Auto-detect your local MCP project:

```bash
npx @sinamoohammadi/mcp-probe init --with-tests
```

Or create `mcp-probe.config.json` manually:

```json
{
  "server": {
    "transport": "stdio",
    "command": "node",
    "args": ["./dist/server.js"]
  },
  "inspection": {
    "discoverTools": true,
    "discoverResources": true,
    "discoverPrompts": true,
    "validateSchemas": true
  },
  "security": {
    "enabled": true,
    "severityThreshold": "medium",
    "failOnSeverity": "high"
  }
}
```

## 3. Audit a Local MCP Project Offline (No Running Server)

```bash
npx @sinamoohammadi/mcp-probe scan .
```

Or inspect a local JS/TS server module directly in-memory without starting a server:

```bash
npx @sinamoohammadi/mcp-probe inspect --transport in-memory --module ./dist/server.js
```

## 4. Inspect Your Server

```bash
npx @sinamoohammadi/mcp-probe inspect
```

## 5. Validate Tool Schemas & Candidate Inputs

```bash
npx @sinamoohammadi/mcp-probe validate
npx @sinamoohammadi/mcp-probe validate --tool get_weather --input '{"city":"London"}'
```

## 6. Run a Security & Bug Audit

```bash
npx @sinamoohammadi/mcp-probe security --format sarif --output mcp-security.sarif
```

## 7. Run Explicit Tool Tests

Create `mcp-tests.json`:

```json
{
  "safeMode": true,
  "tests": [
    {
      "tool": "get_weather",
      "input": { "city": "London" },
      "expect": {
        "success": true,
        "containsText": "London"
      }
    }
  ]
}
```

Run it:

```bash
npx @sinamoohammadi/mcp-probe test ./mcp-tests.json --config ./mcp-probe.config.json
```

## 8. Benchmark a Tool

```bash
npx @sinamoohammadi/mcp-probe benchmark --tool get_weather --input '{"city":"London"}' --iterations 50
```
