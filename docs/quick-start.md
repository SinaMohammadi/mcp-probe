# Quick-Start Tutorial

## 1. Create a Configuration File

Create `mcp-probe.config.json` in your project root:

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

## 2. Inspect Your Server

```bash
npx mcp-probe inspect
```

## 3. Validate Tool Schemas & Candidate Inputs

```bash
npx mcp-probe validate
npx mcp-probe validate --tool get_weather --input '{"city":"London"}'
```

## 4. Run a Security Audit

```bash
npx mcp-probe security --format sarif --output mcp-security.sarif
```

## 5. Run Explicit Tool Tests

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
npx mcp-probe test ./mcp-tests.json --config ./mcp-probe.config.json
```

## 6. Benchmark a Tool

```bash
npx mcp-probe benchmark --tool get_weather --input '{"city":"London"}' --iterations 50
```
