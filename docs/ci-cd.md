# CI/CD Integration Guide

`mcp-probe` is built for automated pipelines with machine-readable outputs (JSON, SARIF v2.1.0) and deterministic exit codes (`0`, `1`, `2`, `3`, `4`).

## GitHub Actions (with SARIF Code Scanning)

```yaml
name: MCP Quality & Security Gate

on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  mcp-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - run: npm ci && npm run build

      - name: Validate MCP Schemas
        run: npx @sinamoohammadi/mcp-probe validate ./mcp-probe.config.json --no-color

      - name: Run MCP Tool Tests
        run: npx @sinamoohammadi/mcp-probe test ./mcp-tests.json --config ./mcp-probe.config.json --no-color

      - name: Run Offline Local Project Security & Bug Scan
        run: npx @sinamoohammadi/mcp-probe scan . --format sarif --output mcp-static.sarif --fail-on high

      - name: Run MCP Security Audit (SARIF)
        run: npx @sinamoohammadi/mcp-probe security ./mcp-probe.config.json --format sarif --output mcp-security.sarif --fail-on high

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: mcp-security.sarif
```

## GitLab CI Example

```yaml
mcp-security:
  image: node:22
  script:
    - npm ci && npm run build
    - npx @sinamoohammadi/mcp-probe inspect ./mcp-probe.config.json --format json --output mcp-report.json --fail-on high
  artifacts:
    when: always
    paths:
      - mcp-report.json
```
