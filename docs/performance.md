# Performance Profiling Guide

`PerformanceProfiler` measures:
- Connection initialization time (`connectionInitMs`)
- MCP server handshake initialization time (`serverInitMs`)
- Capability discovery duration (`discoveryDurationMs`)
- Per-tool execution latency (`minMs`, `maxMs`, `averageMs`, `medianMs`, `p95Ms`, `p99Ms`, `stdDevMs`)
- Throughput (`throughputRps`), error rate, timeout rate, and response payload sizes in bytes.

## Safety Controls

- **No accidental production load tests:** Remote non-localhost HTTP servers are rejected unless `allowRemoteBenchmark: true` / `--allow-remote` is explicitly passed.
- **Sequential by default:** `concurrency` defaults to `1`. Only increase concurrency when you explicitly want concurrent load testing.
- **Destructive tool guard:** Destructive tools cannot be benchmarked without `allowDestructive: true` / `--allow-destructive`.

## Example CLI Usage

```bash
npx @sinamoohammadi/mcp-probe benchmark \
  --config ./mcp-probe.config.json \
  --tool get_weather \
  --input '{"city":"London"}' \
  --warmup 5 \
  --iterations 100 \
  --concurrency 1
```
