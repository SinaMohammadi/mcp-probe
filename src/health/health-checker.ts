import type { MCPClient } from '../client/mcp-client.js';
import { DiscoveryEngine } from '../discovery/discovery-engine.js';
import type { HealthCheckConfig } from '../types/config.js';
import type { HealthCheckItem, HealthReport, HealthStatus } from '../types/health.js';
import { getErrorMessage } from '../utils/errors.js';
import { roundMetric } from '../utils/stats.js';

export class HealthChecker {
  private readonly client: MCPClient;

  constructor(client: MCPClient) {
    this.client = client;
  }

  public async check(config: HealthCheckConfig = {}): Promise<HealthReport> {
    const totalStart = performance.now();
    const timeoutMs = config.timeoutMs ?? 10_000;
    const stabilityPings = config.stabilityPings ?? 2;
    const maxAcceptableLatencyMs = config.maxAcceptableLatencyMs ?? 3_000;
    const checks: HealthCheckItem[] = [];
    const transportConfig = this.client.getTransportConfig();

    // 1. Connection & Initialization
    let connected = this.client.isConnected();
    if (!connected) {
      const start = performance.now();
      try {
        await this.client.connect();
        connected = true;
        const durationMs = roundMetric(performance.now() - start);
        checks.push({
          name: 'connection_and_initialization',
          status: durationMs > maxAcceptableLatencyMs ? 'degraded' : 'healthy',
          durationMs,
          message: `Connected and initialized in ${durationMs}ms.`,
        });
      } catch (error) {
        const durationMs = roundMetric(performance.now() - start);
        checks.push({
          name: 'connection_and_initialization',
          status: 'unhealthy',
          durationMs,
          message: `Connection failed: ${getErrorMessage(error)}`,
        });

        return {
          checkedAt: new Date().toISOString(),
          status: 'unhealthy',
          totalDurationMs: roundMetric(performance.now() - totalStart),
          target: this.client.getDiagnostics().target,
          transportType: transportConfig.type,
          checks,
          unexpectedExit: this.client.hadUnexpectedClose(),
        };
      }
    } else {
      const diag = this.client.getDiagnostics();
      checks.push({
        name: 'connection_and_initialization',
        status: diag.initializationTimeMs > maxAcceptableLatencyMs ? 'degraded' : 'healthy',
        durationMs: diag.initializationTimeMs,
        message: `Already connected (initialized in ${diag.initializationTimeMs}ms).`,
      });
    }

    // 2. Protocol compatibility
    const protocol = this.client.getProtocolInfo();
    checks.push({
      name: 'protocol_compatibility',
      status: protocol?.isSupportedVersion ? 'healthy' : 'degraded',
      durationMs: 0,
      message: protocol
        ? `Negotiated protocol version ${protocol.negotiatedVersion} (${protocol.isSupportedVersion ? 'supported' : 'unsupported'}).`
        : 'Protocol version unavailable.',
      details: protocol
        ? {
            negotiatedVersion: protocol.negotiatedVersion,
            serverName: protocol.serverInfo?.name,
            serverVersion: protocol.serverInfo?.version,
          }
        : undefined,
    });

    // 3. Discovery checks
    const discoveryEngine = new DiscoveryEngine(this.client);
    const discovery = await discoveryEngine.discover({
      discoverTools: config.checkTools ?? true,
      discoverResources: config.checkResources ?? true,
      discoverPrompts: config.checkPrompts ?? true,
      timeoutMs,
    });

    if (config.checkTools !== false) {
      checks.push({
        name: 'tool_discovery',
        status: !discovery.tools.status.supported
          ? 'healthy'
          : discovery.tools.status.succeeded
            ? discovery.tools.invalidCount > 0
              ? 'degraded'
              : 'healthy'
            : 'unhealthy',
        durationMs: discovery.tools.status.durationMs,
        message: !discovery.tools.status.supported
          ? 'Tools capability not declared by server.'
          : discovery.tools.status.succeeded
            ? `Discovered ${discovery.tools.count} tool(s)${discovery.tools.invalidCount > 0 ? ` (${discovery.tools.invalidCount} with definition issues)` : ''}.`
            : `Tool discovery failed: ${discovery.tools.status.error ?? 'unknown error'}`,
      });
    }

    if (config.checkResources !== false) {
      checks.push({
        name: 'resource_discovery',
        status: !discovery.resources.status.supported
          ? 'healthy'
          : discovery.resources.status.succeeded
            ? 'healthy'
            : 'degraded',
        durationMs: discovery.resources.status.durationMs,
        message: !discovery.resources.status.supported
          ? 'Resources capability not declared by server.'
          : discovery.resources.status.succeeded
            ? `Discovered ${discovery.resources.count} resource(s) and ${discovery.resources.templateCount} template(s).`
            : `Resource discovery issue: ${discovery.resources.status.error ?? 'unknown error'}`,
      });
    }

    if (config.checkPrompts !== false) {
      checks.push({
        name: 'prompt_discovery',
        status: !discovery.prompts.status.supported
          ? 'healthy'
          : discovery.prompts.status.succeeded
            ? 'healthy'
            : 'degraded',
        durationMs: discovery.prompts.status.durationMs,
        message: !discovery.prompts.status.supported
          ? 'Prompts capability not declared by server.'
          : discovery.prompts.status.succeeded
            ? `Discovered ${discovery.prompts.count} prompt(s).`
            : `Prompt discovery issue: ${discovery.prompts.status.error ?? 'unknown error'}`,
      });
    }

    // 4. Connection stability & latency pings
    if (stabilityPings > 0) {
      const pingDurations: number[] = [];
      let failedPings = 0;
      const pingErrors: string[] = [];

      for (let i = 0; i < stabilityPings; i += 1) {
        const res = await this.client.ping(timeoutMs);
        pingDurations.push(res.durationMs);
        if (!res.ok) {
          failedPings += 1;
          if (res.error) pingErrors.push(res.error);
        }
      }

      const avgPing =
        pingDurations.length > 0
          ? roundMetric(pingDurations.reduce((a, b) => a + b, 0) / pingDurations.length)
          : 0;

      const pingStatus: HealthStatus =
        failedPings === stabilityPings
          ? 'unhealthy'
          : failedPings > 0 || avgPing > maxAcceptableLatencyMs
            ? 'degraded'
            : 'healthy';

      checks.push({
        name: 'connection_stability',
        status: pingStatus,
        durationMs: avgPing,
        message:
          failedPings === 0
            ? `${stabilityPings}/${stabilityPings} pings succeeded (avg ${avgPing}ms).`
            : `${stabilityPings - failedPings}/${stabilityPings} pings succeeded (avg ${avgPing}ms): ${pingErrors[0] ?? 'ping failed'}`,
        details: {
          pingsAttempted: stabilityPings,
          pingsFailed: failedPings,
          averageLatencyMs: avgPing,
        },
      });
    }

    // 5. Unexpected server termination check
    const unexpectedExit = this.client.hadUnexpectedClose() || !this.client.isConnected();
    checks.push({
      name: 'server_process_stability',
      status: unexpectedExit ? 'unhealthy' : 'healthy',
      durationMs: 0,
      message: unexpectedExit
        ? 'Server connection terminated unexpectedly during health check.'
        : 'Server remained stable throughout health check.',
    });

    const overallStatus: HealthStatus = checks.some((c) => c.status === 'unhealthy')
      ? 'unhealthy'
      : checks.some((c) => c.status === 'degraded')
        ? 'degraded'
        : 'healthy';

    return {
      checkedAt: new Date().toISOString(),
      status: overallStatus,
      totalDurationMs: roundMetric(performance.now() - totalStart),
      target: this.client.getDiagnostics().target,
      transportType: transportConfig.type,
      protocolVersion: protocol?.negotiatedVersion,
      serverName: protocol?.serverInfo?.name,
      serverVersion: protocol?.serverInfo?.version,
      checks,
      unexpectedExit,
    };
  }
}
