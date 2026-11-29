import type { Prompt, Resource, ResourceTemplate, ServerCapabilities, Tool } from '@modelcontextprotocol/sdk/types.js';
import type { MCPClient } from '../client/mcp-client.js';
import type { InspectionConfig } from '../types/config.js';
import type {
  CapabilityDiscoveryStatus,
  DiscoveryResult,
  PromptInventoryItem,
  ResourceInventoryItem,
  ResourceTemplateInventoryItem,
  ToolInventoryItem,
} from '../types/discovery.js';
import { ConnectionError, getErrorMessage } from '../utils/errors.js';
import { roundMetric } from '../utils/stats.js';

export interface DiscoveryOptions extends InspectionConfig {
  timeoutMs?: number;
}

const extractSupportedFeatures = (capabilities?: ServerCapabilities): string[] => {
  if (!capabilities) return [];
  const features: string[] = [];

  if (capabilities.tools) {
    features.push('tools');
    if (capabilities.tools.listChanged) features.push('tools.listChanged');
  }
  if (capabilities.resources) {
    features.push('resources');
    if (capabilities.resources.subscribe) features.push('resources.subscribe');
    if (capabilities.resources.listChanged) features.push('resources.listChanged');
  }
  if (capabilities.prompts) {
    features.push('prompts');
    if (capabilities.prompts.listChanged) features.push('prompts.listChanged');
  }
  if (capabilities.logging) {
    features.push('logging');
  }
  if (capabilities.completions) {
    features.push('completions');
  }
  if (capabilities.experimental && Object.keys(capabilities.experimental).length > 0) {
    for (const key of Object.keys(capabilities.experimental)) {
      features.push(`experimental.${key}`);
    }
  }

  return features;
};

const normalizeTools = (rawTools: Tool[]): {
  items: ToolInventoryItem[];
  duplicateNames: string[];
  invalidCount: number;
} => {
  const seenCounts = new Map<string, number>();
  for (const tool of rawTools) {
    const name = typeof tool.name === 'string' ? tool.name : '';
    seenCounts.set(name, (seenCounts.get(name) ?? 0) + 1);
  }

  const duplicateNames = [...seenCounts.entries()]
    .filter(([name, count]) => name.length > 0 && count > 1)
    .map(([name]) => name);

  let invalidCount = 0;
  const items: ToolInventoryItem[] = rawTools.map((raw) => {
    const rawRecord = raw as unknown as Record<string, unknown>;
    const issues: string[] = [];
    const name = typeof rawRecord.name === 'string' ? rawRecord.name.trim() : '';

    if (!name) {
      issues.push('Tool is missing a valid non-empty "name".');
    }

    if (!raw.description || typeof raw.description !== 'string' || raw.description.trim().length === 0) {
      issues.push('Tool is missing a "description".');
    }

    const rawSchema = rawRecord.inputSchema;
    const hasValidInputSchema =
      typeof rawSchema === 'object' &&
      rawSchema !== null &&
      !Array.isArray(rawSchema);

    if (!hasValidInputSchema) {
      issues.push('Tool is missing a valid object "inputSchema".');
    }

    const isDuplicate = name.length > 0 && (seenCounts.get(name) ?? 0) > 1;
    if (isDuplicate) {
      issues.push(`Duplicate tool name detected: "${name}".`);
    }

    if (!name || !hasValidInputSchema || isDuplicate) {
      invalidCount += 1;
    }

    const inputSchemaRecord = hasValidInputSchema
      ? (rawSchema as Record<string, unknown>)
      : {};

    const rawOutputSchema = rawRecord.outputSchema;
    const outputSchemaRecord =
      typeof rawOutputSchema === 'object' && rawOutputSchema !== null && !Array.isArray(rawOutputSchema)
        ? (rawOutputSchema as Record<string, unknown>)
        : undefined;

    return {
      name: typeof rawRecord.name === 'string' ? rawRecord.name : '',
      title: raw.title,
      description: raw.description,
      inputSchema: inputSchemaRecord,
      outputSchema: outputSchemaRecord,
      annotations: raw.annotations,
      raw,
      issues,
      isDuplicate,
    };
  });

  return { items, duplicateNames, invalidCount };
};

const normalizeResources = (rawResources: Resource[]): ResourceInventoryItem[] =>
  rawResources.map((raw) => ({
    name: raw.name,
    title: raw.title,
    uri: raw.uri,
    description: raw.description,
    mimeType: raw.mimeType,
    size: raw.size,
    annotations: raw.annotations,
    raw,
  }));

const normalizeResourceTemplates = (
  rawTemplates: ResourceTemplate[],
): ResourceTemplateInventoryItem[] =>
  rawTemplates.map((raw) => ({
    name: raw.name,
    title: raw.title,
    uriTemplate: raw.uriTemplate,
    description: raw.description,
    mimeType: raw.mimeType,
    annotations: raw.annotations,
    raw,
  }));

const normalizePrompts = (rawPrompts: Prompt[]): PromptInventoryItem[] =>
  rawPrompts.map((raw) => {
    const args = (raw.arguments ?? []).map((arg) => ({
      name: arg.name,
      description: arg.description,
      required: Boolean(arg.required),
    }));
    return {
      name: raw.name,
      title: raw.title,
      description: raw.description,
      arguments: args,
      requiredArguments: args.filter((a) => a.required).map((a) => a.name),
      raw,
    };
  });

export class DiscoveryEngine {
  private readonly client: MCPClient;

  constructor(client: MCPClient) {
    this.client = client;
  }

  public async discover(options: DiscoveryOptions = {}): Promise<DiscoveryResult> {
    if (!this.client.isConnected()) {
      throw new ConnectionError('DiscoveryEngine requires a connected MCPClient.');
    }

    const protocol = this.client.getProtocolInfo();
    if (!protocol) {
      throw new ConnectionError('Protocol information is unavailable. Ensure MCP initialization completed.');
    }

    const startTime = performance.now();
    const capabilities = protocol.serverCapabilities;
    const supportedFeatures = extractSupportedFeatures(capabilities);

    const discoverTools = options.discoverTools ?? true;
    const discoverResources = options.discoverResources ?? true;
    const discoverPrompts = options.discoverPrompts ?? true;

    const toolsResult = await this.discoverTools(
      Boolean(capabilities?.tools),
      discoverTools,
      options.timeoutMs,
    );

    const resourcesResult = await this.discoverResources(
      Boolean(capabilities?.resources),
      discoverResources,
      options.timeoutMs,
    );

    const promptsResult = await this.discoverPrompts(
      Boolean(capabilities?.prompts),
      discoverPrompts,
      options.timeoutMs,
    );

    return {
      discoveredAt: new Date().toISOString(),
      totalDurationMs: roundMetric(performance.now() - startTime),
      protocol,
      supportedFeatures,
      tools: toolsResult,
      resources: resourcesResult,
      prompts: promptsResult,
    };
  }

  private async discoverTools(
    supported: boolean,
    enabled: boolean,
    timeoutMs?: number,
  ): Promise<DiscoveryResult['tools']> {
    if (!supported || !enabled) {
      return {
        status: {
          supported,
          attempted: false,
          succeeded: false,
          durationMs: 0,
        },
        count: 0,
        duplicateNames: [],
        invalidCount: 0,
        items: [],
      };
    }

    const start = performance.now();
    try {
      const rawTools = await this.client.listTools(timeoutMs);
      const durationMs = roundMetric(performance.now() - start);
      const normalized = normalizeTools(rawTools);

      return {
        status: {
          supported: true,
          attempted: true,
          succeeded: true,
          durationMs,
        },
        count: normalized.items.length,
        duplicateNames: normalized.duplicateNames,
        invalidCount: normalized.invalidCount,
        items: normalized.items,
      };
    } catch (error) {
      return {
        status: {
          supported: true,
          attempted: true,
          succeeded: false,
          durationMs: roundMetric(performance.now() - start),
          error: getErrorMessage(error),
        },
        count: 0,
        duplicateNames: [],
        invalidCount: 0,
        items: [],
      };
    }
  }

  private async discoverResources(
    supported: boolean,
    enabled: boolean,
    timeoutMs?: number,
  ): Promise<DiscoveryResult['resources']> {
    if (!supported || !enabled) {
      return {
        status: {
          supported,
          attempted: false,
          succeeded: false,
          durationMs: 0,
        },
        count: 0,
        templateCount: 0,
        items: [],
        templates: [],
      };
    }

    const start = performance.now();
    let items: ResourceInventoryItem[] = [];
    let templates: ResourceTemplateInventoryItem[] = [];
    const errors: string[] = [];

    try {
      const rawResources = await this.client.listResources(timeoutMs);
      items = normalizeResources(rawResources);
    } catch (error) {
      errors.push(`resources/list: ${getErrorMessage(error)}`);
    }

    try {
      const rawTemplates = await this.client.listResourceTemplates(timeoutMs);
      templates = normalizeResourceTemplates(rawTemplates);
    } catch (error) {
      // Some servers declare resources capability without implementing resource templates
      const msg = getErrorMessage(error);
      if (!/method not found|-32601/i.test(msg)) {
        errors.push(`resources/templates/list: ${msg}`);
      }
    }

    const status: CapabilityDiscoveryStatus = {
      supported: true,
      attempted: true,
      succeeded: errors.length === 0,
      durationMs: roundMetric(performance.now() - start),
      error: errors.length > 0 ? errors.join('; ') : undefined,
    };

    return {
      status,
      count: items.length,
      templateCount: templates.length,
      items,
      templates,
    };
  }

  private async discoverPrompts(
    supported: boolean,
    enabled: boolean,
    timeoutMs?: number,
  ): Promise<DiscoveryResult['prompts']> {
    if (!supported || !enabled) {
      return {
        status: {
          supported,
          attempted: false,
          succeeded: false,
          durationMs: 0,
        },
        count: 0,
        items: [],
      };
    }

    const start = performance.now();
    try {
      const rawPrompts = await this.client.listPrompts(timeoutMs);
      const items = normalizePrompts(rawPrompts);
      return {
        status: {
          supported: true,
          attempted: true,
          succeeded: true,
          durationMs: roundMetric(performance.now() - start),
        },
        count: items.length,
        items,
      };
    } catch (error) {
      return {
        status: {
          supported: true,
          attempted: true,
          succeeded: false,
          durationMs: roundMetric(performance.now() - start),
          error: getErrorMessage(error),
        },
        count: 0,
        items: [],
      };
    }
  }
}
