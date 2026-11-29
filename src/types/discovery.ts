import type { Prompt, Resource, ResourceTemplate, Tool } from '@modelcontextprotocol/sdk/types.js';
import type { ProtocolInfo } from './connection.js';

export interface ToolInventoryItem {
  name: string;
  title?: string;
  description?: string;
  inputSchema: Record<string, unknown>;
  outputSchema?: Record<string, unknown>;
  annotations?: Tool['annotations'];
  raw: Tool;
  issues: string[];
  isDuplicate: boolean;
}

export interface ResourceInventoryItem {
  name: string;
  title?: string;
  uri: string;
  description?: string;
  mimeType?: string;
  size?: number;
  annotations?: Resource['annotations'];
  raw: Resource;
}

export interface ResourceTemplateInventoryItem {
  name: string;
  title?: string;
  uriTemplate: string;
  description?: string;
  mimeType?: string;
  annotations?: ResourceTemplate['annotations'];
  raw: ResourceTemplate;
}

export interface PromptArgumentInfo {
  name: string;
  description?: string;
  required: boolean;
}

export interface PromptInventoryItem {
  name: string;
  title?: string;
  description?: string;
  arguments: PromptArgumentInfo[];
  requiredArguments: string[];
  raw: Prompt;
}

export interface CapabilityDiscoveryStatus {
  supported: boolean;
  attempted: boolean;
  succeeded: boolean;
  durationMs: number;
  error?: string;
}

export interface DiscoveryResult {
  discoveredAt: string;
  totalDurationMs: number;
  protocol: ProtocolInfo;
  supportedFeatures: string[];
  tools: {
    status: CapabilityDiscoveryStatus;
    count: number;
    duplicateNames: string[];
    invalidCount: number;
    items: ToolInventoryItem[];
  };
  resources: {
    status: CapabilityDiscoveryStatus;
    count: number;
    templateCount: number;
    items: ResourceInventoryItem[];
    templates: ResourceTemplateInventoryItem[];
  };
  prompts: {
    status: CapabilityDiscoveryStatus;
    count: number;
    items: PromptInventoryItem[];
  };
}
