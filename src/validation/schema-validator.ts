import type { DiscoveryResult, ToolInventoryItem } from '../types/discovery.js';
import type {
  InputValidationResult,
  SchemaValidationReport,
  ToolSchemaValidationResult,
  ValidationIssue,
} from '../types/validation.js';
import {
  validateJsonSchemaDefinition,
  validateValueAgainstJsonSchema,
} from './json-schema-validator.js';

export interface SchemaValidatorOptions {
  checkDescriptions?: boolean;
  maxDepth?: number;
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

export class SchemaValidator {
  private readonly checkDescriptions: boolean;
  private readonly maxDepth: number;

  constructor(options: SchemaValidatorOptions = {}) {
    this.checkDescriptions = options.checkDescriptions ?? true;
    this.maxDepth = options.maxDepth ?? 16;
  }

  public validateDiscovery(discovery: DiscoveryResult): SchemaValidationReport {
    return this.validateTools(discovery.tools.items);
  }

  public validateTools(tools: readonly ToolInventoryItem[]): SchemaValidationReport {
    const toolResults: ToolSchemaValidationResult[] = [];
    const allIssues: ValidationIssue[] = [];
    const seenNames = new Set<string>();

    for (const tool of tools) {
      const issues: ValidationIssue[] = [];
      const toolName = tool.name || '<unnamed>';

      if (!tool.name || tool.name.trim().length === 0) {
        issues.push({
          code: 'TOOL_MISSING_NAME',
          severity: 'error',
          toolName,
          path: 'name',
          message: 'Tool is missing a non-empty "name".',
        });
      } else {
        if (seenNames.has(tool.name) || tool.isDuplicate) {
          issues.push({
            code: 'TOOL_DUPLICATE_NAME',
            severity: 'error',
            toolName,
            path: 'name',
            message: `Duplicate tool name "${tool.name}" detected.`,
            suggestion: 'Ensure every MCP tool exposes a unique name.',
          });
        }
        seenNames.add(tool.name);

        if (!/^[a-zA-Z0-9._-]+$/.test(tool.name)) {
          issues.push({
            code: 'TOOL_UNUSUAL_NAME',
            severity: 'info',
            toolName,
            path: 'name',
            message: `Tool name "${tool.name}" contains characters outside [a-zA-Z0-9._-].`,
            suggestion: 'Use simple alphanumeric, underscore, dot, or hyphen names for maximum client compatibility.',
          });
        }
      }

      const hasDescription =
        typeof tool.description === 'string' && tool.description.trim().length > 0;
      if (!hasDescription && this.checkDescriptions) {
        issues.push({
          code: 'TOOL_MISSING_DESCRIPTION',
          severity: 'warning',
          toolName,
          path: 'description',
          message: `Tool "${toolName}" is missing a description.`,
          suggestion: 'Provide a concise, accurate description of what the tool does and its side effects.',
        });
      }

      const hasInputSchema = isRecord(tool.inputSchema) && Object.keys(tool.inputSchema).length > 0;
      if (!hasInputSchema) {
        issues.push({
          code: 'TOOL_MISSING_INPUT_SCHEMA',
          severity: 'error',
          toolName,
          path: 'inputSchema',
          message: `Tool "${toolName}" has an empty or missing inputSchema.`,
          suggestion: 'Provide at least { "type": "object", "properties": {} }.',
        });
      } else {
        issues.push(
          ...validateJsonSchemaDefinition(tool.inputSchema, {
            toolName,
            requireRootObject: true,
            checkDescriptions: this.checkDescriptions,
            maxDepth: this.maxDepth,
          }),
        );
      }

      if (tool.outputSchema !== undefined) {
        const outputIssues = validateJsonSchemaDefinition(tool.outputSchema, {
          toolName,
          requireRootObject: true,
          checkDescriptions: false,
          maxDepth: this.maxDepth,
        }).map((issue) => ({
          ...issue,
          path: issue.path.replace(/^inputSchema/, 'outputSchema'),
        }));
        issues.push(...outputIssues);
      }

      const properties = isRecord(tool.inputSchema.properties)
        ? Object.keys(tool.inputSchema.properties)
        : [];
      const required = Array.isArray(tool.inputSchema.required) ? tool.inputSchema.required : [];
      const hasErrors = issues.some((issue) => issue.severity === 'error');

      toolResults.push({
        toolName,
        valid: !hasErrors,
        hasDescription,
        hasInputSchema,
        propertyCount: properties.length,
        requiredCount: required.length,
        issues,
      });

      allIssues.push(...issues);
    }

    const errorCount = allIssues.filter((i) => i.severity === 'error').length;
    const warningCount = allIssues.filter((i) => i.severity === 'warning').length;
    const infoCount = allIssues.filter((i) => i.severity === 'info').length;
    const validTools = toolResults.filter((t) => t.valid).length;

    return {
      validatedAt: new Date().toISOString(),
      valid: errorCount === 0,
      summary: {
        totalTools: toolResults.length,
        validTools,
        invalidTools: toolResults.length - validTools,
        errorCount,
        warningCount,
        infoCount,
      },
      tools: toolResults,
      issues: allIssues,
    };
  }

  public validateToolInput(
    tool: Pick<ToolInventoryItem, 'name' | 'inputSchema'>,
    input: unknown,
  ): InputValidationResult {
    const issues = validateValueAgainstJsonSchema(input, tool.inputSchema, {
      toolName: tool.name,
      rootPath: 'input',
    });

    return {
      toolName: tool.name,
      valid: issues.filter((i) => i.severity === 'error').length === 0,
      issues,
    };
  }

  public validateToolOutput(
    tool: Pick<ToolInventoryItem, 'name' | 'outputSchema'>,
    structuredContent: unknown,
  ): InputValidationResult {
    if (!tool.outputSchema) {
      return {
        toolName: tool.name,
        valid: true,
        issues: [],
      };
    }

    const issues = validateValueAgainstJsonSchema(structuredContent, tool.outputSchema, {
      toolName: tool.name,
      rootPath: 'structuredContent',
    });

    return {
      toolName: tool.name,
      valid: issues.filter((i) => i.severity === 'error').length === 0,
      issues,
    };
  }
}
