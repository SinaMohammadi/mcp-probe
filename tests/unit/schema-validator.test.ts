import { describe, expect, it } from 'vitest';
import {
  SchemaValidator,
  validateJsonSchemaDefinition,
  validateValueAgainstJsonSchema,
} from '../../src/validation/index.js';
import type { ToolInventoryItem } from '../../src/types/discovery.js';

describe('SchemaValidator & JSON Schema validation engine', () => {
  it('passes valid tool schemas with complete descriptions', () => {
    const validator = new SchemaValidator();
    const tools: ToolInventoryItem[] = [
      {
        name: 'get_weather',
        description: 'Gets weather by city',
        inputSchema: {
          type: 'object',
          properties: {
            city: { type: 'string', description: 'City name', minLength: 1 },
            unit: { type: 'string', description: 'Temp unit', enum: ['celsius', 'fahrenheit'] },
          },
          required: ['city'],
          additionalProperties: false,
        },
        raw: {
          name: 'get_weather',
          description: 'Gets weather by city',
          inputSchema: { type: 'object' },
        },
        issues: [],
        isDuplicate: false,
      },
    ];

    const report = validator.validateTools(tools);
    expect(report.valid).toBe(true);
    expect(report.summary.errorCount).toBe(0);
    expect(report.summary.warningCount).toBe(0);
  });

  it('detects invalid root type, inverted ranges, undefined required fields, and duplicates', () => {
    const issues = validateJsonSchemaDefinition({
      type: 'string',
      minimum: 20,
      maximum: 5,
      properties: {
        items: { type: 'array' },
      },
      required: ['ghost_field'],
    });

    const codes = issues.map((i) => i.code);
    expect(codes).toContain('SCHEMA_ROOT_NOT_OBJECT');
    expect(codes).toContain('SCHEMA_INVERTED_RANGE');
    expect(codes).toContain('SCHEMA_ARRAY_MISSING_ITEMS');
    expect(codes).toContain('SCHEMA_REQUIRED_UNDEFINED_PROPERTY');
  });

  it('validates runtime tool inputs against nested objects, arrays, enums, and constraints', () => {
    const schema: Record<string, unknown> = {
      type: 'object',
      properties: {
        city: { type: 'string', minLength: 2 },
        unit: { type: 'string', enum: ['celsius', 'fahrenheit'] },
        tags: { type: 'array', items: { type: 'string' }, minItems: 1 },
        meta: {
          type: 'object',
          properties: { limit: { type: 'integer', minimum: 1, maximum: 10 } },
          required: ['limit'],
        },
      },
      required: ['city'],
      additionalProperties: false,
    };

    const validIssues = validateValueAgainstJsonSchema(
      { city: 'London', unit: 'celsius', tags: ['uk'], meta: { limit: 5 } },
      schema,
    );
    expect(validIssues).toHaveLength(0);

    const invalidIssues = validateValueAgainstJsonSchema(
      { city: 'A', unit: 'kelvin', tags: [], meta: { limit: 99 }, extra: true },
      schema,
    );
    const codes = invalidIssues.map((i) => i.code);
    expect(codes).toContain('INPUT_MIN_LENGTH');
    expect(codes).toContain('INPUT_ENUM_MISMATCH');
    expect(codes).toContain('INPUT_MIN_ITEMS');
    expect(codes).toContain('INPUT_MAXIMUM');
    expect(codes).toContain('INPUT_ADDITIONAL_PROPERTY');
  });
});
