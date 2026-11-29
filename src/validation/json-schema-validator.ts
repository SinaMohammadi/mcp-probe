import type { ValidationIssue } from '../types/validation.js';

const VALID_JSON_SCHEMA_TYPES = new Set([
  'object',
  'array',
  'string',
  'number',
  'integer',
  'boolean',
  'null',
]);

const isPlainObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const joinPath = (base: string, segment: string): string =>
  base ? `${base}.${segment}` : segment;

export interface SchemaStructureOptions {
  toolName?: string;
  requireRootObject?: boolean;
  checkDescriptions?: boolean;
  maxDepth?: number;
}

/**
 * Validates the structure and quality of a JSON Schema definition (e.g. an MCP tool inputSchema).
 */
export const validateJsonSchemaDefinition = (
  schema: unknown,
  options: SchemaStructureOptions = {},
): ValidationIssue[] => {
  const issues: ValidationIssue[] = [];
  const toolName = options.toolName;
  const requireRootObject = options.requireRootObject ?? true;
  const checkDescriptions = options.checkDescriptions ?? true;
  const maxDepth = options.maxDepth ?? 16;

  const walk = (node: unknown, currentPath: string, depth: number): void => {
    if (depth > maxDepth) {
      issues.push({
        code: 'SCHEMA_MAX_DEPTH',
        severity: 'warning',
        toolName,
        path: currentPath,
        message: `Schema nesting depth exceeded ${maxDepth} levels.`,
        suggestion: 'Simplify deeply nested schemas to improve LLM tool-calling reliability.',
      });
      return;
    }

    if (!isPlainObject(node)) {
      issues.push({
        code: 'SCHEMA_NOT_OBJECT',
        severity: 'error',
        toolName,
        path: currentPath,
        message: 'Schema node must be a JSON object.',
      });
      return;
    }

    // Validate "type"
    const schemaType = node.type;
    if (schemaType !== undefined) {
      if (typeof schemaType === 'string') {
        if (!VALID_JSON_SCHEMA_TYPES.has(schemaType)) {
          issues.push({
            code: 'SCHEMA_INVALID_TYPE',
            severity: 'error',
            toolName,
            path: joinPath(currentPath, 'type'),
            message: `Invalid JSON Schema type "${schemaType}".`,
            suggestion: `Use one of: ${[...VALID_JSON_SCHEMA_TYPES].join(', ')}.`,
          });
        }
      } else if (Array.isArray(schemaType)) {
        if (schemaType.length === 0) {
          issues.push({
            code: 'SCHEMA_EMPTY_TYPE_ARRAY',
            severity: 'error',
            toolName,
            path: joinPath(currentPath, 'type'),
            message: 'JSON Schema "type" array must not be empty.',
          });
        }
        for (const item of schemaType) {
          if (typeof item !== 'string' || !VALID_JSON_SCHEMA_TYPES.has(item)) {
            issues.push({
              code: 'SCHEMA_INVALID_TYPE',
              severity: 'error',
              toolName,
              path: joinPath(currentPath, 'type'),
              message: `Invalid JSON Schema union type entry "${String(item)}".`,
            });
          }
        }
      } else {
        issues.push({
          code: 'SCHEMA_INVALID_TYPE_FIELD',
          severity: 'error',
          toolName,
          path: joinPath(currentPath, 'type'),
          message: 'JSON Schema "type" must be a string or array of valid type strings.',
        });
      }
    } else if (
      depth > 0 &&
      node.enum === undefined &&
      node.const === undefined &&
      node.anyOf === undefined &&
      node.oneOf === undefined &&
      node.allOf === undefined &&
      node.$ref === undefined
    ) {
      issues.push({
        code: 'SCHEMA_MISSING_TYPE',
        severity: 'warning',
        toolName,
        path: currentPath,
        message: 'Schema property does not declare "type", "enum", or a composition keyword.',
        suggestion: 'Explicitly specify a JSON Schema "type" so clients and models can supply valid arguments.',
      });
    }

    if (depth === 0 && requireRootObject && schemaType !== 'object') {
      issues.push({
        code: 'SCHEMA_ROOT_NOT_OBJECT',
        severity: 'error',
        toolName,
        path: joinPath(currentPath, 'type'),
        message: `MCP tool inputSchema root must declare type "object" (found ${JSON.stringify(schemaType)}).`,
        suggestion: 'Set inputSchema.type to "object" as required by the MCP specification.',
      });
    }

    // Validate enum
    if (node.enum !== undefined) {
      if (!Array.isArray(node.enum)) {
        issues.push({
          code: 'SCHEMA_INVALID_ENUM',
          severity: 'error',
          toolName,
          path: joinPath(currentPath, 'enum'),
          message: '"enum" must be an array.',
        });
      } else if (node.enum.length === 0) {
        issues.push({
          code: 'SCHEMA_EMPTY_ENUM',
          severity: 'error',
          toolName,
          path: joinPath(currentPath, 'enum'),
          message: '"enum" array must contain at least one value.',
        });
      } else {
        const serialized = new Set<string>();
        for (const enumVal of node.enum) {
          const key = JSON.stringify(enumVal);
          if (serialized.has(key)) {
            issues.push({
              code: 'SCHEMA_DUPLICATE_ENUM',
              severity: 'warning',
              toolName,
              path: joinPath(currentPath, 'enum'),
              message: `Duplicate value ${key} in "enum".`,
            });
          }
          serialized.add(key);
        }
      }
    }

    // Validate regex pattern if present
    if (node.pattern !== undefined) {
      if (typeof node.pattern !== 'string') {
        issues.push({
          code: 'SCHEMA_INVALID_PATTERN',
          severity: 'error',
          toolName,
          path: joinPath(currentPath, 'pattern'),
          message: '"pattern" must be a regex string.',
        });
      } else {
        try {
          new RegExp(node.pattern);
        } catch {
          issues.push({
            code: 'SCHEMA_INVALID_REGEX',
            severity: 'error',
            toolName,
            path: joinPath(currentPath, 'pattern'),
            message: `Invalid regular expression in "pattern": ${node.pattern}`,
          });
        }
      }
    }

    // Validate numeric/string bounds consistency
    if (typeof node.minimum === 'number' && typeof node.maximum === 'number' && node.minimum > node.maximum) {
      issues.push({
        code: 'SCHEMA_INVERTED_RANGE',
        severity: 'error',
        toolName,
        path: currentPath,
        message: `"minimum" (${node.minimum}) is greater than "maximum" (${node.maximum}).`,
      });
    }
    if (
      typeof node.minLength === 'number' &&
      typeof node.maxLength === 'number' &&
      node.minLength > node.maxLength
    ) {
      issues.push({
        code: 'SCHEMA_INVERTED_LENGTH',
        severity: 'error',
        toolName,
        path: currentPath,
        message: `"minLength" (${node.minLength}) is greater than "maxLength" (${node.maxLength}).`,
      });
    }
    if (
      typeof node.minItems === 'number' &&
      typeof node.maxItems === 'number' &&
      node.minItems > node.maxItems
    ) {
      issues.push({
        code: 'SCHEMA_INVERTED_ITEMS',
        severity: 'error',
        toolName,
        path: currentPath,
        message: `"minItems" (${node.minItems}) is greater than "maxItems" (${node.maxItems}).`,
      });
    }

    // Validate object properties & required
    const properties = node.properties;
    let propertyKeys = new Set<string>();
    if (properties !== undefined) {
      if (!isPlainObject(properties)) {
        issues.push({
          code: 'SCHEMA_INVALID_PROPERTIES',
          severity: 'error',
          toolName,
          path: joinPath(currentPath, 'properties'),
          message: '"properties" must be an object mapping property names to sub-schemas.',
        });
      } else {
        propertyKeys = new Set(Object.keys(properties));
        for (const [propName, propSchema] of Object.entries(properties)) {
          const propPath = joinPath(joinPath(currentPath, 'properties'), propName);
          if (isPlainObject(propSchema) && checkDescriptions) {
            if (
              typeof propSchema.description !== 'string' ||
              propSchema.description.trim().length === 0
            ) {
              issues.push({
                code: 'SCHEMA_MISSING_PROPERTY_DESCRIPTION',
                severity: 'warning',
                toolName,
                path: propPath,
                message: `Property "${propName}" is missing a description.`,
                suggestion: 'Add a clear description so MCP clients and models know how to populate this parameter.',
              });
            }
          }
          walk(propSchema, propPath, depth + 1);
        }
      }
    }

    if (node.required !== undefined) {
      if (!Array.isArray(node.required)) {
        issues.push({
          code: 'SCHEMA_INVALID_REQUIRED',
          severity: 'error',
          toolName,
          path: joinPath(currentPath, 'required'),
          message: '"required" must be an array of property name strings.',
        });
      } else {
        const seenRequired = new Set<string>();
        for (const reqKey of node.required) {
          if (typeof reqKey !== 'string' || reqKey.trim().length === 0) {
            issues.push({
              code: 'SCHEMA_INVALID_REQUIRED_ITEM',
              severity: 'error',
              toolName,
              path: joinPath(currentPath, 'required'),
              message: '"required" entries must be non-empty strings.',
            });
            continue;
          }
          if (seenRequired.has(reqKey)) {
            issues.push({
              code: 'SCHEMA_DUPLICATE_REQUIRED',
              severity: 'warning',
              toolName,
              path: joinPath(currentPath, 'required'),
              message: `Duplicate required property "${reqKey}".`,
            });
          }
          seenRequired.add(reqKey);

          if (properties !== undefined && isPlainObject(properties) && !propertyKeys.has(reqKey)) {
            issues.push({
              code: 'SCHEMA_REQUIRED_UNDEFINED_PROPERTY',
              severity: 'error',
              toolName,
              path: joinPath(currentPath, 'required'),
              message: `Required property "${reqKey}" is not defined in "properties".`,
              suggestion: `Define "${reqKey}" under "properties" or remove it from "required".`,
            });
          }
        }
      }
    }

    // Validate array items
    const isArrayType =
      schemaType === 'array' || (Array.isArray(schemaType) && schemaType.includes('array'));
    if (isArrayType && node.items === undefined) {
      issues.push({
        code: 'SCHEMA_ARRAY_MISSING_ITEMS',
        severity: 'warning',
        toolName,
        path: currentPath,
        message: 'Array schema does not declare "items".',
        suggestion: 'Specify an "items" schema to constrain array elements.',
      });
    }
    if (node.items !== undefined) {
      if (Array.isArray(node.items)) {
        node.items.forEach((itemSchema, index) => {
          walk(itemSchema, `${joinPath(currentPath, 'items')}[${index}]`, depth + 1);
        });
      } else {
        walk(node.items, joinPath(currentPath, 'items'), depth + 1);
      }
    }

    // Validate additionalProperties when it is a schema object
    if (isPlainObject(node.additionalProperties)) {
      walk(node.additionalProperties, joinPath(currentPath, 'additionalProperties'), depth + 1);
    }

    // Validate composition keywords
    for (const keyword of ['anyOf', 'oneOf', 'allOf'] as const) {
      const subschemas = node[keyword];
      if (subschemas !== undefined) {
        if (!Array.isArray(subschemas) || subschemas.length === 0) {
          issues.push({
            code: 'SCHEMA_INVALID_COMPOSITION',
            severity: 'error',
            toolName,
            path: joinPath(currentPath, keyword),
            message: `"${keyword}" must be a non-empty array of schemas.`,
          });
        } else {
          subschemas.forEach((sub, idx) => {
            walk(sub, `${joinPath(currentPath, keyword)}[${idx}]`, depth + 1);
          });
        }
      }
    }
  };

  walk(schema, 'inputSchema', 0);
  return issues;
};

const matchesSingleType = (value: unknown, expectedType: string): boolean => {
  switch (expectedType) {
    case 'object':
      return isPlainObject(value);
    case 'array':
      return Array.isArray(value);
    case 'string':
      return typeof value === 'string';
    case 'number':
      return typeof value === 'number' && Number.isFinite(value);
    case 'integer':
      return typeof value === 'number' && Number.isInteger(value);
    case 'boolean':
      return typeof value === 'boolean';
    case 'null':
      return value === null;
    default:
      return true;
  }
};

const deepEqual = (a: unknown, b: unknown): boolean => {
  if (Object.is(a, b)) return true;
  if (typeof a !== typeof b || a === null || b === null) return false;
  if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length) return false;
    return a.every((item, idx) => deepEqual(item, b[idx]));
  }
  if (isPlainObject(a) && isPlainObject(b)) {
    const keysA = Object.keys(a);
    const keysB = Object.keys(b);
    if (keysA.length !== keysB.length) return false;
    return keysA.every((key) => key in b && deepEqual(a[key], b[key]));
  }
  return false;
};

/**
 * Validates runtime data (such as a tool input payload) against a JSON Schema.
 */
export const validateValueAgainstJsonSchema = (
  value: unknown,
  schema: Record<string, unknown>,
  options: { toolName?: string; rootPath?: string } = {},
): ValidationIssue[] => {
  const issues: ValidationIssue[] = [];
  const toolName = options.toolName;
  const rootPath = options.rootPath ?? '$';

  const check = (data: unknown, node: unknown, currentPath: string): void => {
    if (!isPlainObject(node)) return;

    // Type check
    if (node.type !== undefined) {
      const allowedTypes = Array.isArray(node.type)
        ? node.type.filter((t): t is string => typeof t === 'string')
        : typeof node.type === 'string'
          ? [node.type]
          : [];

      if (allowedTypes.length > 0 && !allowedTypes.some((t) => matchesSingleType(data, t))) {
        issues.push({
          code: 'INPUT_TYPE_MISMATCH',
          severity: 'error',
          toolName,
          path: currentPath,
          message: `Expected type ${allowedTypes.join(' | ')}, received ${data === null ? 'null' : Array.isArray(data) ? 'array' : typeof data}.`,
        });
        return;
      }
    }

    // Enum check
    if (Array.isArray(node.enum)) {
      const matched = node.enum.some((candidate) => deepEqual(candidate, data));
      if (!matched) {
        issues.push({
          code: 'INPUT_ENUM_MISMATCH',
          severity: 'error',
          toolName,
          path: currentPath,
          message: `Value ${JSON.stringify(data)} is not one of allowed enum values: ${JSON.stringify(node.enum)}.`,
        });
      }
    }

    // Const check
    if ('const' in node && !deepEqual(node.const, data)) {
      issues.push({
        code: 'INPUT_CONST_MISMATCH',
        severity: 'error',
        toolName,
        path: currentPath,
        message: `Value must equal ${JSON.stringify(node.const)}.`,
      });
    }

    // String constraints
    if (typeof data === 'string') {
      if (typeof node.minLength === 'number' && data.length < node.minLength) {
        issues.push({
          code: 'INPUT_MIN_LENGTH',
          severity: 'error',
          toolName,
          path: currentPath,
          message: `String length ${data.length} is less than minLength ${node.minLength}.`,
        });
      }
      if (typeof node.maxLength === 'number' && data.length > node.maxLength) {
        issues.push({
          code: 'INPUT_MAX_LENGTH',
          severity: 'error',
          toolName,
          path: currentPath,
          message: `String length ${data.length} exceeds maxLength ${node.maxLength}.`,
        });
      }
      if (typeof node.pattern === 'string') {
        try {
          const regex = new RegExp(node.pattern);
          if (!regex.test(data)) {
            issues.push({
              code: 'INPUT_PATTERN_MISMATCH',
              severity: 'error',
              toolName,
              path: currentPath,
              message: `String does not match required pattern /${node.pattern}/.`,
            });
          }
        } catch {
          // Invalid schema regex is reported by schema definition validator
        }
      }
    }

    // Numeric constraints
    if (typeof data === 'number') {
      if (typeof node.minimum === 'number' && data < node.minimum) {
        issues.push({
          code: 'INPUT_MINIMUM',
          severity: 'error',
          toolName,
          path: currentPath,
          message: `Number ${data} is less than minimum ${node.minimum}.`,
        });
      }
      if (typeof node.maximum === 'number' && data > node.maximum) {
        issues.push({
          code: 'INPUT_MAXIMUM',
          severity: 'error',
          toolName,
          path: currentPath,
          message: `Number ${data} exceeds maximum ${node.maximum}.`,
        });
      }
      if (typeof node.exclusiveMinimum === 'number' && data <= node.exclusiveMinimum) {
        issues.push({
          code: 'INPUT_EXCLUSIVE_MINIMUM',
          severity: 'error',
          toolName,
          path: currentPath,
          message: `Number ${data} must be strictly greater than ${node.exclusiveMinimum}.`,
        });
      }
      if (typeof node.exclusiveMaximum === 'number' && data >= node.exclusiveMaximum) {
        issues.push({
          code: 'INPUT_EXCLUSIVE_MAXIMUM',
          severity: 'error',
          toolName,
          path: currentPath,
          message: `Number ${data} must be strictly less than ${node.exclusiveMaximum}.`,
        });
      }
    }

    // Array constraints
    if (Array.isArray(data)) {
      if (typeof node.minItems === 'number' && data.length < node.minItems) {
        issues.push({
          code: 'INPUT_MIN_ITEMS',
          severity: 'error',
          toolName,
          path: currentPath,
          message: `Array length ${data.length} is less than minItems ${node.minItems}.`,
        });
      }
      if (typeof node.maxItems === 'number' && data.length > node.maxItems) {
        issues.push({
          code: 'INPUT_MAX_ITEMS',
          severity: 'error',
          toolName,
          path: currentPath,
          message: `Array length ${data.length} exceeds maxItems ${node.maxItems}.`,
        });
      }
      if (node.items !== undefined) {
        if (Array.isArray(node.items)) {
          node.items.forEach((itemSchema, index) => {
            if (index < data.length) {
              check(data[index], itemSchema, `${currentPath}[${index}]`);
            }
          });
        } else {
          data.forEach((item, index) => {
            check(item, node.items, `${currentPath}[${index}]`);
          });
        }
      }
    }

    // Object constraints
    if (isPlainObject(data)) {
      const properties = isPlainObject(node.properties) ? node.properties : {};
      if (Array.isArray(node.required)) {
        for (const reqKey of node.required) {
          if (typeof reqKey === 'string' && !(reqKey in data)) {
            issues.push({
              code: 'INPUT_MISSING_REQUIRED',
              severity: 'error',
              toolName,
              path: joinPath(currentPath, reqKey),
              message: `Missing required property "${reqKey}".`,
            });
          }
        }
      }

      for (const [key, propValue] of Object.entries(data)) {
        const propPath = joinPath(currentPath, key);
        if (key in properties) {
          check(propValue, properties[key], propPath);
        } else if (node.additionalProperties === false) {
          issues.push({
            code: 'INPUT_ADDITIONAL_PROPERTY',
            severity: 'error',
            toolName,
            path: propPath,
            message: `Unexpected property "${key}" is not allowed when additionalProperties is false.`,
          });
        } else if (isPlainObject(node.additionalProperties)) {
          check(propValue, node.additionalProperties, propPath);
        }
      }
    }

    // Composition checks
    if (Array.isArray(node.allOf)) {
      for (const sub of node.allOf) {
        check(data, sub, currentPath);
      }
    }
    if (Array.isArray(node.anyOf) && node.anyOf.length > 0) {
      const anyMatched = node.anyOf.some((sub) => {
        if (!isPlainObject(sub)) return false;
        return validateValueAgainstJsonSchema(data, sub, { toolName, rootPath: currentPath }).length === 0;
      });
      if (!anyMatched) {
        issues.push({
          code: 'INPUT_ANYOF_MISMATCH',
          severity: 'error',
          toolName,
          path: currentPath,
          message: 'Value did not match any schema in "anyOf".',
        });
      }
    }
    if (Array.isArray(node.oneOf) && node.oneOf.length > 0) {
      const matchCount = node.oneOf.filter((sub) => {
        if (!isPlainObject(sub)) return false;
        return validateValueAgainstJsonSchema(data, sub, { toolName, rootPath: currentPath }).length === 0;
      }).length;
      if (matchCount !== 1) {
        issues.push({
          code: 'INPUT_ONEOF_MISMATCH',
          severity: 'error',
          toolName,
          path: currentPath,
          message: `Value must match exactly one schema in "oneOf" (matched ${matchCount}).`,
        });
      }
    }
  };

  check(value, schema, rootPath);
  return issues;
};
