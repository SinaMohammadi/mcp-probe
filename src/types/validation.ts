export type ValidationSeverity = 'error' | 'warning' | 'info';

export interface ValidationIssue {
  code: string;
  severity: ValidationSeverity;
  toolName?: string;
  path: string;
  message: string;
  suggestion?: string;
}

export interface ToolSchemaValidationResult {
  toolName: string;
  valid: boolean;
  hasDescription: boolean;
  hasInputSchema: boolean;
  propertyCount: number;
  requiredCount: number;
  issues: ValidationIssue[];
}

export interface InputValidationResult {
  toolName: string;
  valid: boolean;
  issues: ValidationIssue[];
}

export interface SchemaValidationSummary {
  totalTools: number;
  validTools: number;
  invalidTools: number;
  errorCount: number;
  warningCount: number;
  infoCount: number;
}

export interface SchemaValidationReport {
  validatedAt: string;
  valid: boolean;
  summary: SchemaValidationSummary;
  tools: ToolSchemaValidationResult[];
  issues: ValidationIssue[];
}
