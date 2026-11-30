import type { SecurityRule } from '../../types/security.js';
import { CONFIG_SECURITY_RULES } from './config-rules.js';
import { DATA_SECURITY_RULES } from './data-rules.js';
import { EXECUTION_SECURITY_RULES } from './execution-rules.js';
import { RELIABILITY_AND_BUG_RULES } from './reliability-rules.js';
import { TOOL_SECURITY_RULES } from './tool-rules.js';
import { TRANSPORT_SECURITY_RULES } from './transport-rules.js';

export * from './config-rules.js';
export * from './tool-rules.js';
export * from './transport-rules.js';
export * from './execution-rules.js';
export * from './data-rules.js';
export * from './reliability-rules.js';

export const BUILTIN_SECURITY_RULES: readonly SecurityRule[] = [
  ...CONFIG_SECURITY_RULES,
  ...TOOL_SECURITY_RULES,
  ...TRANSPORT_SECURITY_RULES,
  ...EXECUTION_SECURITY_RULES,
  ...DATA_SECURITY_RULES,
  ...RELIABILITY_AND_BUG_RULES,
];
