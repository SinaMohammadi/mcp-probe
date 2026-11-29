import type { ProbeReport } from '../types/report.js';
import { redactDeep } from '../utils/redact.js';

/**
 * Produces a deep-sanitized copy of a ProbeReport so secrets in tool responses,
 * server instructions, tool schemas, resources, prompts, errors, or CLI args
 * are never emitted into terminal, JSON, Markdown, HTML, or SARIF reports.
 */
export const sanitizeReport = (report: ProbeReport): ProbeReport => redactDeep(report);
