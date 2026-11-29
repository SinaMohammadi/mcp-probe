import type { ProbeReport } from '../types/report.js';
import { sanitizeReport } from './sanitize.js';

export const formatJsonReport = (report: ProbeReport, pretty = true): string => {
  const sanitized = sanitizeReport(report);
  return pretty ? JSON.stringify(sanitized, null, 2) : JSON.stringify(sanitized);
};
