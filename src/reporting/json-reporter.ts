import type { ProbeReport } from '../types/report.js';

export const formatJsonReport = (report: ProbeReport, pretty = true): string =>
  pretty ? JSON.stringify(report, null, 2) : JSON.stringify(report);
