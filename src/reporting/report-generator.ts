import fs from 'node:fs/promises';
import path from 'node:path';
import type { ReportFormat } from '../types/config.js';
import type { ProbeReport } from '../types/report.js';
import { formatHtmlReport } from './html-reporter.js';
import { formatJsonReport } from './json-reporter.js';
import { formatMarkdownReport } from './markdown-reporter.js';
import { sanitizeReport } from './sanitize.js';
import { formatSarifReport } from './sarif-reporter.js';
import { formatTerminalReport } from './terminal-reporter.js';

export interface RenderReportOptions {
  format: ReportFormat;
  color?: boolean;
  prettyJson?: boolean;
}

export class ReportGenerator {
  public render(rawReport: ProbeReport, options: RenderReportOptions): string {
    const report = sanitizeReport(rawReport);
    switch (options.format) {
      case 'terminal':
        return formatTerminalReport(report, { color: options.color });
      case 'json':
        return formatJsonReport(report, options.prettyJson ?? true);
      case 'markdown':
        return formatMarkdownReport(report);
      case 'html':
        return formatHtmlReport(report);
      case 'sarif':
        return formatSarifReport(report);
    }
  }

  public async writeToFile(
    report: ProbeReport,
    outputPath: string,
    options: RenderReportOptions,
  ): Promise<string> {
    const resolved = path.resolve(outputPath);
    await fs.mkdir(path.dirname(resolved), { recursive: true });
    const content = this.render(report, {
      ...options,
      color: options.format === 'terminal' ? false : options.color,
    });
    await fs.writeFile(resolved, content, 'utf8');
    return resolved;
  }
}
