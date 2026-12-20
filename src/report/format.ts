import type { RuleDefinition, ScanResult } from '../core/types.js';

export function formatTerminal(result: ScanResult): string {
  const lines: string[] = [];
  const verdict = result.ok ? 'PASS' : 'FAIL';

  lines.push(`rsc-guard — ${result.stats.filesScanned} file(s) scanned in ${result.stats.durationMs}ms | Status: ${verdict}`);
  lines.push(
    `Found ${result.stats.errorCount} error(s), ${result.stats.warningCount} warning(s)` +
      (result.stats.suppressedCount > 0 ? ` (${result.stats.suppressedCount} suppressed)` : '') +
      ` | ${result.stats.clientModules} client, ${result.stats.serverActionModules} action, ${result.stats.routeHandlers} route module(s)`,
  );

  if (result.findings.length === 0) {
    lines.push('');
    lines.push('No RSC or Server Action security findings detected.');
    return lines.join('\n');
  }

  lines.push('');
  for (const f of result.findings) {
    const badge = f.severity === 'error' ? 'ERROR' : 'WARN ';
    lines.push(`[${badge}] ${f.ruleId} — ${f.location.file}:${f.location.line}:${f.location.column}`);
    lines.push(`  ${f.message}`);
    if (f.chain && f.chain.length > 0) {
      lines.push(`  Chain: ${f.chain.join(' → ')}`);
    }
    if (f.fix) {
      lines.push(`  Fix: ${f.fix}`);
    }
  }

  return lines.join('\n');
}

export function formatJson(result: ScanResult): string {
  return JSON.stringify({ schemaVersion: 1, result }, null, 2);
}

export function formatMarkdown(result: ScanResult): string {
  const lines: string[] = [];
  const verdict = result.ok ? 'PASS' : 'FAIL';
  lines.push(`## rsc-guard: ${verdict}`);
  lines.push('');
  lines.push(`| Metric | Value |`);
  lines.push(`| --- | --- |`);
  lines.push(`| Files scanned | ${result.stats.filesScanned} |`);
  lines.push(`| Errors | ${result.stats.errorCount} |`);
  lines.push(`| Warnings | ${result.stats.warningCount} |`);
  lines.push(`| Suppressed | ${result.stats.suppressedCount} |`);

  if (result.findings.length === 0) {
    lines.push('');
    lines.push('No security findings detected.');
    return lines.join('\n');
  }

  lines.push('');
  lines.push('| Severity | Rule | Location | Message |');
  lines.push('| --- | --- | --- | --- |');
  for (const f of result.findings) {
    const loc = `\`${f.location.file}:${f.location.line}\``;
    const msg = f.message.replace(/\\/g, '\\\\').replace(/\|/g, '\\|');
    lines.push(`| \`${f.severity}\` | \`${f.ruleId}\` | ${loc} | ${msg} |`);
  }

  return lines.join('\n');
}

export function formatRulesList(rules: readonly RuleDefinition[]): string {
  const lines: string[] = ['rsc-guard rules:', ''];
  for (const r of rules) {
    lines.push(`  ${r.id} [${r.defaultSeverity}]`);
    lines.push(`    ${r.title}`);
    lines.push(`    ${r.description}`);
  }
  return lines.join('\n');
}
