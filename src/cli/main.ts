#!/usr/bin/env node
import { readFileSync, realpathSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { RULE_DEFINITIONS } from '../core/types.js';
import { formatJson, formatMarkdown, formatRulesList, formatTerminal } from '../report/format.js';
import { formatSarif } from '../report/sarif.js';
import { scanProject } from '../rules/index.js';
import { formatHelp, parseArgs } from './args.js';

function getVersion(): string {
  const pkgPath = path.resolve(fileURLToPath(new URL('../../package.json', import.meta.url)));
  const pkg = JSON.parse(readFileSync(pkgPath, 'utf8')) as { version?: string };
  return pkg.version ?? '0.0.0';
}

function main(): number {
  const cwd = realpathSync(process.cwd());
  let cmd;
  try {
    cmd = parseArgs(process.argv.slice(2), cwd);
  } catch (err) {
    process.stderr.write(`Error: ${(err as Error).message}\n\n${formatHelp()}\n`);
    return 2;
  }

  if (cmd.kind === 'help') {
    process.stdout.write(`${formatHelp()}\n`);
    return 0;
  }
  if (cmd.kind === 'version') {
    process.stdout.write(`${getVersion()}\n`);
    return 0;
  }
  if (cmd.kind === 'rules') {
    process.stdout.write(`${formatRulesList(RULE_DEFINITIONS)}\n`);
    return 0;
  }

  try {
    const targetDir = path.resolve(cwd, cmd.targetDir);
    const result = scanProject(targetDir, {
      configPath: cmd.configPath,
      failOn: cmd.failOn,
      configOverrides: cmd.includeTests ? { includeTests: true } : undefined,
    });

    if (cmd.requireFiles && result.stats.filesScanned === 0) {
      throw new Error(
        'No source files were scanned. Check the target directory and exclusion rules.',
      );
    }

    const version = getVersion();
    const output =
      cmd.format === 'sarif'
        ? formatSarif(result, version)
        : cmd.format === 'json'
          ? formatJson(result)
          : cmd.format === 'markdown'
            ? formatMarkdown(result)
            : formatTerminal(result);
    process.stdout.write(`${output}\n`);
    return result.ok ? 0 : 1;
  } catch (err) {
    process.stderr.write(`Error: ${(err as Error).message}\n`);
    return 2;
  }
}

process.exitCode = main();
