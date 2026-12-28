import type { FailOnThreshold, OutputFormat } from '../core/types.js';

export type ParsedCommand =
  | { kind: 'help' }
  | { kind: 'version' }
  | { kind: 'rules' }
  | {
      kind: 'scan';
      targetDir: string;
      format: OutputFormat;
      failOn: FailOnThreshold;
      configPath?: string;
      includeTests: boolean;
      requireFiles: boolean;
    };

const VALID_FORMATS = new Set<OutputFormat>(['terminal', 'json', 'sarif', 'markdown']);
const VALID_FAIL_ON = new Set<FailOnThreshold>(['error', 'warning', 'none']);

export function parseArgs(argv: readonly string[], cwd: string): ParsedCommand {
  if (argv.length === 0) return { kind: 'help' };
  const first = argv[0]!;
  if (first === '--help' || first === '-h' || first === 'help') return { kind: 'help' };
  if (first === '--version' || first === '-v' || first === 'version') return { kind: 'version' };
  if (first === 'rules') return { kind: 'rules' };
  if (first !== 'scan') {
    throw new Error(`Unknown command "${first}". Expected "scan", "rules", "--help", or "--version".`);
  }

  let targetDir = cwd;
  let sawTarget = false;
  let format: OutputFormat = 'terminal';
  let failOn: FailOnThreshold = 'error';
  let configPath: string | undefined;
  let includeTests = false;
  let requireFiles = false;

  for (let i = 1; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === '--help' || arg === '-h') return { kind: 'help' };
    if (arg === '--require-files') {
      requireFiles = true;
      continue;
    }
    if (arg === '--include-tests') {
      includeTests = true;
      continue;
    }
    if (arg === '--format' || arg === '-f') {
      const val = requireValue(argv, ++i, arg) as OutputFormat;
      if (!VALID_FORMATS.has(val)) {
        throw new Error(`Invalid --format "${val}". Expected terminal, json, sarif, or markdown.`);
      }
      format = val;
      continue;
    }
    if (arg.startsWith('--format=')) {
      const val = arg.slice('--format='.length) as OutputFormat;
      if (!VALID_FORMATS.has(val)) {
        throw new Error(`Invalid --format "${val}". Expected terminal, json, sarif, or markdown.`);
      }
      format = val;
      continue;
    }
    if (arg === '--fail-on') {
      const val = requireValue(argv, ++i, arg) as FailOnThreshold;
      if (!VALID_FAIL_ON.has(val)) {
        throw new Error(`Invalid --fail-on "${val}". Expected error, warning, or none.`);
      }
      failOn = val;
      continue;
    }
    if (arg.startsWith('--fail-on=')) {
      const val = arg.slice('--fail-on='.length) as FailOnThreshold;
      if (!VALID_FAIL_ON.has(val)) {
        throw new Error(`Invalid --fail-on "${val}". Expected error, warning, or none.`);
      }
      failOn = val;
      continue;
    }
    if (arg === '--config' || arg === '-c') {
      configPath = requireValue(argv, ++i, arg);
      continue;
    }
    if (arg.startsWith('--config=')) {
      configPath = arg.slice('--config='.length);
      continue;
    }
    if (arg.startsWith('-')) {
      throw new Error(`Unknown flag "${arg}".`);
    }
    if (!sawTarget) {
      targetDir = arg;
      sawTarget = true;
      continue;
    }
    throw new Error(`Unexpected extra argument "${arg}".`);
  }

  return { kind: 'scan', targetDir, format, failOn, configPath, includeTests, requireFiles };
}

function requireValue(argv: readonly string[], index: number, flag: string): string {
  const val = argv[index];
  if (val === undefined || val.startsWith('-')) {
    throw new Error(`Flag "${flag}" requires a value.`);
  }
  return val;
}

export function formatHelp(): string {
  return [
    'rsc-guard — Type-aware Next.js App Router, RSC & Server Actions security gate',
    '',
    'Usage:',
    '  rsc-guard scan [dir] [options]',
    '  rsc-guard rules',
    '  rsc-guard --version',
    '  rsc-guard --help',
    '',
    'Options:',
    '  --format, -f <fmt>      Output format: terminal | json | sarif | markdown (default: terminal)',
    '  --fail-on <level>       Exit 1 threshold: error | warning | none (default: error)',
    '  --config, -c <file>     Path to rsc-guard.config.json',
    '  --require-files         Exit 2 if no source files were scanned',
    '  --include-tests         Include test files in scan',
    '',
    'Exit codes: 0 pass, 1 findings at/above --fail-on, 2 usage/runtime error',
  ].join('\n');
}
