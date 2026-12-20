import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import ts from 'typescript';
import { DEFAULT_CONFIG, RULE_DEFINITIONS, type GuardConfig, type RuleId, type RuleLevel } from './types.js';

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function parseConfig(raw: string, configPath: string): Partial<GuardConfig> {
  const config: unknown = JSON.parse(raw);
  if (!isRecord(config)) throw new Error(`Expected an object in ${configPath}.`);

  for (const [key, value] of Object.entries(config)) {
    if (key === '$schema') continue;
    if (!Object.hasOwn(DEFAULT_CONFIG, key)) {
      throw new Error(`Unknown setting "${key}" in ${configPath}.`);
    }
    if (key === 'rules') {
      if (!isRecord(value)) throw new Error(`Expected rules to be an object in ${configPath}.`);
      for (const [id, level] of Object.entries(value)) {
        if (!RULE_DEFINITIONS.some((rule) => rule.id === id)) {
          throw new Error(`Unknown rule "${id}" in ${configPath}.`);
        }
        if (level !== 'off' && level !== 'warning' && level !== 'error') {
          throw new Error(`Invalid level for "${id}" in ${configPath}. Use off, warning or error.`);
        }
      }
    } else if (key === 'includeTests') {
      if (typeof value !== 'boolean') throw new Error(`Expected includeTests to be boolean in ${configPath}.`);
    } else if (!Array.isArray(value) || !value.every((item) => typeof item === 'string')) {
      throw new Error(`Expected "${key}" to be an array of strings in ${configPath}.`);
    }
  }
  return config;
}

export function loadConfig(rootDir: string, explicitPath?: string, overrides?: Partial<GuardConfig>): GuardConfig {
  const configPath = explicitPath
    ? path.resolve(rootDir, explicitPath)
    : path.join(rootDir, 'rsc-guard.config.json');

  let parsed: Partial<GuardConfig> = {};
  if (existsSync(configPath)) {
    const raw = readFileSync(configPath, 'utf8');
    parsed = parseConfig(raw, configPath);
  } else if (explicitPath) {
    throw new Error(`Config file not found: ${configPath}`);
  }

  return {
    exclude: [...(parsed.exclude ?? DEFAULT_CONFIG.exclude), ...(overrides?.exclude ?? [])],
    includeTests: overrides?.includeTests ?? parsed.includeTests ?? DEFAULT_CONFIG.includeTests,
    authFunctions: [...(parsed.authFunctions ?? []), ...(overrides?.authFunctions ?? [])],
    validationFunctions: [...(parsed.validationFunctions ?? []), ...(overrides?.validationFunctions ?? [])],
    sensitiveFields: [...(parsed.sensitiveFields ?? []), ...(overrides?.sensitiveFields ?? [])],
    ignoredSensitiveFields: [
      ...(parsed.ignoredSensitiveFields ?? []),
      ...(overrides?.ignoredSensitiveFields ?? []),
    ],
    rules: { ...(parsed.rules ?? {}), ...(overrides?.rules ?? {}) },
  };
}

export function effectiveRuleLevel(config: GuardConfig, ruleId: RuleId, defaultLevel: 'error' | 'warning'): RuleLevel {
  return config.rules[ruleId] ?? defaultLevel;
}

const SUPPRESS_RE =
  /(?:\/\/|\/\*)\s*rsc-guard-ignore(-next-line)?\s+([a-z0-9/_*-]+(?:\s*,\s*[a-z0-9/_*-]+)*)(?:\s*:\s*.*)?(?:\*\/)?/i;

/**
 * Checks whether a finding at 1-based `line` for `ruleId` is suppressed via
 * `// rsc-guard-ignore <rule-id>[: reason]`, `// rsc-guard-ignore-next-line <rule-id>[: reason]`,
 * or JSX `{/* rsc-guard-ignore ... *\/}`.
 */
export function isSuppressed(sf: ts.SourceFile, line1Based: number, ruleId: RuleId): boolean {
  const lines = sf.getText().split(/\r?\n/);
  const sameLine = lines[line1Based - 1];
  const prevLine = lines[line1Based - 2];

  if (sameLine && matchesSuppression(sameLine, ruleId, false)) {
    return true;
  }
  if (prevLine && matchesSuppression(prevLine, ruleId, true)) {
    return true;
  }
  return false;
}

function matchesSuppression(lineText: string, ruleId: RuleId, isPreviousLine: boolean): boolean {
  const match = SUPPRESS_RE.exec(lineText);
  if (!match) return false;
  const isNextLine = Boolean(match[1]);
  if (isPreviousLine && !isNextLine) return false;
  if (!isPreviousLine && isNextLine) return false;
  const rawIds = match[2];
  if (!rawIds) return false;
  const ids = rawIds.split(',').map((s) => s.trim().toLowerCase());
  const target = ruleId.toLowerCase();
  return ids.some((id) => id === '*' || id === 'all' || id === target);
}

export function matchesGlob(relPosix: string, pattern: string): boolean {
  const normPattern = pattern.replace(/\\/g, '/').replace(/^\.\//, '');
  if (!normPattern) return false;
  const escaped = normPattern
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\?/g, '[^/]')
    .replace(/\*\*/g, '___DOUBLE_STAR___')
    .replace(/\*/g, '[^/]*')
    .replace(/___DOUBLE_STAR___\//g, '(?:.*/)?')
    .replace(/\/___DOUBLE_STAR___/g, '(?:/.*)?')
    .replace(/___DOUBLE_STAR___/g, '.*');
  const re = new RegExp(`^${escaped}$`);
  return re.test(relPosix) || relPosix.startsWith(`${normPattern.replace(/\/+$/, '')}/`);
}
