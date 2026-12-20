import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import ts from 'typescript';
import { DEFAULT_CONFIG, type GuardConfig, type RuleId, type RuleLevel } from './types.js';

export function loadConfig(rootDir: string, explicitPath?: string, overrides?: Partial<GuardConfig>): GuardConfig {
  const configPath = explicitPath
    ? path.resolve(rootDir, explicitPath)
    : path.join(rootDir, 'rsc-guard.config.json');

  let parsed: Partial<GuardConfig> = {};
  if (existsSync(configPath)) {
    const raw = readFileSync(configPath, 'utf8');
    parsed = JSON.parse(raw) as Partial<GuardConfig>;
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
    .replace(/\*\*/g, '___DOUBLE_STAR___')
    .replace(/\*/g, '[^/]*')
    .replace(/___DOUBLE_STAR___\//g, '(?:.*/)?')
    .replace(/\/___DOUBLE_STAR___/g, '(?:/.*)?')
    .replace(/___DOUBLE_STAR___/g, '.*');
  const re = new RegExp(`^${escaped}$`);
  return re.test(relPosix) || relPosix.startsWith(`${normPattern.replace(/\/+$/, '')}/`);
}
