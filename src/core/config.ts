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
  /^(?:\/\/|\/\*)\s*rsc-guard-ignore(-next-line)?\s+([a-z0-9/_*-]+(?:\s*,\s*[a-z0-9/_*-]+)*)/i;

const suppressionCache = new WeakMap<ts.SourceFile, Map<number, Set<string>>>();

function collectSuppressions(sf: ts.SourceFile): Map<number, Set<string>> {
  const lines = new Map<number, Set<string>>();
  if (!/rsc-guard-ignore/i.test(sf.text)) return lines;

  const record = (start: number, end: number): void => {
    const match = SUPPRESS_RE.exec(sf.text.slice(start, end).replace(/\*\/$/, ''));
    if (!match?.[2]) return;
    const line = sf.getLineAndCharacterOfPosition(start).line + (match[1] ? 2 : 1);
    const ids = lines.get(line) ?? new Set<string>();
    for (const id of match[2].split(',')) ids.add(id.trim().toLowerCase());
    lines.set(line, ids);
  };

  // Only inspect trivia between parsed tokens. Looking for comment markers in
  // raw lines also matches strings, templates and JSX text.
  const visit = (node: ts.Node): void => {
    if (ts.isToken(node)) {
      if (ts.isJsxText(node)) return;
      ts.forEachLeadingCommentRange(sf.text, node.getFullStart(), record);
      ts.forEachTrailingCommentRange(sf.text, node.getFullStart(), record);
      return;
    }
    for (const child of node.getChildren(sf)) visit(child);
  };
  visit(sf);
  return lines;
}

export function isSuppressed(sf: ts.SourceFile, line1Based: number, ruleId: RuleId): boolean {
  let lines = suppressionCache.get(sf);
  if (!lines) {
    lines = collectSuppressions(sf);
    suppressionCache.set(sf, lines);
  }
  const ids = lines.get(line1Based);
  return !!ids && (ids.has('*') || ids.has('all') || ids.has(ruleId.toLowerCase()));
}

export function matchesGlob(relPosix: string, pattern: string): boolean {
  const normPattern = pattern.replace(/\\/g, '/').replace(/^\.\//, '').replace(/\/+$/, '');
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
  return re.test(relPosix) || relPosix.startsWith(`${normPattern}/`);
}
