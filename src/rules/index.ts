import { effectiveRuleLevel, isSuppressed, loadConfig } from '../core/config.js';
import { loadProjectContext } from '../core/graph.js';
import {
  RULE_DEFINITIONS,
  type FailOnThreshold,
  type Finding,
  type GuardConfig,
  type RuleId,
  type ScanResult,
} from '../core/types.js';
import { runActionAuthRules } from './action-auth.js';
import { runActionValidationRule } from './action-validation.js';
import { runClientBoundaryRule } from './client-boundary.js';
import { runPropOverSerializationRule } from './prop-over-serialization.js';
import { runPublicEnvRule } from './public-env.js';
import { runRouteAndConfigRules } from './route-and-config.js';

export interface ScanOptions {
  configPath?: string;
  configOverrides?: Partial<GuardConfig>;
  failOn?: FailOnThreshold;
}

export function scanProject(rootDir: string, options: ScanOptions = {}): ScanResult {
  const started = Date.now();
  const config = loadConfig(rootDir, options.configPath, options.configOverrides);
  const ctx = loadProjectContext(rootDir, config);

  const rawFindings: Finding[] = [
    ...runPropOverSerializationRule(ctx, config),
    ...runActionAuthRules(ctx, config),
    ...runActionValidationRule(ctx, config),
    ...runClientBoundaryRule(ctx),
    ...runPublicEnvRule(ctx),
    ...runRouteAndConfigRules(ctx, config),
  ];

  const defaultSeverity = new Map<RuleId, 'error' | 'warning'>(
    RULE_DEFINITIONS.map((r) => [r.id, r.defaultSeverity]),
  );

  let suppressedCount = 0;
  const seen = new Set<string>();
  const finalFindings: Finding[] = [];

  for (const f of rawFindings) {
    const level = effectiveRuleLevel(config, f.ruleId, defaultSeverity.get(f.ruleId) ?? f.severity);
    if (level === 'off') continue;

    const mod = ctx.modulesByRel.get(f.location.file);
    if (mod && isSuppressed(mod.sourceFile, f.location.line, f.ruleId)) {
      suppressedCount += 1;
      continue;
    }

    const dedupeKey = `${f.ruleId}\0${f.location.file}\0${f.location.line}\0${f.location.column}\0${f.message}`;
    if (seen.has(dedupeKey)) continue;
    seen.add(dedupeKey);

    finalFindings.push({ ...f, severity: level });
  }

  finalFindings.sort(
    (a, b) =>
      a.location.file.localeCompare(b.location.file) ||
      a.location.line - b.location.line ||
      a.location.column - b.location.column ||
      a.ruleId.localeCompare(b.ruleId),
  );

  const errorCount = finalFindings.filter((f) => f.severity === 'error').length;
  const warningCount = finalFindings.filter((f) => f.severity === 'warning').length;
  const failOn: FailOnThreshold = options.failOn ?? 'error';

  const ok =
    failOn === 'none'
      ? true
      : failOn === 'warning'
        ? errorCount === 0 && warningCount === 0
        : errorCount === 0;

  let clientModules = 0;
  let serverActionModules = 0;
  let routeHandlers = 0;
  for (const mod of ctx.modules.values()) {
    if (mod.hasUseClient) clientModules += 1;
    if (mod.hasUseServer || mod.inlineServerActions.length > 0) serverActionModules += 1;
    if (mod.isRouteHandler) routeHandlers += 1;
  }

  return {
    rootDir: ctx.rootDir,
    failOn,
    ok,
    findings: finalFindings,
    stats: {
      filesScanned: ctx.modules.size,
      clientModules,
      serverActionModules,
      routeHandlers,
      errorCount,
      warningCount,
      suppressedCount,
      durationMs: Date.now() - started,
    },
    rules: [...RULE_DEFINITIONS],
  };
}
