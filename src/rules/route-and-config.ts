import ts from 'typescript';
import {
  collectCalleeChain,
  makeFingerprint,
  makeLocation,
  type ProjectContext,
} from '../core/graph.js';
import type { Finding, GuardConfig } from '../core/types.js';
import { detectMutatingSink, hasAuthGuard } from './action-auth.js';

const MUTATING_HTTP_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const PUBLIC_ROUTE_RE =
  /(^|\/)api\/(auth|login|logout|signin|signout|signup|register|health|healthz|ready|ping|og|csp-report)(\/|$)/i;

const NEXT_CONFIG_RE = /(^|\/)next\.config\.(js|mjs|ts|cjs)$/;

export function runRouteAndConfigRules(ctx: ProjectContext, config: GuardConfig): Finding[] {
  const findings: Finding[] = [];

  for (const mod of ctx.modules.values()) {
    const sf = mod.sourceFile;

    // 1. `route/missing-auth` for App Router Route Handlers.
    if (mod.isRouteHandler && !PUBLIC_ROUTE_RE.test(mod.relPath)) {
      for (const stmt of sf.statements) {
        if (!hasExportModifier(stmt)) continue;

        if (ts.isFunctionDeclaration(stmt) && stmt.name && MUTATING_HTTP_METHODS.has(stmt.name.text)) {
          inspectRouteHandler(ctx, config, mod.relPath, sf, stmt.name.text, stmt, stmt.name, findings);
        } else if (ts.isVariableStatement(stmt)) {
          for (const decl of stmt.declarationList.declarations) {
            if (!ts.isIdentifier(decl.name) || !decl.initializer) continue;
            if (!MUTATING_HTTP_METHODS.has(decl.name.text)) continue;
            inspectRouteHandler(ctx, config, mod.relPath, sf, decl.name.text, decl.initializer, decl.name, findings);
          }
        }
      }
    }

    // 2. `config/source-maps` for `next.config.*`.
    if (NEXT_CONFIG_RE.test(mod.relPath)) {
      const visit = (node: ts.Node): void => {
        if (
          ts.isPropertyAssignment(node) &&
          node.name.getText(sf).replace(/^['"]|['"]$/g, '') === 'productionBrowserSourceMaps' &&
          node.initializer.kind === ts.SyntaxKind.TrueKeyword
        ) {
          const loc = makeLocation(sf, node, mod.relPath);
          const message = `next.config sets "productionBrowserSourceMaps: true".`;
          findings.push({
            ruleId: 'config/source-maps',
            severity: 'warning',
            message,
            location: loc,
            evidence: 'productionBrowserSourceMaps: true',
            fix: 'Set productionBrowserSourceMaps to false (or omit it) in production unless you intentionally upload/serve source maps securely.',
            fingerprint: makeFingerprint('config/source-maps', mod.relPath, loc.line, message),
          });
        }
        ts.forEachChild(node, visit);
      };
      visit(sf);
    }
  }

  return findings;
}

function inspectRouteHandler(
  ctx: ProjectContext,
  config: GuardConfig,
  relPath: string,
  sf: ts.SourceFile,
  methodName: string,
  handlerNode: ts.Node,
  locationNode: ts.Node,
  findings: Finding[],
): void {
  const chain = collectCalleeChain(handlerNode, ctx.checker, ctx.modules, 4);
  const sink = detectMutatingSink(chain, ctx.checker);
  if (!sink) return;

  const wrapperText = ts.isCallExpression(handlerNode) ? handlerNode.expression.getText(sf) : '';
  if (hasAuthGuard(chain, wrapperText, handlerNode, config, true)) return;

  const loc = makeLocation(sf, locationNode, relPath);
  const message = `Route Handler "${methodName}" in ${relPath} performs mutation (${sink}) without detected auth or webhook signature verification.`;
  findings.push({
    ruleId: 'route/missing-auth',
    severity: 'error',
    message,
    location: loc,
    evidence: `${methodName} handler`,
    fix: `Verify authentication or webhook/cron signature (e.g., auth(), stripe.webhooks.constructEvent(), or CRON_SECRET) before calling ${sink}.`,
    chain: chain.helperChain.length > 0 ? [methodName, ...chain.helperChain] : undefined,
    fingerprint: makeFingerprint('route/missing-auth', relPath, loc.line, message),
  });
}

function hasExportModifier(node: ts.Node): boolean {
  if (!ts.canHaveModifiers(node)) return false;
  return Boolean(ts.getModifiers(node)?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword));
}
