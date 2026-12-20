import ts from 'typescript';
import { makeFingerprint, makeLocation, type ProjectContext } from '../core/graph.js';
import type { Finding } from '../core/types.js';

const SERVER_ONLY_PACKAGES = new Set([
  'prisma',
  '@prisma/client',
  'pg',
  'postgres',
  'mysql2',
  'better-sqlite3',
  'ioredis',
  'redis',
  'mongodb',
  'mongoose',
  'firebase-admin',
  'nodemailer',
  'bcrypt',
  'bcryptjs',
  'argon2',
  'jsonwebtoken',
  'next/headers',
  'next/cookies',
  'node:fs',
  'fs',
  'node:child_process',
  'child_process',
  'node:net',
  'node:tls',
  'node:dns',
  'stripe',
]);

const SAFE_CLIENT_ENV_VARS = new Set([
  'NODE_ENV',
  'VERCEL_ENV',
  'VERCEL_PROJECT_PRODUCTION_URL',
  'NEXT_RUNTIME',
  'CI',
  'TEST',
  'STORYBOOK',
]);

export function runClientBoundaryRule(ctx: ProjectContext): Finding[] {
  const findings: Finding[] = [];

  for (const [filePath, chain] of ctx.clientReachableFiles) {
    const mod = ctx.modules.get(filePath);
    if (!mod) continue;
    const sf = mod.sourceFile;

    // 1. Direct `import 'server-only'` reachable from a `'use client'` module.
    if (mod.importsServerOnly) {
      const imp = mod.valueImports.find((i) => i.specifier === 'server-only');
      const line = imp?.line ?? 1;
      const column = imp?.column ?? 1;
      const message = `Client-reachable module imports "server-only" (chain: ${chain.join(' → ')}).`;
      findings.push({
        ruleId: 'boundary/server-module-in-client',
        severity: 'error',
        message,
        location: { file: mod.relPath, line, column },
        evidence: `import 'server-only'`,
        fix: 'Break the import chain from the "use client" module or move server logic into a Server Component / "use server" action.',
        chain,
        fingerprint: makeFingerprint('boundary/server-module-in-client', mod.relPath, line, message),
      });
    }

    // 2. Value-used imports of server-only packages or Node built-ins.
    for (const imp of mod.valueImports) {
      if (!imp.isPackage || !imp.packageName) continue;
      const fullSpec = imp.specifier;
      const isServerPkg =
        SERVER_ONLY_PACKAGES.has(fullSpec) ||
        SERVER_ONLY_PACKAGES.has(imp.packageName) ||
        imp.packageName.startsWith('@aws-sdk/');
      if (!isServerPkg) continue;

      const message = `Client-reachable module imports server package "${fullSpec}" as a runtime value (chain: ${chain.join(' → ')}).`;
      findings.push({
        ruleId: 'boundary/server-module-in-client',
        severity: 'error',
        message,
        location: { file: mod.relPath, line: imp.line, column: imp.column },
        evidence: `import ... from '${fullSpec}'`,
        fix: `Use "import type" if only types are needed, or move "${fullSpec}" usage behind a Server Component or "use server" action.`,
        chain,
        fingerprint: makeFingerprint('boundary/server-module-in-client', mod.relPath, imp.line, message),
      });
    }

    // 3. Non-public `process.env.*` accesses (skip `typeof window === 'undefined'` guards
    //    and `@t3-oss/env-*` `createEnv({ runtimeEnv: { ... } })` declarations).
    const usesT3Env = mod.valueImports.some(
      (i) => i.specifier === '@t3-oss/env-nextjs' || i.specifier === '@t3-oss/env-core',
    );
    const checkEnvVar = (envName: string, targetNode: ts.Node): void => {
      if (
        !envName.startsWith('NEXT_PUBLIC_') &&
        !SAFE_CLIENT_ENV_VARS.has(envName) &&
        !isInsideServerWindowGuard(targetNode) &&
        !(usesT3Env && isInsideCreateEnvRuntimeEnv(targetNode))
      ) {
        const loc = makeLocation(sf, targetNode, mod.relPath);
        const message = `Client-reachable module accesses non-public environment variable "process.env.${envName}" (chain: ${chain.join(' → ')}).`;
        findings.push({
          ruleId: 'boundary/server-module-in-client',
          severity: 'error',
          message,
          location: loc,
          evidence: `process.env.${envName}`,
          fix: `Keep "${envName}" in server-only code, or prefix with NEXT_PUBLIC_ only if the value is intentionally public.`,
          chain,
          fingerprint: makeFingerprint('boundary/server-module-in-client', mod.relPath, loc.line, message),
        });
      }
    };
    const visit = (node: ts.Node): void => {
      if (isProcessEnvAccess(node)) {
        const envName = extractEnvVarName(node);
        if (envName) checkEnvVar(envName, node);
      } else if (
        ts.isVariableDeclaration(node) &&
        ts.isObjectBindingPattern(node.name) &&
        node.initializer &&
        node.initializer.getText(sf) === 'process.env'
      ) {
        for (const el of node.name.elements) {
          const envName = extractBindingEnvName(el);
          if (envName) checkEnvVar(envName, el);
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(sf);
  }

  return findings;
}

function extractBindingEnvName(el: ts.BindingElement): string | null {
  if (el.propertyName) {
    if (ts.isIdentifier(el.propertyName) || ts.isStringLiteral(el.propertyName)) {
      return el.propertyName.text;
    }
    return null;
  }
  return ts.isIdentifier(el.name) ? el.name.text : null;
}

function isProcessEnvAccess(node: ts.Node): node is ts.PropertyAccessExpression | ts.ElementAccessExpression {
  if (ts.isPropertyAccessExpression(node)) {
    return node.expression.getText() === 'process.env';
  }
  if (ts.isElementAccessExpression(node)) {
    return node.expression.getText() === 'process.env' && ts.isStringLiteral(node.argumentExpression);
  }
  return false;
}

function extractEnvVarName(node: ts.PropertyAccessExpression | ts.ElementAccessExpression): string | null {
  if (ts.isPropertyAccessExpression(node)) return node.name.text;
  if (ts.isStringLiteral(node.argumentExpression)) return node.argumentExpression.text;
  return null;
}

function isInsideServerWindowGuard(node: ts.Node): boolean {
  let cur: ts.Node | undefined = node.parent;
  while (cur) {
    if (ts.isIfStatement(cur)) {
      const cond = cur.expression.getText();
      if (/typeof\s+window\s*===\s*['"]undefined['"]/.test(cond) && isDescendant(node, cur.thenStatement)) {
        return true;
      }
      if (/typeof\s+window\s*!==\s*['"]undefined['"]/.test(cond) && cur.elseStatement && isDescendant(node, cur.elseStatement)) {
        return true;
      }
    }
    if (ts.isConditionalExpression(cur)) {
      const cond = cur.condition.getText();
      if (/typeof\s+window\s*===\s*['"]undefined['"]/.test(cond) && isDescendant(node, cur.whenTrue)) {
        return true;
      }
    }
    cur = cur.parent;
  }
  return false;
}

function isInsideCreateEnvRuntimeEnv(node: ts.Node): boolean {
  let sawRuntimeEnv = false;
  let cur: ts.Node | undefined = node.parent;
  while (cur) {
    if (
      ts.isPropertyAssignment(cur) &&
      (cur.name.getText() === 'runtimeEnv' || cur.name.getText() === 'experimental__runtimeEnv')
    ) {
      sawRuntimeEnv = true;
    }
    if (sawRuntimeEnv && ts.isCallExpression(cur) && cur.expression.getText() === 'createEnv') {
      return true;
    }
    cur = cur.parent;
  }
  return false;
}

function isDescendant(node: ts.Node, ancestor: ts.Node): boolean {
  let cur: ts.Node | undefined = node;
  while (cur) {
    if (cur === ancestor) return true;
    cur = cur.parent;
  }
  return false;
}
