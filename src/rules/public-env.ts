import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import ts from 'typescript';
import { makeFingerprint, makeLocation, NEXT_CONFIG_RE, type ProjectContext } from '../core/graph.js';
import type { Finding } from '../core/types.js';

const PUBLIC_PREFIX_RE = /^(NEXT_PUBLIC_|VITE_)/;

const SECRET_INDICATOR_RE =
  /(SECRET|PRIVATE_KEY|SERVICE_ROLE|SERVICE_KEY|DATABASE_URL|POSTGRES_URL|MONGO_URI|MONGODB_URI|REDIS_URL|DB_PASSWORD|PASSWORD|JWT_SECRET|SIGNING_KEY|ENCRYPTION_KEY|WEBHOOK_SECRET|API_SECRET|CLIENT_SECRET|ADMIN_TOKEN|MASTER_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY|STRIPE_SECRET)/i;

const SAFE_PUBLIC_RE = /(PUBLISHABLE|PUBLIC_KEY|ANON_KEY|CLIENT_ID|MEASUREMENT_ID|_DSN$|^DSN$)/i;

const ENV_FILES = ['.env.example', '.env.local.example', '.env.development', '.env.production'];

export function runPublicEnvRule(ctx: ProjectContext): Finding[] {
  const findings: Finding[] = [];
  const seenKey = new Set<string>();

  const maybeReport = (varName: string, file: string, line: number, column: number, evidence: string): void => {
    if (!PUBLIC_PREFIX_RE.test(varName)) return;
    if (SAFE_PUBLIC_RE.test(varName)) return;
    if (!SECRET_INDICATOR_RE.test(varName)) return;
    const dedupe = `${file}:${line}:${varName}`;
    if (seenKey.has(dedupe)) return;
    seenKey.add(dedupe);
    const message = `Secret-like environment variable "${varName}" uses a client-exposed prefix.`;
    findings.push({
      ruleId: 'boundary/public-env-secret',
      severity: 'error',
      message,
      location: { file, line, column },
      evidence,
      fix: `Remove the NEXT_PUBLIC_/VITE_ prefix from "${varName}" and read it only in server-side code.`,
      fingerprint: makeFingerprint('boundary/public-env-secret', file, line, message),
    });
  };

  // 1. Source files: `process.env.NEXT_PUBLIC_*`, `import.meta.env.VITE_*`, and `next.config.*` `env: {}`.
  for (const mod of ctx.modules.values()) {
    const sf = mod.sourceFile;
    const isNextConfig = NEXT_CONFIG_RE.test(mod.relPath);
    const visit = (node: ts.Node): void => {
      if (ts.isPropertyAccessExpression(node)) {
        const exprText = node.expression.getText(sf);
        if (exprText === 'process.env' || exprText === 'import.meta.env') {
          const name = node.name.text;
          const loc = makeLocation(sf, node, mod.relPath);
          maybeReport(name, mod.relPath, loc.line, loc.column, `${exprText}.${name}`);
        }
      } else if (ts.isElementAccessExpression(node) && ts.isStringLiteral(node.argumentExpression)) {
        const exprText = node.expression.getText(sf);
        if (exprText === 'process.env' || exprText === 'import.meta.env') {
          const name = node.argumentExpression.text;
          const loc = makeLocation(sf, node, mod.relPath);
          maybeReport(name, mod.relPath, loc.line, loc.column, `${exprText}['${name}']`);
        }
      } else if (
        ts.isVariableDeclaration(node) &&
        ts.isObjectBindingPattern(node.name) &&
        node.initializer
      ) {
        const initText = node.initializer.getText(sf);
        if (initText === 'process.env' || initText === 'import.meta.env') {
          for (const el of node.name.elements) {
            const name = el.propertyName
              ? ts.isIdentifier(el.propertyName) || ts.isStringLiteral(el.propertyName)
                ? el.propertyName.text
                : null
              : ts.isIdentifier(el.name)
                ? el.name.text
                : null;
            if (!name) continue;
            const loc = makeLocation(sf, el, mod.relPath);
            maybeReport(name, mod.relPath, loc.line, loc.column, `${initText}.${name}`);
          }
        }
      } else if (
        isNextConfig &&
        ts.isPropertyAssignment(node) &&
        node.name.getText(sf) === 'env' &&
        ts.isObjectLiteralExpression(node.initializer)
      ) {
        for (const prop of node.initializer.properties) {
          if (ts.isPropertyAssignment(prop)) {
            const name = prop.name.getText(sf).replace(/^['"]|['"]$/g, '');
            const loc = makeLocation(sf, prop.name, mod.relPath);
            maybeReport(name, mod.relPath, loc.line, loc.column, `next.config env.${name}`);
          }
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(sf);
  }

  // 2. `.env*` files: ONLY inspect variable names before `=`. Never read, store, or print values.
  for (const relEnv of ENV_FILES) {
    const full = path.join(ctx.rootDir, relEnv);
    if (!existsSync(full)) continue;
    const raw = readFileSync(full, 'utf8');
    const lines = raw.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i]!.trim();
      if (!line || line.startsWith('#')) continue;
      const eqIdx = line.indexOf('=');
      if (eqIdx === -1) continue;
      const varName = line.slice(0, eqIdx).replace(/^export\s+/, '').trim();
      if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(varName)) continue;
      maybeReport(varName, relEnv, i + 1, 1, `${varName}=<redacted>`);
    }
  }

  return findings;
}
