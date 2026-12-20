import ts from 'typescript';
import {
  makeFingerprint,
  makeLocation,
  safeRealpath,
  type ProjectContext,
} from '../core/graph.js';
import type { Finding, GuardConfig } from '../core/types.js';

const DEFAULT_SENSITIVE_FIELDS = new Set([
  'password',
  'passwordhash',
  'hashedpassword',
  'passworddigest',
  'salt',
  'passwordsalt',
  'twofactorsecret',
  'totpsecret',
  'mfasecret',
  'otpsecret',
  'recoverycodes',
  'backupcodes',
  'clientsecret',
  'webhooksecret',
  'signingsecret',
  'jwtsecret',
  'encryptionkey',
  'privatekey',
  'secretkey',
  'apisecret',
  'accesstoken',
  'refreshtoken',
  'idtoken',
  'sessiontoken',
  'authtoken',
  'resettoken',
  'passwordresettoken',
  'verificationtoken',
  'magiclinktoken',
  'apikey',
  'ssn',
  'socialsecuritynumber',
  'creditcardnumber',
  'cardnumber',
  'cvv',
  'bankaccountnumber',
  'routingnumber',
]);

const SAFE_PREFIX_RE = /^(has|is|can|should|require|enable|allow|show|hide|use)[A-Z_]/;
const SAFE_SUFFIX_RE =
  /(Enabled|Disabled|Required|Count|Length|At|Date|Time|Expires|Expiry|Hint|Last4|Prefix|Masked|Preview|Label|Placeholder|Error|Errors|Status|Type|Mode|Method|Name)$/;
const I18N_PROP_NAMES = new Set(['messages', 'labels', 'translations', 'dictionary', 'strings', 'copy', 'i18n']);
const I18N_COMPONENT_RE = /(Messages|Intl|I18n|Translation)Provider$/i;

export function runPropOverSerializationRule(ctx: ProjectContext, config: GuardConfig): Finding[] {
  const findings: Finding[] = [];
  const sensitive = buildSensitiveSet(config);

  for (const mod of ctx.modules.values()) {
    // Only scan non-client JSX/TSX modules (Server Components & shared server helpers).
    if (mod.hasUseClient) continue;
    if (!/\.(tsx|jsx)$/.test(mod.relPath)) continue;

    const sf = mod.sourceFile;
    const visit = (node: ts.Node): void => {
      if (ts.isJsxOpeningElement(node) || ts.isJsxSelfClosingElement(node)) {
        inspectJsxElement(ctx, mod.relPath, sf, node, sensitive, findings);
      }
      ts.forEachChild(node, visit);
    };
    visit(sf);
  }

  return findings;
}

function inspectJsxElement(
  ctx: ProjectContext,
  relPath: string,
  sf: ts.SourceFile,
  node: ts.JsxOpeningLikeElement,
  sensitive: Set<string>,
  findings: Finding[],
): void {
  const tagName = node.tagName;
  // Lowercase HTML/SVG intrinsics cannot be client components.
  if (ts.isIdentifier(tagName) && /^[a-z]/.test(tagName.text)) return;

  const clientComponentName = resolveClientComponentTag(tagName, ctx);
  if (!clientComponentName) return;
  if (I18N_COMPONENT_RE.test(clientComponentName)) return;

  const checker = ctx.checker;
  for (const attr of node.attributes.properties) {
    let expr: ts.Expression | undefined;
    let propPrefix: string;
    if (ts.isJsxAttribute(attr)) {
      if (!attr.initializer || !ts.isJsxExpression(attr.initializer) || !attr.initializer.expression) {
        continue;
      }
      expr = attr.initializer.expression;
      propPrefix = attr.name.getText(sf);
      if (I18N_PROP_NAMES.has(propPrefix.toLowerCase())) continue;
    } else if (ts.isJsxSpreadAttribute(attr)) {
      expr = attr.expression;
      propPrefix = '...spread';
    } else {
      continue;
    }

    const actualType = checker.getTypeAtLocation(expr);
    const hits = new Map<string, string>();
    walkTypeForSensitiveFields(checker, actualType, propPrefix, sensitive, 0, new Set(), hits);

    if (hits.size > 0) {
      const loc = makeLocation(sf, attr, relPath);
      const hitList = [...hits.entries()].slice(0, 4);
      const paths = hitList.map(([p, t]) => `${p} (${t})`).join(', ');
      const extra = hits.size > 4 ? ` (+${hits.size - 4} more)` : '';
      const message = `Sensitive field(s) serialized from Server Component into Client Component <${clientComponentName}>: ${paths}${extra}.`;
      findings.push({
        ruleId: 'rsc/prop-over-serialization',
        severity: 'error',
        message,
        location: loc,
        evidence: attr.getText(sf).slice(0, 120),
        fix: `Project a safe DTO containing only non-sensitive fields before passing props to <${clientComponentName}>.`,
        fingerprint: makeFingerprint('rsc/prop-over-serialization', relPath, loc.line, message),
      });
    }
  }
}

function resolveClientComponentTag(tagName: ts.JsxTagNameExpression, ctx: ProjectContext): string | null {
  const checker = ctx.checker;
  const rawSym = checker.getSymbolAtLocation(tagName);
  if (!rawSym) return null;

  const seen = new Set<ts.Symbol>();
  let sym: ts.Symbol = rawSym;
  while (sym.flags & ts.SymbolFlags.Alias && !seen.has(sym)) {
    seen.add(sym);
    const aliased = checker.getAliasedSymbol(sym);
    if (!aliased || aliased.getName() === 'unknown') break;
    sym = aliased;
  }

  const decls = sym.declarations ?? [];
  for (const decl of decls) {
    const fileReal = safeRealpath(decl.getSourceFile().fileName);
    const targetMod = ctx.modules.get(fileReal);
    if (targetMod?.hasUseClient) {
      return tagName.getText();
    }
  }
  return null;
}

function walkTypeForSensitiveFields(
  checker: ts.TypeChecker,
  type: ts.Type,
  propPath: string,
  sensitive: Set<string>,
  depth: number,
  visited: Set<ts.Type>,
  hits: Map<string, string>,
): void {
  if (depth > 4) return;
  if (visited.has(type)) return;
  visited.add(type);

  // Skip primitives, any/unknown/never/void, null/undefined.
  if (
    type.flags &
    (ts.TypeFlags.Any |
      ts.TypeFlags.Unknown |
      ts.TypeFlags.Never |
      ts.TypeFlags.Void |
      ts.TypeFlags.Undefined |
      ts.TypeFlags.Null |
      ts.TypeFlags.StringLike |
      ts.TypeFlags.NumberLike |
      ts.TypeFlags.BigIntLike |
      ts.TypeFlags.BooleanLike |
      ts.TypeFlags.ESSymbolLike)
  ) {
    return;
  }

  if (type.isUnionOrIntersection()) {
    for (const part of type.types) {
      walkTypeForSensitiveFields(checker, part, propPath, sensitive, depth, visited, hits);
    }
    return;
  }

  // Unwrap Promise<T>, Array<T>, ReadonlyArray<T>, tuples.
  const symName = type.getSymbol()?.getName();
  if (symName === 'Promise' || checker.isArrayType(type) || checker.isTupleType(type)) {
    const ref = type as ts.TypeReference;
    const args = checker.getTypeArguments(ref);
    if (args.length > 0) {
      const nextPath = symName === 'Promise' ? propPath : `${propPath}[]`;
      for (const arg of args) {
        walkTypeForSensitiveFields(checker, arg, nextPath, sensitive, depth, visited, hits);
      }
      return;
    }
  }

  // Skip built-in leaf objects, functions, ReactElements, and DOM elements.
  if (symName === 'Date' || symName === 'RegExp' || symName === 'Map' || symName === 'Set' || symName === 'Error') {
    return;
  }
  if (type.getCallSignatures().length > 0 && type.getProperties().length === 0) {
    return;
  }
  if (type.getProperty('$$typeof')) {
    return;
  }
  // Skip plain function/callback values and HTML elements.
  if (type.getProperty('nodeType') && type.getProperty('ownerDocument')) {
    return;
  }

  if (!(type.flags & ts.TypeFlags.Object)) return;

  for (const prop of type.getProperties()) {
    const name = prop.getName();
    // Skip internal symbol properties and TypeScript/React internals.
    if (name.startsWith('__') || name.startsWith('$')) continue;

    const decl = prop.valueDeclaration ?? prop.declarations?.[0];
    if (!decl) continue;
    const propType = checker.getTypeOfSymbolAtLocation(prop, decl);

    // Skip methods/callbacks.
    if (propType.getCallSignatures().length > 0 && propType.getProperties().length === 0) {
      continue;
    }
    // Skip fields whose resolved type is strictly safe (`undefined`, `never`, `boolean`, `Date`, or `boolean | undefined`).
    if (isStrictlySafeFieldType(propType)) {
      continue;
    }

    const fullPath = propPath === '...spread' ? name : `${propPath}.${name}`;
    if (isSensitivePropertyName(name, sensitive)) {
      hits.set(fullPath, formatTypeShort(checker, propType));
      continue;
    }

    if (depth < 4) {
      walkTypeForSensitiveFields(checker, propType, fullPath, sensitive, depth + 1, visited, hits);
    }
  }
}

function isStrictlySafeFieldType(type: ts.Type): boolean {
  if (
    type.flags &
    (ts.TypeFlags.Undefined | ts.TypeFlags.Never | ts.TypeFlags.Null | ts.TypeFlags.Void | ts.TypeFlags.BooleanLike)
  ) {
    return true;
  }
  if (type.getSymbol()?.getName() === 'Date') return true;
  if (type.isUnion()) {
    return type.types.every((t) => isStrictlySafeFieldType(t));
  }
  return false;
}

function isSensitivePropertyName(rawName: string, sensitive: Set<string>): boolean {
  const normalized = rawName.replace(/[^A-Za-z0-9]/g, '').toLowerCase();
  if (sensitive.has(normalized)) return true;
  if (SAFE_PREFIX_RE.test(rawName) || SAFE_SUFFIX_RE.test(rawName)) return false;
  // Also catch compound names like `userPasswordHash` or `oauth_access_token`.
  for (const key of ['passwordhash', 'hashedpassword', 'twofactorsecret', 'totpsecret', 'accesstoken', 'refreshtoken', 'sessiontoken', 'resettoken', 'privatekey', 'webhooksecret', 'signingsecret', 'clientsecret']) {
    if (normalized.endsWith(key)) return true;
  }
  return false;
}

function buildSensitiveSet(config: GuardConfig): Set<string> {
  const set = new Set(DEFAULT_SENSITIVE_FIELDS);
  for (const f of config.sensitiveFields) {
    set.add(f.replace(/[^A-Za-z0-9]/g, '').toLowerCase());
  }
  for (const f of config.ignoredSensitiveFields) {
    set.delete(f.replace(/[^A-Za-z0-9]/g, '').toLowerCase());
  }
  return set;
}

function formatTypeShort(checker: ts.TypeChecker, type: ts.Type): string {
  const s = checker.typeToString(type);
  return s.length > 48 ? `${s.slice(0, 45)}...` : s;
}
