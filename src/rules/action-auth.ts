import ts from 'typescript';
import {
  collectCalleeChain,
  extractCalleeText,
  isServerRoot,
  makeFingerprint,
  makeLocation,
  type CalleeChainResult,
  type ModuleInfo,
  type ProjectContext,
} from '../core/graph.js';
import type { Finding, GuardConfig } from '../core/types.js';

export interface ServerActionTarget {
  mod: ModuleInfo;
  name: string;
  node: ts.Node;
  locationNode: ts.Node;
  params: readonly ts.ParameterDeclaration[];
  wrapperText: string;
  isInline: boolean;
}

const PUBLIC_ACTION_NAME_RE =
  /^(signIn|signUp|login|logout|signOut|register|authenticate|forgotPassword|resetPassword|requestPasswordReset|verifyEmail|verifyOtp|resendVerification|acceptInvite|submitContact|contact|subscribe|unsubscribe|newsletter)/i;

const MUTATING_METHOD_RE =
  /^(create|createMany|update|updateMany|upsert|delete|deleteMany|insert|save|remove|destroy|\$executeRaw|\$executeRawUnsafe|findByIdAndUpdate|findOneAndUpdate|findByIdAndDelete|findOneAndDelete|writeFile|writeFileSync|unlink|unlinkSync|rm|rmSync|rename|renameSync|exec|execSync|spawn|sendMail)$/;

const MUTATING_SQL_RE = /\b(INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+TABLE|ALTER\s+TABLE|TRUNCATE\s+TABLE)\b/i;

const KNOWN_AUTH_CALLEES = new Set([
  'auth',
  'getServerSession',
  'currentUser',
  'getAuth',
  'getUser',
  'getClaims',
  'validateRequest',
  'getKindeServerSession',
  'getIronSession',
  'authenticateRequest',
  'verifySession',
  'verifyToken',
  'jwtVerify',
  'verify',
]);

const CUSTOM_AUTH_HELPER_RE =
  /^(require|assert|verify|ensure|check|validate|authenticate|authorize|getCurrent|getAuthenticated|guard|protect)(?:[A-Z][a-z0-9]*)?(User|Session|Auth|Admin|Role|Permission|Access|Member|Org|Organization|Team|Tenant|Owner|Account|Token|ApiKey|Login)/i;

const AUTH_WRAPPER_RE = /\b(auth|protected|admin|authed|private|secured|loggedIn)\w*(Action|Client|Handler)?\b/i;

export function collectServerActions(ctx: ProjectContext): ServerActionTarget[] {
  const actions: ServerActionTarget[] = [];

  for (const mod of ctx.modules.values()) {
    const sf = mod.sourceFile;

    if (mod.hasUseServer) {
      const localDecls = new Map<string, { node: ts.Node; locationNode: ts.Node; params: readonly ts.ParameterDeclaration[]; wrapperText: string }>();
      const seenNodes = new Set<ts.Node>();

      const pushAction = (
        name: string,
        node: ts.Node,
        locationNode: ts.Node,
        params: readonly ts.ParameterDeclaration[],
        wrapperText: string,
      ): void => {
        if (seenNodes.has(node)) return;
        seenNodes.add(node);
        actions.push({ mod, name, node, locationNode, params, wrapperText, isInline: false });
      };

      for (const stmt of sf.statements) {
        if (ts.isFunctionDeclaration(stmt) && stmt.body) {
          const entry = {
            node: stmt,
            locationNode: stmt.name ?? stmt,
            params: stmt.parameters,
            wrapperText: '',
          };
          if (stmt.name) localDecls.set(stmt.name.text, entry);
          if (hasExportModifier(stmt)) {
            const name = stmt.name?.text ?? (hasDefaultModifier(stmt) ? 'default' : '');
            if (name) pushAction(name, entry.node, entry.locationNode, entry.params, entry.wrapperText);
          }
        } else if (ts.isVariableStatement(stmt)) {
          for (const decl of stmt.declarationList.declarations) {
            if (!ts.isIdentifier(decl.name) || !decl.initializer) continue;
            const init = decl.initializer;
            if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) {
              const entry = {
                node: init,
                locationNode: decl.name,
                params: init.parameters,
                wrapperText: '',
              };
              localDecls.set(decl.name.text, entry);
              if (hasExportModifier(stmt)) {
                pushAction(decl.name.text, entry.node, entry.locationNode, entry.params, entry.wrapperText);
              }
            } else if (ts.isCallExpression(init)) {
              const innerFn = findActionCallback(init);
              const entry = {
                node: init,
                locationNode: decl.name,
                params: innerFn?.parameters ?? [],
                wrapperText: init.expression.getText(sf),
              };
              localDecls.set(decl.name.text, entry);
              if (hasExportModifier(stmt)) {
                pushAction(decl.name.text, entry.node, entry.locationNode, entry.params, entry.wrapperText);
              }
            }
          }
        }
      }

      for (const stmt of sf.statements) {
        if (ts.isExportAssignment(stmt) && !stmt.isExportEquals && ts.isIdentifier(stmt.expression)) {
          const target = localDecls.get(stmt.expression.text);
          if (target) {
            pushAction('default', target.node, target.locationNode, target.params, target.wrapperText);
          }
        } else if (
          ts.isExportDeclaration(stmt) &&
          !stmt.moduleSpecifier &&
          !stmt.isTypeOnly &&
          stmt.exportClause &&
          ts.isNamedExports(stmt.exportClause)
        ) {
          for (const el of stmt.exportClause.elements) {
            if (el.isTypeOnly) continue;
            const localName = el.propertyName?.text ?? el.name.text;
            const target = localDecls.get(localName);
            if (target) {
              pushAction(el.name.text, target.node, target.locationNode, target.params, target.wrapperText);
            }
          }
        }
      }
    }

    for (const inlineFn of mod.inlineServerActions) {
      const fnName = getInlineActionName(inlineFn);
      actions.push({
        mod,
        name: fnName,
        node: inlineFn,
        locationNode: inlineFn,
        params: inlineFn.parameters,
        wrapperText: '',
        isInline: true,
      });
    }
  }

  return actions;
}

export function runActionAuthRules(ctx: ProjectContext, config: GuardConfig): Finding[] {
  const findings: Finding[] = [];
  const actions = collectServerActions(ctx);

  // Rule 1: `action/missing-auth`
  for (const action of actions) {
    if (PUBLIC_ACTION_NAME_RE.test(action.name)) continue;

    const chain = collectCalleeChain(action.node, ctx.checker, ctx.modules, 4);
    const sink = detectMutatingSink(chain, ctx.checker);
    if (!sink) continue;

    if (hasAuthGuard(chain, action.wrapperText, action.node, config)) continue;

    const loc = makeLocation(action.mod.sourceFile, action.locationNode, action.mod.relPath);
    const message = `Server Action "${action.name}" performs mutation (${sink}) without a detected authentication check.`;
    findings.push({
      ruleId: 'action/missing-auth',
      severity: 'error',
      message,
      location: loc,
      evidence: action.wrapperText ? `${action.name} = ${action.wrapperText}(...)` : action.name,
      fix: `Verify the caller's session/authorization (e.g., auth(), currentUser(), or a requireUser() helper) before calling ${sink}, or add an inline suppression if intentionally public.`,
      chain: chain.helperChain.length > 0 ? [action.name, ...chain.helperChain] : undefined,
      fingerprint: makeFingerprint('action/missing-auth', action.mod.relPath, loc.line, message),
    });
  }

  // Rule 2: `action/supabase-get-session` across server code (Server Actions, Route Handlers, Server Components).
  for (const mod of ctx.modules.values()) {
    if (mod.hasUseClient) continue;
    // Only code that can actually run on the server is in scope: the module is a server
    // root itself, or a server root reaches it through value imports. A shared module
    // that only client code imports (e.g. a browser-only auth store with no 'use client'
    // directive) is not server code, and `getSession()` there is the documented pattern.
    if (!isServerRoot(mod) && !ctx.serverReachableFiles.has(mod.filePath)) continue;
    const sf = mod.sourceFile;
    checkSupabaseGetSession(mod, sf, ctx, findings);
  }

  return findings;
}

function checkSupabaseGetSession(
  mod: ModuleInfo,
  sf: ts.SourceFile,
  ctx: ProjectContext,
  findings: Finding[],
): void {
  const visit = (node: ts.Node): void => {
    if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression) &&
      node.expression.name.text === 'getSession'
    ) {
      const targetText = node.expression.expression.getText(sf);
      if (targetText === 'auth' || targetText.endsWith('.auth')) {
        // Skip only if same enclosing function/file also calls getUser() or getClaims().
        const enclosing = findEnclosingFunction(node) ?? sf;
        const chain = collectCalleeChain(enclosing, ctx.checker, ctx.modules, 3);
        const safe =
          chain.calleeNames.has('getUser') ||
          chain.calleeNames.has('getClaims') ||
          [...chain.calleeNames].some((c) => c.endsWith('.auth.getUser') || c.endsWith('.auth.getClaims'));
        if (!safe) {
          const loc = makeLocation(sf, node, mod.relPath);
          const message = `Server code calls "${targetText}.getSession()" without calling getUser() or getClaims().`;
          findings.push({
            ruleId: 'action/supabase-get-session',
            severity: 'error',
            message,
            location: loc,
            evidence: node.getText(sf).slice(0, 120),
            fix: 'Replace supabase.auth.getSession() with supabase.auth.getUser() (or getClaims()) on the server to validate the session token with Supabase Auth.',
            fingerprint: makeFingerprint('action/supabase-get-session', mod.relPath, loc.line, message),
          });
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
}

export function detectMutatingSink(chain: CalleeChainResult, checker?: ts.TypeChecker): string | null {
  for (const call of chain.callExpressions) {
    const text = extractCalleeText(call.expression) ?? '';
    const leaf = text.split('.').pop() ?? '';

    // `cookies().set(...)` or `cookies().delete(...)`
    if (/(^|\.)(set|delete)$/.test(text) && text.includes('cookies')) {
      return text;
    }

    if (MUTATING_METHOD_RE.test(leaf)) {
      const receiver = ts.isPropertyAccessExpression(call.expression)
        ? call.expression.expression
        : undefined;
      const receiverName = receiver ? text.split('.').slice(0, -1).join('.') : '';

      // Avoid flagging benign JS APIs like `Object.create`, `URL.createObjectURL`, `searchParams.delete`, `map.delete`, `set.delete`, `headers.delete`.
      if (leaf === 'create' && /^(Object|React|Element|Context|Store|Buffer|crypto)$/i.test(text.split('.')[0] ?? '')) {
        continue;
      }
      // Distinguish `RegExp.prototype.exec()` from `child_process.exec()`.
      if (leaf === 'exec') {
        if (/(pattern|regex|regexp|matcher)/i.test(receiverName)) continue;
        if (receiver && checker) {
          const recType = checker.getTypeAtLocation(receiver);
          if (recType.getSymbol()?.getName() === 'RegExp') continue;
        }
      }
      // Distinguish stream/HTTP `response.destroy()` from ORM `.destroy()`.
      if (leaf === 'destroy') {
        if (/(^|\.)(res|response|req|request|stream|socket|client|body|reader|writer)$/i.test(receiverName)) {
          continue;
        }
        if (receiver && checker) {
          const symName = checker.getTypeAtLocation(receiver).getSymbol()?.getName();
          if (symName === 'Response' || symName === 'Readable' || symName === 'Writable' || symName === 'Stream') {
            continue;
          }
        }
      }
      if (leaf === 'remove' && /(classList|el|element|node|ref|listener)/i.test(text)) {
        continue;
      }
      if (leaf === 'delete' && /^(map|cache|set|params|searchParams|url\.searchParams|headers|formData)$/i.test(receiverName)) {
        continue;
      }
      if (leaf === 'insert' && /^(map|set|list|array)$/i.test(text.split('.')[0] ?? '')) {
        continue;
      }
      if (leaf === 'update' && /^(hash|hmac|cipher|state|ref)$/i.test(text.split('.')[0] ?? '')) {
        continue;
      }
      return text;
    }

    if (text.endsWith('emails.send') || leaf === 'sendMail') {
      return text;
    }

    // Mutating SQL strings passed to `.query(...)`, `.execute(...)`, `.$queryRaw(...)`.
    if (/^(query|execute|run|all|\$queryRaw|\$queryRawUnsafe)$/.test(leaf)) {
      for (const arg of call.arguments) {
        if ((ts.isStringLiteral(arg) || ts.isNoSubstitutionTemplateLiteral(arg) || ts.isTemplateExpression(arg))) {
          const sqlText = arg.getText();
          if (MUTATING_SQL_RE.test(sqlText)) {
            return `${text}(SQL mutation)`;
          }
        }
      }
    }

    // `fetch(url, { method: 'POST' | 'PUT' | 'PATCH' | 'DELETE' })`
    if (leaf === 'fetch' && call.arguments.length >= 2) {
      const opts = call.arguments[1]!;
      if (ts.isObjectLiteralExpression(opts)) {
        for (const prop of opts.properties) {
          if (
            ts.isPropertyAssignment(prop) &&
            prop.name.getText() === 'method' &&
            ts.isStringLiteral(prop.initializer) &&
            /^(POST|PUT|PATCH|DELETE)$/i.test(prop.initializer.text)
          ) {
            return `fetch(${prop.initializer.text.toUpperCase()})`;
          }
        }
      }
    }

    // `stripe.*.create|update|cancel|del`
    if (/\bstripe\b/i.test(text) && /\.(create|update|cancel|del)$/.test(text)) {
      return text;
    }
  }

  // Also check tagged template literals: `sql`INSERT INTO ...``
  for (const node of chain.visitedNodes) {
    let foundSql: string | null = null;
    const scan = (n: ts.Node): void => {
      if (foundSql) return;
      if (ts.isTaggedTemplateExpression(n)) {
        const tag = n.tag.getText();
        if (/(^|\.)(sql|\$executeRaw|\$queryRaw)$/i.test(tag) && MUTATING_SQL_RE.test(n.template.getText())) {
          foundSql = `${tag}(SQL mutation)`;
          return;
        }
      }
      ts.forEachChild(n, scan);
    };
    scan(node);
    if (foundSql) return foundSql;
  }

  return null;
}

export function hasAuthGuard(
  chain: CalleeChainResult,
  wrapperText: string,
  rootNode: ts.Node,
  config: GuardConfig,
  includeWebhookGuards = false,
): boolean {
  if (wrapperText && AUTH_WRAPPER_RE.test(wrapperText)) {
    return true;
  }

  const customAuth = new Set(config.authFunctions);

  const hasSupabaseGetSession = [...chain.calleeNames].some((c) => c.endsWith('.auth.getSession'));

  for (const callee of chain.calleeNames) {
    const leaf = callee.split('.').pop() ?? callee;
    if (customAuth.has(callee) || customAuth.has(leaf)) return true;
    if (KNOWN_AUTH_CALLEES.has(leaf)) return true;
    if (CUSTOM_AUTH_HELPER_RE.test(leaf)) return true;
    if (callee.includes('auth.api.getSession')) return true;
    if (callee.includes('supabase.auth.getUser') || callee.includes('supabase.auth.getClaims')) return true;
    if (!hasSupabaseGetSession && callee === 'getSession') return true;
    if (includeWebhookGuards) {
      if (/^(constructEvent|verifyWebhook|verifySignature|timingSafeEqual|createHmac)$/i.test(leaf)) {
        return true;
      }
    }
  }

  // Inspect header/cookie auth checks directly inside visited bodies.
  for (const node of chain.visitedNodes) {
    const text = node.getText();
    if (/headers\(\)\.get\(\s*['"]authorization['"]\s*\)/i.test(text)) return true;
    if (/req(?:uest)?\.headers\.get\(\s*['"]authorization['"]\s*\)/i.test(text)) return true;
    if (
      /cookies\(\)\.get\(/i.test(text) &&
      /(session|token|auth|jwt|sid)/i.test(text)
    ) {
      return true;
    }
    if (includeWebhookGuards) {
      if (
        /(stripe-signature|svix-signature|x-hub-signature|webhook-signature|x-vercel-signature|x-cron-secret|CRON_SECRET)/i.test(
          text,
        )
      ) {
        return true;
      }
    }
  }

  // Also check if an inline action is wrapped by an auth helper call in parent AST.
  let parent = rootNode.parent;
  let hops = 0;
  while (parent && hops < 3) {
    if (ts.isCallExpression(parent) && AUTH_WRAPPER_RE.test(parent.expression.getText())) {
      return true;
    }
    parent = parent.parent;
    hops += 1;
  }

  return false;
}

function findActionCallback(call: ts.CallExpression): ts.ArrowFunction | ts.FunctionExpression | null {
  for (const arg of call.arguments) {
    if (ts.isArrowFunction(arg) || ts.isFunctionExpression(arg)) {
      return arg;
    }
  }
  return null;
}

function getInlineActionName(fn: ts.FunctionLikeDeclarationBase): string {
  if (ts.isFunctionDeclaration(fn) && fn.name) return fn.name.text;
  const parent = fn.parent;
  if (ts.isVariableDeclaration(parent) && ts.isIdentifier(parent.name)) {
    return parent.name.text;
  }
  if (ts.isJsxExpression(parent) && ts.isJsxAttribute(parent.parent)) {
    return `inlineAction(${parent.parent.name.getText()})`;
  }
  return 'inlineServerAction';
}

function hasExportModifier(node: ts.Node): boolean {
  if (!ts.canHaveModifiers(node)) return false;
  return Boolean(ts.getModifiers(node)?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword));
}

function hasDefaultModifier(node: ts.Node): boolean {
  if (!ts.canHaveModifiers(node)) return false;
  return Boolean(ts.getModifiers(node)?.some((m) => m.kind === ts.SyntaxKind.DefaultKeyword));
}

function findEnclosingFunction(node: ts.Node): ts.Node | null {
  let cur = node.parent;
  while (cur) {
    if (
      ts.isFunctionDeclaration(cur) ||
      ts.isFunctionExpression(cur) ||
      ts.isArrowFunction(cur) ||
      ts.isMethodDeclaration(cur)
    ) {
      return cur;
    }
    cur = cur.parent;
  }
  return null;
}
