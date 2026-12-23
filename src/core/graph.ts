import { createHash } from 'node:crypto';
import { existsSync, readdirSync, realpathSync, statSync } from 'node:fs';
import path from 'node:path';
import ts from 'typescript';
import { matchesGlob } from './config.js';
import type { GuardConfig } from './types.js';

export interface ResolvedImport {
  specifier: string;
  targetFile?: string;
  isPackage: boolean;
  packageName?: string;
  line: number;
  column: number;
}

export interface ModuleInfo {
  filePath: string;
  relPath: string;
  sourceFile: ts.SourceFile;
  hasUseClient: boolean;
  hasUseServer: boolean;
  inlineServerActions: ts.FunctionLikeDeclarationBase[];
  isRouteHandler: boolean;
  isMiddleware: boolean;
  importsServerOnly: boolean;
  valueImports: ResolvedImport[];
}

export interface ProjectContext {
  rootDir: string;
  program: ts.Program;
  checker: ts.TypeChecker;
  compilerOptions: ts.CompilerOptions;
  modules: Map<string, ModuleInfo>;
  modulesByRel: Map<string, ModuleInfo>;
  /** Maps a client-reachable filePath to the shortest POSIX relPath import chain from a `'use client'` module. */
  clientReachableFiles: Map<string, string[]>;
  /** Maps a server-reachable filePath to the shortest POSIX relPath import chain from a server root. */
  serverReachableFiles: Map<string, string[]>;
  projectFiles: string[];
}

const SKIP_DIRS = new Set([
  'node_modules',
  '.next',
  '.git',
  'dist',
  'build',
  'out',
  'coverage',
  '.turbo',
  '.vercel',
]);

const SOURCE_EXT_RE = /\.(tsx?|jsx?|[mc][jt]s)$/;
const DECLARATION_RE = /\.d\.[mc]?ts$/;
export const NEXT_CONFIG_RE = /(^|\/)next\.config\.[mc]?[jt]s$/;
const TEST_FILE_RE = /(\.(test|spec)\.(tsx?|jsx?|[mc][jt]s)|(^|\/)__tests__\/)/;
const ROUTE_HANDLER_RE = /(^|\/)(src\/)?app\/(.*\/)?route\.(tsx?|jsx?|[mc][jt]s)$/;
const MIDDLEWARE_RE = /(^|\/)(src\/)?(middleware|proxy)\.[mc]?[jt]s$/;

export function loadProjectContext(inputRootDir: string, config: GuardConfig): ProjectContext {
  const rootDir = realpathSync(inputRootDir);
  if (!statSync(rootDir).isDirectory()) throw new Error(`Expected a project directory: ${inputRootDir}`);
  const { compilerOptions, fileNames } = resolveProgramInputs(rootDir, config);
  const host = ts.createCompilerHost(compilerOptions);
  const origGetSourceFile = host.getSourceFile.bind(host);
  const moduleResolutionCache = ts.createModuleResolutionCache(
    rootDir,
    (f) => f,
    compilerOptions,
  );

  const tsconfigCache = new Map<string, { options: ts.CompilerOptions; cache: ts.ModuleResolutionCache }>();

  // Ensure files under symlinked paths and monorepo nested tsconfigs resolve cleanly.
  const program = ts.createProgram({
    rootNames: fileNames,
    options: {
      ...compilerOptions,
      noEmit: true,
      allowJs: true,
      checkJs: false,
      jsx: compilerOptions.jsx ?? ts.JsxEmit.Preserve,
      skipLibCheck: true,
    },
    host: {
      ...host,
      getSourceFile: origGetSourceFile,
      resolveModuleNameLiterals(moduleLiterals, containingFile) {
        const nearest = resolveNearestTsconfig(
          safeRealpath(containingFile),
          rootDir,
          compilerOptions,
          moduleResolutionCache,
          tsconfigCache,
        );
        return moduleLiterals.map((lit) =>
          ts.resolveModuleName(lit.text, containingFile, nearest.options, host, nearest.cache),
        );
      },
    },
  });

  const checker = program.getTypeChecker();
  const projectFileSet = new Set(fileNames.map((f) => safeRealpath(f)));
  const modules = new Map<string, ModuleInfo>();
  const modulesByRel = new Map<string, ModuleInfo>();

  for (const sf of program.getSourceFiles()) {
    if (sf.isDeclarationFile) continue;
    const realFile = safeRealpath(sf.fileName);
    if (!projectFileSet.has(realFile)) continue;
    const relPath = toPosixRel(rootDir, realFile);
    if (isExcludedRel(relPath, config)) continue;

    const nearest = resolveNearestTsconfig(
      realFile,
      rootDir,
      compilerOptions,
      moduleResolutionCache,
      tsconfigCache,
    );
    const hasUseClient = hasLeadingDirective(sf.statements, 'use client');
    const hasUseServer = hasLeadingDirective(sf.statements, 'use server');
    const inlineServerActions = findInlineServerActions(sf);
    const importsServerOnly = hasValueServerOnlyImport(sf);
    const valueImports = collectValueImports(sf, realFile, nearest.options, host, nearest.cache);

    const info: ModuleInfo = {
      filePath: realFile,
      relPath,
      sourceFile: sf,
      hasUseClient,
      hasUseServer,
      inlineServerActions,
      isRouteHandler: ROUTE_HANDLER_RE.test(relPath),
      isMiddleware: MIDDLEWARE_RE.test(relPath),
      importsServerOnly,
      valueImports,
    };
    modules.set(realFile, info);
    modulesByRel.set(relPath, info);
  }

  const clientReachableFiles = computeClientReachability(modules);
  const serverReachableFiles = computeServerReachability(modules);

  return {
    rootDir,
    program,
    checker,
    compilerOptions,
    modules,
    modulesByRel,
    clientReachableFiles,
    serverReachableFiles,
    projectFiles: [...modules.keys()].sort(),
  };
}

function isWithinDir(target: string, root: string): boolean {
  return target === root || target.startsWith(`${root}${path.sep}`);
}

function resolveNearestTsconfig(
  filePath: string,
  rootDir: string,
  fallbackOptions: ts.CompilerOptions,
  fallbackCache: ts.ModuleResolutionCache,
  cacheMap: Map<string, { options: ts.CompilerOptions; cache: ts.ModuleResolutionCache }>,
): { options: ts.CompilerOptions; cache: ts.ModuleResolutionCache } {
  let dir = path.dirname(filePath);
  const visitedDirs: string[] = [];
  const storeAll = (entry: { options: ts.CompilerOptions; cache: ts.ModuleResolutionCache }) => {
    for (const d of visitedDirs) cacheMap.set(d, entry);
    return entry;
  };
  while (isWithinDir(dir, rootDir)) {
    const cached = cacheMap.get(dir);
    if (cached) return storeAll(cached);
    visitedDirs.push(dir);
    const tsconfig = existsSync(path.join(dir, 'tsconfig.json'))
      ? path.join(dir, 'tsconfig.json')
      : existsSync(path.join(dir, 'jsconfig.json'))
        ? path.join(dir, 'jsconfig.json')
        : null;
    if (tsconfig && dir !== rootDir) {
      const readRes = ts.readConfigFile(tsconfig, ts.sys.readFile);
      if (!readRes.error && readRes.config) {
        const parsed = ts.parseJsonConfigFileContent(readRes.config, ts.sys, dir);
        const options: ts.CompilerOptions = {
          ...fallbackOptions,
          ...parsed.options,
          moduleResolution: parsed.options.moduleResolution ?? ts.ModuleResolutionKind.Bundler,
          jsx: parsed.options.jsx ?? ts.JsxEmit.Preserve,
        };
        const entry = {
          options,
          cache: ts.createModuleResolutionCache(dir, (f) => f, options),
        };
        return storeAll(entry);
      }
    }
    if (dir === rootDir) break;
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return storeAll({ options: fallbackOptions, cache: fallbackCache });
}

function resolveProgramInputs(
  rootDir: string,
  config: GuardConfig,
): { compilerOptions: ts.CompilerOptions; fileNames: string[] } {
  const defaultOptions: ts.CompilerOptions = {
    target: ts.ScriptTarget.ESNext,
    module: ts.ModuleKind.ESNext,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
    jsx: ts.JsxEmit.Preserve,
    allowJs: true,
    esModuleInterop: true,
    strict: false,
    skipLibCheck: true,
    noEmit: true,
  };

  let compilerOptions: ts.CompilerOptions = defaultOptions;
  const tsconfigPath = existsSync(path.join(rootDir, 'tsconfig.json'))
    ? path.join(rootDir, 'tsconfig.json')
    : existsSync(path.join(rootDir, 'jsconfig.json'))
      ? path.join(rootDir, 'jsconfig.json')
      : null;

  const discovered = new Set<string>();

  if (tsconfigPath) {
    const readRes = ts.readConfigFile(tsconfigPath, ts.sys.readFile);
    if (!readRes.error && readRes.config) {
      const parsed = ts.parseJsonConfigFileContent(readRes.config, ts.sys, rootDir);
      compilerOptions = {
        ...defaultOptions,
        ...parsed.options,
        // Ensure module resolution works smoothly even when Next.js configs omit moduleResolution.
        moduleResolution: parsed.options.moduleResolution ?? ts.ModuleResolutionKind.Bundler,
        jsx: parsed.options.jsx ?? ts.JsxEmit.Preserve,
      };
      for (const f of parsed.fileNames) {
        if (!SOURCE_EXT_RE.test(f) || DECLARATION_RE.test(f)) continue;
        const real = safeRealpath(f);
        if (!isWithinDir(real, rootDir)) continue;
        const rel = toPosixRel(rootDir, real);
        if (isExcludedRel(rel, config)) continue;
        discovered.add(real);
      }
    }
  }

  // Also walk disk to catch JS/MJS/TSX files omitted by restrictive tsconfig includes.
  walkSourceFiles(rootDir, rootDir, config, discovered);

  return {
    compilerOptions,
    fileNames: [...discovered].sort(),
  };
}

function walkSourceFiles(
  rootDir: string,
  dir: string,
  config: GuardConfig,
  out: Set<string>,
): void {
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    if (SKIP_DIRS.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      const relDir = toPosixRel(rootDir, full);
      if (config.exclude.some((pat) => matchesGlob(relDir, pat))) continue;
      walkSourceFiles(rootDir, full, config, out);
    } else if (entry.isFile() && SOURCE_EXT_RE.test(entry.name) && !DECLARATION_RE.test(entry.name)) {
      const real = safeRealpath(full);
      const rel = toPosixRel(rootDir, real);
      if (isExcludedRel(rel, config)) continue;
      out.add(real);
    }
  }
}

function isExcludedRel(relPosix: string, config: GuardConfig): boolean {
  const parts = relPosix.split('/');
  if (parts.some((p) => SKIP_DIRS.has(p))) return true;
  if (!config.includeTests && TEST_FILE_RE.test(relPosix)) return true;
  if (config.exclude.some((pat) => matchesGlob(relPosix, pat))) return true;
  // Also match parent directory prefixes so tsconfig-included files obey
  // directory exclusions (e.g. `**/generated`) identically to walkSourceFiles.
  let prefix = '';
  for (let i = 0; i < parts.length - 1; i++) {
    prefix = prefix ? `${prefix}/${parts[i]}` : parts[i]!;
    if (config.exclude.some((pat) => matchesGlob(prefix, pat))) return true;
  }
  return false;
}

function hasLeadingDirective(statements: ts.NodeArray<ts.Statement>, directive: string): boolean {
  for (const stmt of statements) {
    if (ts.isExpressionStatement(stmt) && ts.isStringLiteral(stmt.expression)) {
      if (stmt.expression.text === directive) return true;
      continue;
    }
    break;
  }
  return false;
}

function findInlineServerActions(sf: ts.SourceFile): ts.FunctionLikeDeclarationBase[] {
  const out: ts.FunctionLikeDeclarationBase[] = [];
  const visit = (node: ts.Node): void => {
    if (
      (ts.isFunctionDeclaration(node) ||
        ts.isFunctionExpression(node) ||
        ts.isArrowFunction(node)) &&
      node.body &&
      ts.isBlock(node.body) &&
      hasLeadingDirective(node.body.statements, 'use server')
    ) {
      out.push(node);
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return out;
}

function hasValueServerOnlyImport(sf: ts.SourceFile): boolean {
  for (const stmt of sf.statements) {
    if (
      ts.isImportDeclaration(stmt) &&
      ts.isStringLiteral(stmt.moduleSpecifier) &&
      stmt.moduleSpecifier.text === 'server-only' &&
      !stmt.importClause?.isTypeOnly
    ) {
      return true;
    }
  }
  return false;
}

function collectValueImports(
  sf: ts.SourceFile,
  realFile: string,
  options: ts.CompilerOptions,
  host: ts.ModuleResolutionHost,
  cache: ts.ModuleResolutionCache,
): ResolvedImport[] {
  // Collect all identifier names referenced in runtime (value) positions in this file.
  const valueRefs = collectValuePositionIdentifiers(sf);
  const out: ResolvedImport[] = [];

  for (const stmt of sf.statements) {
    if (ts.isImportDeclaration(stmt) && ts.isStringLiteral(stmt.moduleSpecifier)) {
      const spec = stmt.moduleSpecifier.text;
      if (stmt.importClause?.isTypeOnly) continue;

      if (stmt.importClause) {
        const importedNames: string[] = [];
        if (stmt.importClause.name) importedNames.push(stmt.importClause.name.text);
        const bindings = stmt.importClause.namedBindings;
        if (bindings) {
          if (ts.isNamespaceImport(bindings)) {
            importedNames.push(bindings.name.text);
          } else if (ts.isNamedImports(bindings)) {
            for (const el of bindings.elements) {
              if (!el.isTypeOnly) importedNames.push(el.name.text);
            }
          }
        }
        // If clause had bindings and NONE are referenced in a value position, TypeScript elides the import!
        if (importedNames.length > 0 && importedNames.every((n) => !valueRefs.has(n))) {
          continue;
        }
        if (importedNames.length === 0 && bindings && ts.isNamedImports(bindings) && bindings.elements.length > 0) {
          continue;
        }
      }

      const loc = sf.getLineAndCharacterOfPosition(stmt.getStart(sf));
      const resolved = resolveImportTarget(spec, realFile, options, host, cache);
      out.push({
        specifier: spec,
        targetFile: resolved.targetFile,
        isPackage: resolved.isPackage,
        packageName: resolved.packageName,
        line: loc.line + 1,
        column: loc.character + 1,
      });
    } else if (
      ts.isExportDeclaration(stmt) &&
      !stmt.isTypeOnly &&
      stmt.moduleSpecifier &&
      ts.isStringLiteral(stmt.moduleSpecifier)
    ) {
      if (stmt.exportClause && ts.isNamedExports(stmt.exportClause)) {
        const hasValueExport = stmt.exportClause.elements.some((el) => !el.isTypeOnly);
        if (!hasValueExport) continue;
      }
      const spec = stmt.moduleSpecifier.text;
      const loc = sf.getLineAndCharacterOfPosition(stmt.getStart(sf));
      const resolved = resolveImportTarget(spec, realFile, options, host, cache);
      out.push({
        specifier: spec,
        targetFile: resolved.targetFile,
        isPackage: resolved.isPackage,
        packageName: resolved.packageName,
        line: loc.line + 1,
        column: loc.character + 1,
      });
    }
  }

  return out;
}

function collectValuePositionIdentifiers(sf: ts.SourceFile): Set<string> {
  const refs = new Set<string>();
  const visit = (node: ts.Node): void => {
    // Skip type-only syntactic contexts completely.
    if (
      ts.isTypeNode(node) ||
      ts.isInterfaceDeclaration(node) ||
      ts.isTypeAliasDeclaration(node) ||
      ts.isImportDeclaration(node) ||
      ts.isImportClause(node) ||
      ts.isImportSpecifier(node) ||
      ts.isNamespaceImport(node) ||
      ts.isTypeParameterDeclaration(node)
    ) {
      return;
    }
    if (ts.isExportDeclaration(node) && node.isTypeOnly) return;
    if (ts.isExportSpecifier(node) && node.isTypeOnly) return;
    if (ts.isIdentifier(node)) {
      refs.add(node.text);
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return refs;
}

function resolveImportTarget(
  specifier: string,
  containingFile: string,
  options: ts.CompilerOptions,
  host: ts.ModuleResolutionHost,
  cache: ts.ModuleResolutionCache,
): { targetFile?: string; isPackage: boolean; packageName?: string } {
  const isBare = !specifier.startsWith('.') && !specifier.startsWith('/') && !specifier.startsWith('@/');
  const resolved = ts.resolveModuleName(specifier, containingFile, options, host, cache).resolvedModule;
  if (resolved) {
    const file = safeRealpath(resolved.resolvedFileName);
    if (!resolved.isExternalLibraryImport && !file.includes(`${path.sep}node_modules${path.sep}`)) {
      return { targetFile: file, isPackage: false };
    }
  }
  if (isBare || specifier.startsWith('node:')) {
    return { isPackage: true, packageName: extractPackageName(specifier) };
  }
  // Check if path alias didn't resolve via TS (no tsconfig paths match).
  return { isPackage: false };
}

function extractPackageName(specifier: string): string {
  if (specifier.startsWith('node:')) return specifier;
  if (specifier.startsWith('@')) {
    const parts = specifier.split('/');
    return parts.slice(0, 2).join('/');
  }
  return specifier.split('/')[0] ?? specifier;
}

function computeClientReachability(modules: Map<string, ModuleInfo>): Map<string, string[]> {
  const reachable = new Map<string, string[]>();
  const queue: Array<{ file: string; chain: string[] }> = [];

  for (const mod of modules.values()) {
    if (mod.hasUseClient) {
      const chain = [mod.relPath];
      reachable.set(mod.filePath, chain);
      queue.push({ file: mod.filePath, chain });
    }
  }

  while (queue.length > 0) {
    const { file, chain } = queue.shift()!;
    const mod = modules.get(file);
    if (!mod) continue;

    for (const imp of mod.valueImports) {
      if (!imp.targetFile) continue;
      const targetMod = modules.get(imp.targetFile);
      if (!targetMod) continue;
      // CRITICAL: Next.js compiles imports of `'use server'` modules from client code into RPC proxies.
      if (targetMod.hasUseServer) continue;
      if (reachable.has(targetMod.filePath)) continue;
      const nextChain = [...chain, targetMod.relPath];
      reachable.set(targetMod.filePath, nextChain);
      queue.push({ file: targetMod.filePath, chain: nextChain });
    }
  }

  return reachable;
}

/**
 * A module is a server root when its own body is server code: an App Router route
 * handler, a `'use server'` module, or a module that declares an inline `'use server'`
 * action. Everything else is only server code when a server root reaches it.
 */
export function isServerRoot(mod: ModuleInfo): boolean {
  return mod.isRouteHandler || mod.hasUseServer || mod.inlineServerActions.length > 0;
}

function computeServerReachability(modules: Map<string, ModuleInfo>): Map<string, string[]> {
  const reachable = new Map<string, string[]>();
  const queue: Array<{ file: string; chain: string[] }> = [];

  for (const mod of modules.values()) {
    if (isServerRoot(mod)) {
      const chain = [mod.relPath];
      reachable.set(mod.filePath, chain);
      queue.push({ file: mod.filePath, chain });
    }
  }

  while (queue.length > 0) {
    const { file, chain } = queue.shift()!;
    const mod = modules.get(file);
    if (!mod) continue;

    for (const imp of mod.valueImports) {
      if (!imp.targetFile) continue;
      const targetMod = modules.get(imp.targetFile);
      if (!targetMod) continue;
      // Mirror of the client BFS caveat: a `'use server'` module crosses the boundary
      // as an RPC proxy, and it is a server root in its own right, so its own imports
      // are already covered by the entry seeded above.
      if (targetMod.hasUseServer) continue;
      // The client boundary cuts the other way: a `'use client'` module (and only what
      // it reaches) is browser code, never server code.
      if (targetMod.hasUseClient) continue;
      if (reachable.has(targetMod.filePath)) continue;
      const nextChain = [...chain, targetMod.relPath];
      reachable.set(targetMod.filePath, nextChain);
      queue.push({ file: targetMod.filePath, chain: nextChain });
    }
  }

  return reachable;
}

export interface CalleeChainResult {
  visitedNodes: ts.Node[];
  calleeNames: Set<string>;
  callExpressions: ts.CallExpression[];
  helperChain: string[];
}

/**
 * Walks a function/handler body and follows resolved local project calls up to
 * `maxDepth` (cycle-safe) so custom auth & validation helpers are recognized.
 */
export function collectCalleeChain(
  rootNode: ts.Node,
  checker: ts.TypeChecker,
  projectModules: ReadonlyMap<string, ModuleInfo>,
  maxDepth = 4,
): CalleeChainResult {
  const visitedFnNodes = new Set<ts.Node>([rootNode]);
  const visitedNodes: ts.Node[] = [];
  const calleeNames = new Set<string>();
  const callExpressions: ts.CallExpression[] = [];
  const helperChain: string[] = [];

  const queue: Array<{ node: ts.Node; depth: number }> = [{ node: rootNode, depth: 0 }];

  while (queue.length > 0) {
    const { node, depth } = queue.shift()!;
    visitedNodes.push(node);

    const walk = (n: ts.Node): void => {
      // Do not descend into unrelated nested inline server action bodies inside a client/server component.
      if (
        n !== node &&
        (ts.isFunctionDeclaration(n) || ts.isFunctionExpression(n) || ts.isArrowFunction(n)) &&
        n.body &&
        ts.isBlock(n.body) &&
        hasLeadingDirective(n.body.statements, 'use server')
      ) {
        return;
      }

      if (ts.isCallExpression(n)) {
        callExpressions.push(n);
        const calleeText = extractCalleeText(n.expression);
        if (calleeText) {
          calleeNames.add(calleeText);
          const leaf = calleeText.split('.').pop();
          if (leaf) calleeNames.add(leaf);
        }

        if (depth < maxDepth) {
          const target = resolveLocalCallable(n.expression, checker, projectModules);
          if (target && !visitedFnNodes.has(target.node)) {
            visitedFnNodes.add(target.node);
            if (target.name) helperChain.push(target.name);
            queue.push({ node: target.node, depth: depth + 1 });
          }
        }
      }
      ts.forEachChild(n, walk);
    };

    walk(node);
  }

  return { visitedNodes, calleeNames, callExpressions, helperChain };
}

function resolveLocalCallable(
  expr: ts.Expression,
  checker: ts.TypeChecker,
  projectModules: ReadonlyMap<string, ModuleInfo>,
): { node: ts.Node; name?: string } | null {
  const symRaw = checker.getSymbolAtLocation(expr);
  if (!symRaw) return null;
  const sym = symRaw.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(symRaw) : symRaw;
  const decl = sym.valueDeclaration ?? sym.declarations?.[0];
  if (!decl) return null;
  const fileReal = safeRealpath(decl.getSourceFile().fileName);
  if (!projectModules.has(fileReal)) return null;

  if (ts.isFunctionDeclaration(decl) || ts.isMethodDeclaration(decl)) {
    return { node: decl, name: sym.getName() };
  }
  if (ts.isVariableDeclaration(decl) && decl.initializer) {
    if (ts.isArrowFunction(decl.initializer) || ts.isFunctionExpression(decl.initializer)) {
      return { node: decl.initializer, name: sym.getName() };
    }
    return { node: decl.initializer, name: sym.getName() };
  }
  return null;
}

export function extractCalleeText(expr: ts.Expression): string | null {
  if (ts.isIdentifier(expr)) return expr.text;
  if (ts.isPropertyAccessExpression(expr)) {
    const left = extractCalleeText(expr.expression);
    return left ? `${left}.${expr.name.text}` : expr.name.text;
  }
  if (ts.isCallExpression(expr)) {
    return extractCalleeText(expr.expression);
  }
  return null;
}

export function makeLocation(sf: ts.SourceFile, node: ts.Node, relPath: string): {
  file: string;
  line: number;
  column: number;
  endLine: number;
  endColumn: number;
} {
  const start = sf.getLineAndCharacterOfPosition(node.getStart(sf));
  const end = sf.getLineAndCharacterOfPosition(node.getEnd());
  return {
    file: relPath,
    line: start.line + 1,
    column: start.character + 1,
    endLine: end.line + 1,
    endColumn: end.character + 1,
  };
}

export function makeFingerprint(ruleId: string, relPath: string, line: number, message: string): string {
  return createHash('sha256').update(`${ruleId}\0${relPath}\0${line}\0${message}`).digest('hex').slice(0, 16);
}

export function toPosixRel(rootDir: string, filePath: string): string {
  return path.relative(rootDir, filePath).split(path.sep).join('/');
}

export function safeRealpath(p: string): string {
  try {
    return realpathSync(p);
  } catch {
    return path.resolve(p);
  }
}

export function isExistingFile(p: string): boolean {
  try {
    return statSync(p).isFile();
  } catch {
    return false;
  }
}
