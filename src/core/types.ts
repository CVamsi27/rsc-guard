export type Severity = 'error' | 'warning';

export type RuleLevel = 'off' | Severity;

export type RuleId =
  | 'rsc/prop-over-serialization'
  | 'action/missing-auth'
  | 'action/supabase-get-session'
  | 'action/missing-input-validation'
  | 'boundary/server-module-in-client'
  | 'boundary/public-env-secret'
  | 'route/missing-auth'
  | 'config/source-maps';

export type OutputFormat = 'terminal' | 'json' | 'sarif' | 'markdown';

export type FailOnThreshold = 'error' | 'warning' | 'none';

export interface RuleDefinition {
  id: RuleId;
  defaultSeverity: Severity;
  title: string;
  description: string;
  helpUri: string;
}

export interface Location {
  file: string;
  line: number;
  column: number;
  endLine?: number;
  endColumn?: number;
}

export interface Finding {
  ruleId: RuleId;
  severity: Severity;
  message: string;
  location: Location;
  evidence?: string;
  fix?: string;
  chain?: string[];
  fingerprint: string;
}

export interface GuardConfig {
  exclude: string[];
  includeTests: boolean;
  authFunctions: string[];
  validationFunctions: string[];
  sensitiveFields: string[];
  ignoredSensitiveFields: string[];
  rules: Partial<Record<RuleId, RuleLevel>>;
}

export interface ScanStats {
  filesScanned: number;
  clientModules: number;
  serverActionModules: number;
  routeHandlers: number;
  errorCount: number;
  warningCount: number;
  suppressedCount: number;
  durationMs: number;
}

export interface ScanResult {
  rootDir: string;
  failOn: FailOnThreshold;
  ok: boolean;
  findings: Finding[];
  stats: ScanStats;
  rules: RuleDefinition[];
}

export const RULE_DEFINITIONS: readonly RuleDefinition[] = [
  {
    id: 'rsc/prop-over-serialization',
    defaultSeverity: 'error',
    title: 'Sensitive fields serialized to Client Component',
    description:
      'Detects Server Components passing resolved TypeScript types containing sensitive fields (e.g., passwordHash, accessToken, apiKey, ssn) to a "use client" component, even when the child prop type is narrowed.',
    helpUri: 'https://github.com/CVamsi27/rsc-guard#rules',
  },
  {
    id: 'action/missing-auth',
    defaultSeverity: 'error',
    title: 'Server Action mutates state without auth check',
    description:
      'Detects exported or inline "use server" actions reaching a mutating sink (database write, filesystem write, email, billing, or cookie mutation) without reaching an authentication/authorization check within call depth 4.',
    helpUri: 'https://github.com/CVamsi27/rsc-guard#rules',
  },
  {
    id: 'action/supabase-get-session',
    defaultSeverity: 'error',
    title: 'Insecure Supabase auth.getSession() in server code',
    description:
      'Detects server code calling .auth.getSession() without .auth.getUser() or .auth.getClaims() to verify the JWT with Supabase Auth.',
    helpUri: 'https://github.com/CVamsi27/rsc-guard#rules',
  },
  {
    id: 'action/missing-input-validation',
    defaultSeverity: 'warning',
    title: 'Server Action mutates state without input validation',
    description:
      'Warns when a parameterized "use server" action reaches a mutating sink without schema validation (Zod, Valibot, Yup, ArkType, next-safe-action, etc.).',
    helpUri: 'https://github.com/CVamsi27/rsc-guard#rules',
  },
  {
    id: 'boundary/server-module-in-client',
    defaultSeverity: 'error',
    title: 'Server-only module or env var reachable from Client Component',
    description:
      'Detects transitive value imports from "use client" modules to server-only, server database/SDK packages, or non-public process.env variables (stopping at "use server" RPC boundaries).',
    helpUri: 'https://github.com/CVamsi27/rsc-guard#rules',
  },
  {
    id: 'boundary/public-env-secret',
    defaultSeverity: 'error',
    title: 'Secret-like variable exposed via public env prefix',
    description:
      'Detects NEXT_PUBLIC_* or VITE_* variable names indicating secrets in source code, next.config.*, or .env* files (never printing values).',
    helpUri: 'https://github.com/CVamsi27/rsc-guard#rules',
  },
  {
    id: 'route/missing-auth',
    defaultSeverity: 'error',
    title: 'Mutating Route Handler lacks auth or signature check',
    description:
      'Detects App Router POST/PUT/PATCH/DELETE handlers reaching mutating sinks without authentication or webhook/cron signature verification.',
    helpUri: 'https://github.com/CVamsi27/rsc-guard#rules',
  },
  {
    id: 'config/source-maps',
    defaultSeverity: 'warning',
    title: 'Production browser source maps enabled',
    description:
      'Warns when next.config.* sets productionBrowserSourceMaps: true, which exposes server-adjacent client source code in production bundles.',
    helpUri: 'https://github.com/CVamsi27/rsc-guard#rules',
  },
];

export const DEFAULT_CONFIG: GuardConfig = {
  exclude: [],
  includeTests: false,
  authFunctions: [],
  validationFunctions: [],
  sensitiveFields: [],
  ignoredSensitiveFields: [],
  rules: {},
};
