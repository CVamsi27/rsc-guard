# rsc-guard

Type-aware security gate for **Next.js App Router**, **React Server Components (RSC)**, and **Server Actions** with **SARIF 2.1.0** output for GitHub Code Scanning.

Unlike regex linters, `rsc-guard` runs the real TypeScript compiler (`ts.createProgram` + `ts.TypeChecker`) against your `tsconfig.json` (including `@/*` path aliases) to inspect the **actual resolved type** of every prop crossing the Server → Client boundary and trace custom auth helpers across a depth-4 call graph.

## Quickstart

```bash
# Scan the current Next.js project
npx @veillelabs/rsc-guard scan

# Scan a directory and output SARIF 2.1.0 for GitHub Code Scanning
npx @veillelabs/rsc-guard scan . --format sarif > rsc-guard.sarif

# List all rules and default severities
npx @veillelabs/rsc-guard rules
```

## CLI Flags

- `rsc-guard scan [dir]` (default: current directory)
- `--format, -f <terminal|json|sarif|markdown>` (default: `terminal`)
- `--fail-on <error|warning|none>` (default: `error`)
- `--config <path>` — path to `rsc-guard.config.json`
- `--include-tests` — include `*.test.*` / `*.spec.*` files

Exit codes: `0` pass, `1` finding at or above `--fail-on`, `2` usage or runtime error.

## GitHub Actions (Code Scanning / SARIF)

```yaml
name: RSC Security Gate
on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  rsc-guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - run: npx @veillelabs/rsc-guard scan . --format sarif > rsc-guard.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: rsc-guard.sarif
```

## Rules

- **`rsc/prop-over-serialization`** (`error`) — catches full ORM/user records containing `passwordHash`, `accessToken`, `apiKey`, `ssn`, etc. passed to `'use client'` components even when the child prop type is narrowed.
- **`action/missing-auth`** (`error`) — catches mutating `'use server'` actions without an auth check (supports NextAuth/Auth.js, Clerk, Better Auth, Lucia, Supabase `getUser`, Kinde, Iron Session, `next-safe-action` factories, and custom helpers up to depth 4).
- **`action/supabase-get-session`** (`error`) — catches server code calling `.auth.getSession()` without `.auth.getUser()` / `.auth.getClaims()`. "Server code" means route handlers, `'use server'` modules, and modules with inline server actions, plus the modules they import — browser-only modules are out of scope.
- **`action/missing-input-validation`** (`warning`) — warns on parameterized mutating Server Actions without schema validation.
- **`boundary/server-module-in-client`** (`error`) — traces transitive value imports from `'use client'` to `server-only`, DB/server SDKs, or non-public `process.env.*` (ignoring type-only imports and stopping at `'use server'` RPC boundaries).
- **`boundary/public-env-secret`** (`error`) — catches secret-looking `NEXT_PUBLIC_*` / `VITE_*` variable names in code, `next.config.*`, and `.env*` files (never prints values).
- **`route/missing-auth`** (`error`) — catches mutating `app/**/route.ts` handlers lacking auth or webhook/cron signature checks.
- **`config/source-maps`** (`warning`) — flags `productionBrowserSourceMaps: true` in `next.config.*`.

## Configuration & Suppressions

Scan a directory containing JavaScript or TypeScript sources. The scanner includes `.mts` and `.cts` files, skips declaration files, and excludes test files unless you pass `--include-tests` or set `includeTests` to `true`.

Create `rsc-guard.config.json` in your project root. All fields are optional. Use arrays of strings for paths, helper names and field names. Rule levels are `off`, `warning` and `error`. Invalid values, unknown settings and unknown rule IDs stop the scan with exit code 2. An optional `$schema` entry is ignored.

```json
{
  "exclude": ["legacy/**"],
  "includeTests": false,
  "authFunctions": ["ensureTenantAccess"],
  "validationFunctions": ["parsePayload"],
  "sensitiveFields": ["internalSecret"],
  "ignoredSensitiveFields": [],
  "rules": {
    "action/missing-input-validation": "error"
  }
}
```

Directory exclusions such as `**/generated/` and `**/generated` match the same folders at the root and in nested projects.

Use a comment on the same line or a next-line comment to suppress an individual finding. RSC Guard recognizes JSX comments and ignores directive text inside strings or rendered JSX text.

```ts
// rsc-guard-ignore-next-line action/missing-auth: public lead capture form
export async function submitLead(data: FormData) { ... }
```

## License

MIT
