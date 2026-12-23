# rsc-guard Specification

## Purpose

`rsc-guard` is a type-aware static security gate for Next.js App Router, React Server Components (RSC), and Server Actions. It loads the project's real `tsconfig.json` via the TypeScript compiler API (`ts.createProgram` + `ts.TypeChecker`), builds a value-only resolved import graph and depth-4 call graph, and emits terminal, JSON, Markdown, or **SARIF 2.1.0** findings for GitHub Code Scanning.

## Layered Architecture

- `src/core/`: Types, config & inline suppression loader, TS `ProjectContext` boundary/call graph, and scan orchestrator. Cannot import `rules`, `report`, or `cli`.
- `src/rules/`: Individual security rule implementations. Cannot import `report` or `cli`.
- `src/report/`: Terminal, JSON, Markdown, and SARIF 2.1.0 formatters. Cannot import `rules` or `cli`.
- `src/cli/`: Argument parsing and CLI exit codes (`0` pass, `1` finding at/above `--fail-on`, `2` usage/runtime error).

## Rules

| Rule ID | Default Severity | What It Catches |
| --- | --- | --- |
| `rsc/prop-over-serialization` | `error` | Server Component passing a resolved type containing sensitive fields (e.g. `passwordHash`, `accessToken`, `apiKey`, `ssn`) into a `'use client'` component — even when the child prop type is narrowed! |
| `action/missing-auth` | `error` | `'use server'` action reaching a mutating sink (DB write, FS write, email, cookie set, billing mutation) without reaching an auth guard within depth 4. |
| `action/supabase-get-session` | `error` | Server-reachable code (route handlers, `'use server'` modules, modules with inline server actions, and the modules they import) calling `.auth.getSession()` without `.auth.getUser()` or `.auth.getClaims()`. |
| `action/missing-input-validation` | `warning` | Parameterized `'use server'` action performing mutations without schema validation (`zod`, `valibot`, `yup`, `next-safe-action`, etc.). |
| `boundary/server-module-in-client` | `error` | Transitive value import of `server-only`, server DB/SDK packages, or non-public `process.env.*` reachable from `'use client'` (stopping at `'use server'` RPC edges). |
| `boundary/public-env-secret` | `error` | `NEXT_PUBLIC_*` / `VITE_*` variable names containing secret indicators in source code, `next.config.*`, or `.env*` variable names (never printing values). |
| `route/missing-auth` | `error` | Mutating App Router `route.ts` handler (`POST`/`PUT`/`PATCH`/`DELETE`) performing mutations without auth or webhook/cron signature verification. |
| `config/source-maps` | `warning` | `productionBrowserSourceMaps: true` in `next.config.*`. |

## Suppressions

- Inline comment: `// rsc-guard-ignore <rule-id>: <reason>` or `// rsc-guard-ignore-next-line <rule-id>: <reason>` (also JSX `{/* rsc-guard-ignore ... */}`).
- Project config: `rsc-guard.config.json` with `exclude`, `includeTests`, `authFunctions`, `validationFunctions`, `sensitiveFields`, `ignoredSensitiveFields`, and `rules`.
