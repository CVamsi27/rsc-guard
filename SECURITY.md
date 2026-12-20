# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Please report security vulnerabilities privately via GitHub Security Advisories at
<https://github.com/CVamsi27/rsc-guard/security/advisories/new> rather than opening a public issue.

## Scope & Threat Model

`rsc-guard` performs read-only static analysis using the TypeScript compiler API (`noEmit: true`).

- It never executes project code or package lifecycle scripts.
- When scanning `.env*` files for exposed `NEXT_PUBLIC_*` / `VITE_*` variable names, `rsc-guard` parses ONLY variable names and never reads, prints, or emits secret values.
