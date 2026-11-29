# Contributing to mcp-probe

Thank you for your interest in contributing to `mcp-probe`!

## Requirements

- Node.js 20+ (LTS recommended)
- npm 10+

## Development Setup

```bash
npm install
npm run typecheck
npm run lint
npm run test
npm run build
```

## Architecture & Coding Standards

- Follow strict TypeScript (`tsconfig.json`) and ESM imports with `.js` extensions on relative paths.
- Keep modules cohesive, small, and dependency-inverted so unit tests remain fast and deterministic.
- Never invent MCP protocol capabilities; verify behavior against `@modelcontextprotocol/sdk` and the official MCP specification.
- Never execute arbitrary shell commands (`shell: true`) or silently invoke destructive MCP tools.
- Every security rule must provide structured `evidence`, `confidence`, `classification`, `remediation`, and `falsePositiveNotes` where heuristics apply.

## Pull Request Checklist

1. Add or update unit and integration tests in `tests/`.
2. Run `npm run typecheck && npm run lint && npm run test:coverage && npm run build`.
3. Add a Changeset via `npx changeset` for user-facing changes.
4. Update relevant documentation in `docs/` and `README.md`.
