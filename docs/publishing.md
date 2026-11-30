# Publish from this machine

`@sinamoohammadi/mcp-probe` is published from your computer with pnpm. GitHub Actions does not publish it.

Two commands:

| Command | What it does |
| --- | --- |
| `pnpm release:check` | Typecheck, lint, test, and build. Nothing is uploaded. |
| `pnpm release` | Runs that same check, then publishes the current version to npm. |

`pnpm release` calls `pnpm publish`. npm runs `prepublishOnly` before upload, and that script is `pnpm run release:check`.

## Before publishing

1. Commit the work you want in the release. `dist/` is built during the check and is not committed.
2. Check the current published version on npm:

```bash
npm view @sinamoohammadi/mcp-probe name version
```

3. Log in to npm on this machine. Use an account with two-factor authentication.

```bash
pnpm login
```

4. From `D:\project\mcp-probe`:

```bash
pnpm install
pnpm release:check
pnpm release
```

Run `pnpm release:check` first when you want to see failures without uploading. `pnpm release` checks again, then uploads the current version.

## After it is on npm

```bash
npm view @sinamoohammadi/mcp-probe version
npx @sinamoohammadi/mcp-probe version
```

## The next version

1. Add a changeset and apply it locally. This bumps `package.json` and `CHANGELOG.md`. It does not publish.

```bash
pnpm changeset
pnpm version-packages
```

2. Commit the version bump.
3. Publish that version from this machine:

```bash
pnpm release
```

Use a patch bump for fixes, a minor bump for new commands, and a major bump for a breaking CLI or API change.

## Do not publish if

- `pnpm release:check` fails.
- `npm view @sinamoohammadi/mcp-probe` shows a package you do not own.
- A `.env` or a report file is staged.
- You are not logged in (`pnpm whoami` fails).
