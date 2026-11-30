# Installation Guide

## Prerequisites

- **Node.js 20.0.0 or higher** (Node.js 20 LTS or Node.js 22 LTS recommended)
- **npm**, **pnpm**, or **yarn**

## Install in Your Project (CLI + Programmatic API)

```bash
npm i @sinamoohammadi/mcp-probe
# or as a dev dependency
npm i -D @sinamoohammadi/mcp-probe
```

With pnpm or yarn:

```bash
pnpm add -D @sinamoohammadi/mcp-probe
yarn add -D @sinamoohammadi/mcp-probe
```

## Install Globally (CLI)

```bash
npm i -g @sinamoohammadi/mcp-probe
mcp-probe version
```

## Run Without Installing

```bash
npx @sinamoohammadi/mcp-probe inspect --transport stdio --command node --args server.js
npx @sinamoohammadi/mcp-probe scan ./my-mcp-project
```

## TypeScript Support

`@sinamoohammadi/mcp-probe` ships native `.d.ts` declarations and ESM exports (`"type": "module"`). Ensure your `tsconfig.json` uses `"moduleResolution": "NodeNext"` or `"Bundler"`.
