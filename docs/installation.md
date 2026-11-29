# Installation Guide

## Prerequisites

- **Node.js 20.0.0 or higher** (Node.js 20 LTS or Node.js 22 LTS recommended)
- **npm**, **pnpm**, or **yarn**

## Install Globally (CLI)

```bash
npm install -g mcp-probe
mcp-probe version
```

## Install Locally in a Project (CLI + Programmatic API)

```bash
npm install --save-dev mcp-probe
```

## Run Without Installing

```bash
npx mcp-probe inspect --transport stdio --command node --args server.js
```

## TypeScript Support

`mcp-probe` ships native `.d.ts` declarations and ESM exports (`"type": "module"`). Ensure your `tsconfig.json` uses `"moduleResolution": "NodeNext"` or `"Bundler"`.
