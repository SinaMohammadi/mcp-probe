import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { LocalProjectScanner, MCPProbe } from '@sinamoohammadi/mcp-probe';

// Example 1: Inspect a local MCP Server directly in memory — NO HTTP port and NO subprocess!
const createMyLocalMcpServer = (): Server => {
  const server = new Server(
    { name: 'my-serverless-mcp', version: '1.0.0' },
    { capabilities: { tools: {} } },
  );

  server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: [
      {
        name: 'add_numbers',
        description: 'Adds two numbers together.',
        inputSchema: {
          type: 'object',
          properties: {
            a: { type: 'number', description: 'First number' },
            b: { type: 'number', description: 'Second number' },
          },
          required: ['a', 'b'],
          additionalProperties: false,
        },
        annotations: { readOnlyHint: true, idempotentHint: true },
      },
    ],
  }));

  server.setRequestHandler(CallToolRequestSchema, async (req) => {
    const args = (req.params.arguments ?? {}) as { a: number; b: number };
    return {
      content: [{ type: 'text', text: String(args.a + args.b) }],
    };
  });

  return server;
};

const run = async (): Promise<void> => {
  // 1. Live in-memory inspection with ZERO running server
  const probe = new MCPProbe({
    transport: {
      type: 'in-memory',
      server: createMyLocalMcpServer(),
    },
  });

  try {
    const report = await probe.inspect({ includeHealth: true });
    console.log(probe.formatReport(report, 'terminal'));
  } finally {
    await probe.close();
  }

  // 2. Completely offline static project audit (scans source files & .cursor/mcp.json)
  const scanner = new LocalProjectScanner();
  const scan = await scanner.scan(process.cwd());
  console.log('Static scan findings:', scan.security.summary.totalFindings);
};

void run();
