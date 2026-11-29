import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';

const mode = process.env.CRASH_MODE ?? 'startup';

if (mode === 'startup') {
  process.stderr.write('Fatal startup crash in mock-crashing-server\n');
  process.exit(1);
}

const server = new Server(
  { name: 'mock-crashing-server', version: '0.1.0' },
  { capabilities: { tools: {} } },
);

server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: [
    {
      name: 'crash_now',
      description: 'Crashes the server process on invocation.',
      inputSchema: { type: 'object', properties: {} },
    },
  ],
}));

server.setRequestHandler(CallToolRequestSchema, async () => {
  process.stderr.write('Simulated crash during tool execution\n');
  process.exit(1);
});

const transport = new StdioServerTransport();
await server.connect(transport);
