import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';

const defaultDelayMs = Number(process.env.MOCK_DELAY_MS ?? '150');

const server = new Server(
  { name: 'mock-slow-server', version: '1.0.0' },
  { capabilities: { tools: {} } },
);

server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: [
    {
      name: 'slow_op',
      description: 'Waits for a configurable delay before responding.',
      inputSchema: {
        type: 'object',
        properties: {
          delayMs: {
            type: 'number',
            description: 'Delay in milliseconds',
          },
        },
      },
      annotations: { readOnlyHint: true },
    },
  ],
}));

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const args = (request.params.arguments ?? {}) as { delayMs?: number };
  const delay = typeof args.delayMs === 'number' ? args.delayMs : defaultDelayMs;
  await new Promise((resolve) => setTimeout(resolve, delay));
  return {
    content: [{ type: 'text', text: `completed after ${delay}ms` }],
  };
});

const transport = new StdioServerTransport();
await server.connect(transport);
