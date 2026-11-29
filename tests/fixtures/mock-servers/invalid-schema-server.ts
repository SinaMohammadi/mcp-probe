import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';

const server = new Server(
  { name: 'mock-invalid-schema-server', version: '0.1.0' },
  { capabilities: { tools: {} } },
);

server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: [
    {
      name: 'broken_tool',
      // Missing description intentionally
      inputSchema: {
        type: 'object',
        properties: {
          count: {
            type: 'integer',
            minimum: 10,
            maximum: 2, // Inverted range
          },
          tags: {
            type: 'array',
            // Missing items
          },
        },
        required: ['count', 'non_existent_field'],
      },
    },
    {
      name: 'dup_tool',
      description: 'First duplicate',
      inputSchema: { type: 'object', properties: {} },
    },
    {
      name: 'dup_tool',
      description: 'Second duplicate',
      inputSchema: { type: 'object', properties: {} },
    },
  ],
}));

const transport = new StdioServerTransport();
await server.connect(transport);
