import http from 'node:http';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import {
  CallToolRequestSchema,
  GetPromptRequestSchema,
  ListPromptsRequestSchema,
  ListResourceTemplatesRequestSchema,
  ListResourcesRequestSchema,
  ListToolsRequestSchema,
  ReadResourceRequestSchema,
} from '@modelcontextprotocol/sdk/types.js';

export const createHealthyServer = (): Server => {
  const server = new Server(
    { name: 'mock-healthy-server', version: '1.2.3' },
    {
      capabilities: {
        tools: { listChanged: false },
        resources: { subscribe: false, listChanged: false },
        prompts: { listChanged: false },
      },
      instructions: 'Healthy mock MCP server for automated testing.',
    },
  );

  server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: [
      {
        name: 'get_weather',
        description: 'Returns deterministic weather data for a given city.',
        inputSchema: {
          type: 'object',
          properties: {
            city: {
              type: 'string',
              description: 'City name to look up weather for.',
              minLength: 1,
            },
            unit: {
              type: 'string',
              description: 'Temperature unit.',
              enum: ['celsius', 'fahrenheit'],
            },
          },
          required: ['city'],
          additionalProperties: false,
        },
        outputSchema: {
          type: 'object',
          properties: {
            city: { type: 'string' },
            temperature: { type: 'number' },
            unit: { type: 'string' },
          },
          required: ['city', 'temperature', 'unit'],
        },
        annotations: {
          readOnlyHint: true,
          destructiveHint: false,
          idempotentHint: true,
        },
      },
      {
        name: 'echo',
        description: 'Echoes back the provided message.',
        inputSchema: {
          type: 'object',
          properties: {
            message: {
              type: 'string',
              description: 'Text to echo.',
            },
          },
          required: ['message'],
        },
        annotations: {
          readOnlyHint: true,
          destructiveHint: false,
        },
      },
    ],
  }));

  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const { name, arguments: args } = request.params;
    const input = args ?? {};

    if (name === 'get_weather') {
      const city = typeof input.city === 'string' ? input.city : '';
      const unit = typeof input.unit === 'string' ? input.unit : 'celsius';
      if (!city) {
        return {
          isError: true,
          content: [{ type: 'text', text: 'Validation error: city is required' }],
        };
      }
      const temperature = unit === 'fahrenheit' ? 68 : 20;
      const payload = { city, temperature, unit };
      return {
        content: [{ type: 'text', text: JSON.stringify(payload) }],
        structuredContent: payload,
      };
    }

    if (name === 'echo') {
      const message = typeof input.message === 'string' ? input.message : '';
      return {
        content: [{ type: 'text', text: `echo: ${message}` }],
      };
    }

    return {
      isError: true,
      content: [{ type: 'text', text: `Unknown tool: ${name}` }],
    };
  });

  server.setRequestHandler(ListResourcesRequestSchema, async () => ({
    resources: [
      {
        name: 'service-status',
        uri: 'status://health',
        description: 'Current service status document.',
        mimeType: 'application/json',
      },
    ],
  }));

  server.setRequestHandler(ListResourceTemplatesRequestSchema, async () => ({
    resourceTemplates: [
      {
        name: 'city-weather-template',
        uriTemplate: 'weather://{city}',
        description: 'Weather document for a city.',
        mimeType: 'application/json',
      },
    ],
  }));

  server.setRequestHandler(ReadResourceRequestSchema, async (request) => ({
    contents: [
      {
        uri: request.params.uri,
        mimeType: 'application/json',
        text: JSON.stringify({ ok: true, uri: request.params.uri }),
      },
    ],
  }));

  server.setRequestHandler(ListPromptsRequestSchema, async () => ({
    prompts: [
      {
        name: 'summarize_weather',
        description: 'Summarizes weather for a target city.',
        arguments: [
          { name: 'city', description: 'Target city', required: true },
          { name: 'tone', description: 'Output tone', required: false },
        ],
      },
    ],
  }));

  server.setRequestHandler(GetPromptRequestSchema, async (request) => ({
    description: 'Weather summary prompt',
    messages: [
      {
        role: 'user',
        content: {
          type: 'text',
          text: `Summarize weather for ${request.params.arguments?.city ?? 'unknown'}.`,
        },
      },
    ],
  }));

  return server;
};

export const startHealthyHttpServer = async (
  port = 0,
): Promise<{ url: string; close: () => Promise<void> }> => {
  const httpServer = http.createServer((req, res) => {
    void (async () => {
      if (req.url !== '/mcp') {
        res.statusCode = 404;
        res.end('Not found');
        return;
      }

      const mcpServer = createHealthyServer();
      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: undefined,
      });
      await mcpServer.connect(transport);
      await transport.handleRequest(req, res);
      res.on('close', () => {
        void transport.close();
        void mcpServer.close();
      });
    })();
  });

  await new Promise<void>((resolve) => {
    httpServer.listen(port, '127.0.0.1', () => {
      resolve();
    });
  });

  const address = httpServer.address();
  const actualPort = typeof address === 'object' && address ? address.port : port;
  return {
    url: `http://127.0.0.1:${actualPort}/mcp`,
    close: () =>
      new Promise<void>((resolve, reject) => {
        httpServer.close((err) => {
          if (err) {
            reject(err);
          } else {
            resolve();
          }
        });
      }),
  };
};

// Direct CLI execution for STDIO integration tests
const isMain = process.argv[1]?.endsWith('healthy-server.ts') || process.argv[1]?.endsWith('healthy-server.js');
if (isMain) {
  const server = createHealthyServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
}
