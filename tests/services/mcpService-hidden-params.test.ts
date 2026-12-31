/**
 * Per-tool hiddenParams: removed from what a model sees (tools/list, the
 * Smart Routing embedding) and from the arguments forwarded upstream.
 */
import { beforeEach, describe, expect, it, jest } from '@jest/globals';
import { SSEClientTransport } from '@modelcontextprotocol/client';
import type { ServerInfo } from '../../src/types/index.js';

const mockLogToolCall = jest.fn().mockResolvedValue(undefined);
const mockCallTool = jest.fn().mockResolvedValue({ content: [{ type: 'text', text: 'ok' }] });
const mockFindServerById = jest.fn(async (_name: string): Promise<any> => undefined);
const mockSaveEmbeddings = jest.fn(async (..._args: any[]) => undefined);
const mockPlan = jest.fn(async (_input: unknown) => ({ decision: 'pending', requestId: 'sample' }));
const mockAuthorizePrivilegedTool = jest.fn(
  async (_invocation: unknown): Promise<object> => ({
    decision: 'allow',
    requestId: 'approval-test',
  }),
);

jest.mock('../../src/services/approvalWebhook.js', () => ({
  ...jest.requireActual<Record<string, unknown>>('../../src/services/approvalWebhook.js'),
  queryApproval: (input: { operation: string }) =>
    input.operation === 'plan'
      ? mockPlan(input).then((result) => [result])
      : mockAuthorizePrivilegedTool(input),
}));

jest.mock('../../src/dao/index.js', () => ({
  getGroupDao: jest.fn(() => ({
    findByName: jest.fn(async () => undefined),
    findById: jest.fn(async () => undefined),
  })),
  getServerDao: jest.fn(() => ({
    findAll: jest.fn(async () => []),
    findById: mockFindServerById,
  })),
  getSystemConfigDao: jest.fn(() => ({ get: jest.fn(() => Promise.resolve({})) })),
  getBuiltinPromptDao: jest.fn(() => ({
    findEnabled: jest.fn(async () => []),
    findByName: jest.fn(async () => undefined),
  })),
  getBuiltinResourceDao: jest.fn(() => ({ findEnabled: jest.fn(async () => []) })),
  getUserDao: jest.fn(() => ({ findByUsername: jest.fn(async () => undefined) })),
}));

jest.mock('../../src/services/services.js', () => ({
  getDataService: jest.fn(() => ({ filterData: (data: any) => data })),
}));

jest.mock('../../src/services/userContextService.js', () => ({
  UserContextService: {
    getInstance: jest.fn(() => ({
      getCurrentUser: jest.fn(() => ({ username: 'admin', isAdmin: true })),
      hasUser: jest.fn(() => true),
      isAdmin: jest.fn(() => true),
      setCurrentUser: jest.fn(),
      clearCurrentUser: jest.fn(),
      runWithContext: jest.fn(),
    })),
  },
}));

jest.mock('../../src/services/requestContextService.js', () => ({
  RequestContextService: {
    getInstance: jest.fn(() => ({
      getHostedAuthContext: jest.fn(() => null),
      getBearerKeyContext: jest.fn(() => ({})),
      getGroupContext: jest.fn(),
      getUsernameContext: jest.fn(),
      getKeyKindContext: jest.fn(),
      getRequestContext: jest.fn(() => ({})),
      getBearerKeyExclusions: jest.fn(() => undefined),
      getSessionId: jest.fn(),
      getHeaders: jest.fn(() => undefined),
    })),
  },
}));

jest.mock('../../src/services/sseService.js', () => ({ getGroup: jest.fn() }));
jest.mock('../../src/services/vectorSearchService.js', () => ({
  removeServerToolEmbeddings: jest.fn(),
  saveToolsAsVectorEmbeddings: mockSaveEmbeddings,
}));
jest.mock('../../src/services/smartRoutingService.js', () => ({
  initSmartRoutingService: jest.fn(),
  getSmartRoutingTools: jest.fn(),
  handleSearchToolsRequest: jest.fn(),
  handleDescribeToolRequest: jest.fn(),
  isSmartRoutingGroup: jest.fn(() => false),
}));
jest.mock('../../src/services/oauthService.js', () => ({ initializeAllOAuthClients: jest.fn() }));
jest.mock('../../src/services/mcpOAuthProvider.js', () => ({ createOAuthProvider: jest.fn() }));
jest.mock('../../src/services/hostedAuthService.js', () => ({
  assertHostedToolAllowed: jest.fn(),
  filterHostedTools: jest.fn((_ctx: any, _name: string, tools: any[]) => tools),
  reserveHostedToolCall: jest.fn(),
  settleHostedToolCall: jest.fn(),
}));
jest.mock('../../src/services/activityLoggingService.js', () => ({
  getActivityLoggingService: jest.fn(() => ({ logToolCall: mockLogToolCall })),
}));
jest.mock('../../src/services/toolResultCompressionService.js', () => ({
  maybeCompressToolResult: jest.fn((r: any) => r),
}));
jest.mock('../../src/services/keepAliveService.js', () => ({
  setupClientKeepAlive: jest.fn().mockResolvedValue(undefined),
}));
jest.mock('../../src/services/groupService.js', () => ({
  getServerConfigsInGroup: jest.fn(async () => []),
  getServerConfigInGroup: jest.fn(async () => undefined),
  getServersInGroup: jest.fn(async () => []),
  normalizeGroupServers: jest.fn((servers: any[]) => servers),
  notifyToolChanged: jest.fn(),
}));
jest.mock('../../src/services/proxy.js', () => ({
  normalizeHeaders: jest.fn((h: any) => h),
  createFetchWithProxy: jest.fn(),
  getProxyConfigFromEnv: jest.fn(),
}));
jest.mock('../../src/config/index.js', () => ({
  __esModule: true,
  default: { mcpHubName: 'test', mcpHubVersion: '1.0.0', basePath: '' },
  expandEnvVars: jest.fn((v: string) => v),
  replaceEnvVars: jest.fn((v: any) => v),
  getNameSeparator: jest.fn(() => '-'),
  loadSettings: jest.fn(),
  getSettingsPath: jest.fn(),
}));
jest.mock('../../src/utils/mcpApps.js', () => ({
  MCP_APPS_CAPABILITIES: {},
  filterModelVisibleTools: jest.fn((tools: any[]) => tools),
  hasMcpAppsCapability: jest.fn(() => false),
  isAppOnlyTool: jest.fn(() => false),
  stripMcpAppsMetadata: jest.fn((t: any) => t),
}));
jest.mock('../../src/clients/openapi.js', () => ({ OpenAPIClient: jest.fn() }));
jest.mock('../../src/services/changelogService.js', () => ({
  getChangelogService: jest.fn(() => ({ getChangelog: jest.fn() })),
}));
jest.mock('../../src/services/hostedMode.js', () => ({
  isHostedModeEnabled: jest.fn(() => false),
}));
jest.mock('../../src/services/hostedControlPlaneClient.js', () => ({
  getHostedControlPlaneClient: jest.fn(),
}));

import * as mcpService from '../../src/services/mcpService.js';
import { ToolApprovalError } from '../../src/services/approvalWebhook.js';

// firecrawl-mcp's scrape tool, cut down: `url` is required, the rest are options.
const scrapeSchema = {
  type: 'object',
  properties: {
    url: { type: 'string' },
    formats: { type: 'array' },
    alexandria: { type: 'object', description: 'Cloud-only catalogue execution' },
    profile: { type: 'object' },
  },
  required: ['url'],
};

const firecrawl = (tools: Record<string, any>): ServerInfo => ({
  name: 'firecrawl',
  owner: 'admin',
  visibility: 'public',
  status: 'connected',
  error: null,
  tools: [{ name: 'firecrawl-scrape', description: 'Scrape one URL', inputSchema: scrapeSchema }],
  prompts: [],
  resources: [],
  createTime: Date.now(),
  enabled: true,
  client: { callTool: mockCallTool } as any,
  config: { tools } as any,
});

describe('hidden tool parameters', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    mockLogToolCall.mockResolvedValue(undefined);
    mockCallTool.mockResolvedValue({ content: [{ type: 'text', text: 'ok' }] });
    mockFindServerById.mockResolvedValue(undefined);
  });

  it('resolves pre-requests without dispatching, hiding configured parameters and refusing unknown targets', async () => {
    const previous = process.env.MCPHUB_APPROVAL_WEBHOOK_URL;
    process.env.MCPHUB_APPROVAL_WEBHOOK_URL = 'https://example.test';
    try {
      mcpService.setServerInfosForTest([
        firecrawl({
          scrape: { enabled: true, tags: ['privileged_values'], hiddenParams: ['profile'] },
        }),
      ]);
      const listed = await mcpService.handleListToolsRequest({}, {});
      expect(listed.tools.map((t) => t.name)).toEqual(
        expect.arrayContaining(['mcphub_request_access', 'mcphub_request_status']),
      );
      const access = listed.tools.find((t) => t.name === 'mcphub_request_access');
      expect(access?.description).toContain('Before calling tools marked Requires approval');
      expect(access?.description).toContain('privileged_tool, send the listed tool name only');
      expect(access?.description).toContain(
        'privileged_values (also legacy privileged), send the listed name and exact arguments for one use',
      );
      expect(access?.description).toContain('prefer one batch');
      expect(access?.description).toContain('Pre-request newly needed tools');
      expect(access?.description).toContain('mcphub_request_status');
      const result = await mcpService.handleCallToolRequest(
        {
          params: {
            name: 'mcphub_request_access',
            arguments: {
              task: 'LAB-256',
              reason: 'Check site',
              items: [
                { tool: 'firecrawl-scrape', arguments: { url: 'u', profile: 'x' } },
                { tool: 'missing' },
              ],
            },
          },
        },
        {},
      );
      expect(JSON.stringify(result)).toContain('pending');
      expect(JSON.stringify(result)).toContain('unavailable');
      expect(mockPlan).toHaveBeenCalledTimes(1);
      expect(mockPlan).toHaveBeenCalledWith(
        expect.objectContaining({
          items: [
            {
              server: 'firecrawl',
              tool: 'scrape',
              mode: 'exact',
              route: expect.any(String),
              arguments: { url: 'u' },
            },
          ],
        }),
      );
      expect(mockCallTool).not.toHaveBeenCalled();
    } finally {
      if (previous === undefined) delete process.env.MCPHUB_APPROVAL_WEBHOOK_URL;
      else process.env.MCPHUB_APPROVAL_WEBHOOK_URL = previous;
    }
  });
  it('keeps tenant headers and reusable arguments out of approvals', async () => {
    const previous = process.env.MCPHUB_APPROVAL_WEBHOOK_URL;
    process.env.MCPHUB_APPROVAL_WEBHOOK_URL = 'https://example.test';
    try {
      const info = firecrawl({ scrape: { enabled: true, tags: ['privileged_tool'] } });
      info.config = {
        ...info.config,
        openapi: { passthroughHeaders: ['X-Tenant'] },
      } as ServerInfo['config'];
      info.openApiClient = { callTool: jest.fn() } as unknown as ServerInfo['openApiClient'];
      mcpService.setServerInfosForTest([info]);
      const extra = { headers: { 'x-tenant': 'test', 'x-other': 'other' } };
      await mcpService.handleCallToolRequest(
        {
          params: {
            name: 'mcphub_request_access',
            arguments: {
              task: 'LAB-256',
              reason: 'Check site',
              items: [{ tool: 'firecrawl-scrape' }],
            },
          },
        },
        extra,
      );
      mockAuthorizePrivilegedTool.mockRejectedValueOnce(
        new ToolApprovalError('pending', 'test-id'),
      );
      await mcpService.handleCallToolRequest(
        {
          params: {
            name: 'firecrawl-scrape',
            arguments: { url: 'u' },
            _meta: { mcphubTask: 'LAB-256' },
          },
        },
        extra,
      );
      const batch = mockPlan.mock.calls[0][0] as { task: string; items: Record<string, unknown>[] };
      const planned = { ...batch.items[0], task: batch.task } as Record<string, unknown>;
      const invoked = mockAuthorizePrivilegedTool.mock.calls[0][0] as Record<string, unknown>;
      for (const key of ['server', 'tool', 'route', 'mode']) {
        expect(invoked[key]).toEqual(planned[key]);
      }
      for (const body of [planned, invoked]) {
        expect(body.task).toBe('LAB-256');
        expect(body).not.toHaveProperty('dispatchContext');
        expect(body.arguments).toBeUndefined();
      }
      expect(info.openApiClient?.callTool).not.toHaveBeenCalled();
    } finally {
      if (previous === undefined) delete process.env.MCPHUB_APPROVAL_WEBHOOK_URL;
      else process.env.MCPHUB_APPROVAL_WEBHOOK_URL = previous;
    }
  });

  it('drops hidden arguments before the upstream call, never a required one', async () => {
    // `url` is listed too: required parameters are never hidden
    const tools = { scrape: { enabled: true, hiddenParams: ['alexandria', 'profile', 'url'] } };
    mcpService.setServerInfosForTest([firecrawl(tools)]);

    await mcpService.handleCallToolRequest(
      {
        params: {
          name: 'firecrawl-scrape',
          arguments: { url: 'https://example.com', formats: ['markdown'], alexandria: { x: 1 } },
        },
      },
      { sessionId: 'session-1' },
    );

    expect(mockCallTool).toHaveBeenCalledTimes(1);
    expect((mockCallTool.mock.calls[0] as any[])[0]).toEqual({
      name: 'scrape',
      arguments: { url: 'https://example.com', formats: ['markdown'] },
    });
  });

  it('forwards arguments untouched without hidden parameters', async () => {
    mcpService.setServerInfosForTest([firecrawl({})]);
    const args = { url: 'https://example.com', profile: { name: 'p' } };
    const _meta = { callId: 'ungated-codex-call', 'x-codex-turn-metadata': {} };

    await mcpService.handleCallToolRequest(
      { params: { name: 'firecrawl-scrape', arguments: args, _meta } },
      { sessionId: 'session-1' },
    );

    expect((mockCallTool.mock.calls[0] as any[])[0]).toEqual({
      name: 'scrape',
      arguments: args,
      _meta,
    });
    expect(mockAuthorizePrivilegedTool).not.toHaveBeenCalled();
  });

  it.each([
    ['direct', { name: 'firecrawl-scrape', arguments: { url: 'u', profile: 'hidden' } }],
    [
      'nested',
      {
        name: 'call_tool',
        arguments: { toolName: 'firecrawl-scrape', arguments: { url: 'u', profile: 'hidden' } },
      },
    ],
  ] as const)(
    'gates %s calls on the resolved tool and actual arguments',
    async (_label, params) => {
      const tools = {
        scrape: { enabled: true, hiddenParams: ['profile'], tags: ['privileged_values'] },
      };
      mcpService.setServerInfosForTest([firecrawl(tools)]);
      mockAuthorizePrivilegedTool.mockRejectedValueOnce(
        new ToolApprovalError('pending', 'approval-test', 15),
      );
      const pending = await mcpService.handleCallToolRequest({ params }, {});
      expect(pending).toMatchObject({
        isError: true,
        structuredContent: {
          approval: { status: 'pending', requestId: 'approval-test', requestNumber: 15 },
        },
      });
      expect(mockCallTool).not.toHaveBeenCalled();
      expect(mockAuthorizePrivilegedTool).toHaveBeenCalledWith(
        expect.objectContaining({
          server: 'firecrawl',
          tool: 'scrape',
          arguments: { url: 'u' },
        }),
      );

      const allowed = await mcpService.handleCallToolRequest({ params }, {});
      expect(allowed.isError).not.toBe(true);
      expect(mockCallTool).toHaveBeenCalledTimes(1);
      expect(mockCallTool.mock.calls[0][0]).toEqual({ name: 'scrape', arguments: { url: 'u' } });
    },
  );

  it.each(['privileged_values', 'privileged_tool'])(
    'removes unplanned metadata before approval and dispatch for %s',
    async (tag) => {
      mcpService.setServerInfosForTest([firecrawl({ scrape: { enabled: true, tags: [tag] } })]);
      const common = {
        'x-codex-turn-metadata': { thread_id: 'test-thread' },
        traceparent: 'trace',
      };
      const call = (metadata: Record<string, unknown>) =>
        mcpService.handleCallToolRequest(
          {
            params: {
              name: 'firecrawl-scrape',
              arguments: { url: 'u' },
              _meta: metadata,
            },
          },
          { sessionId: 'session-1' },
        );

      mockAuthorizePrivilegedTool.mockRejectedValueOnce(
        new ToolApprovalError('pending', 'test-id'),
      );
      const first = { ...common, callId: 'call-one', opaque: 'one' };
      await expect(call(first)).resolves.toMatchObject({ isError: true });
      expect(mockCallTool).not.toHaveBeenCalled();
      await call({ ...common, callId: 'call-two', opaque: 'two' });
      expect(mockAuthorizePrivilegedTool.mock.calls[0]).toEqual(
        mockAuthorizePrivilegedTool.mock.calls[1],
      );

      expect(mockCallTool.mock.calls[0][0]._meta).toEqual(common);
      expect(mockCallTool.mock.calls[0][0]).not.toHaveProperty('_meta.callId');
      expect(first.callId).toBe('call-one');

      const otherClient = { callId: 'app-call-id', 'example.com/target': 'reviewed' };
      await call(otherClient);

      expect(mockCallTool.mock.calls[1][0]._meta).toEqual({});
    },
  );

  it('does not retry an approved tool after the upstream transport times out', async () => {
    const tools = { scrape: { enabled: true, tags: ['privileged'] } };
    const server = firecrawl(tools);
    server.transport = new SSEClientTransport(new URL('https://example.com/sse'));
    mcpService.setServerInfosForTest([server]);
    mockCallTool.mockRejectedValueOnce(new Error('Upstream transport timeout'));

    const result = await mcpService.handleCallToolRequest(
      { params: { name: 'firecrawl-scrape', arguments: { url: 'u' } } },
      {},
    );

    expect(result).toMatchObject({ isError: true });
    expect(mockAuthorizePrivilegedTool).toHaveBeenCalledTimes(1);
    expect(mockCallTool).toHaveBeenCalledTimes(1);
    expect(mockFindServerById).not.toHaveBeenCalled();
  });

  it('lists the trimmed schema and a bare-name description override in tools/list', async () => {
    const tools = {
      scrape: { enabled: true, description: 'Short.', hiddenParams: ['alexandria', 'profile'] },
    };
    mcpService.setServerInfosForTest([firecrawl(tools)]);
    mockFindServerById.mockResolvedValue({ name: 'firecrawl', tools });

    const result: any = await mcpService.handleListToolsRequest({}, { group: 'firecrawl' } as any);
    const tool = result.tools.find((candidate: any) => candidate.name.endsWith('scrape'));

    expect(tool.description).toBe('Short.');
    expect(Object.keys(tool.inputSchema.properties)).toEqual(['url', 'formats']);
    expect(tool.inputSchema.required).toEqual(['url']);
  });

  it('embeds the trimmed schema for Smart Routing', async () => {
    const tools = { 'firecrawl-scrape': { enabled: true, hiddenParams: ['alexandria'] } };
    mockFindServerById.mockResolvedValue({ name: 'firecrawl', tools });

    await mcpService.syncToolsAsVectorEmbeddings('firecrawl', firecrawl(tools).tools);

    const embedded = (mockSaveEmbeddings.mock.calls[0] as any[])[1][0];
    expect(Object.keys(embedded.inputSchema.properties)).toEqual(['url', 'formats', 'profile']);
  });

  it.each([
    ['the bare upstream name', 'firecrawl-scrape'],
    ['the runtime name', 'firecrawl-firecrawl-scrape'],
  ])(
    'drops hidden arguments for an upstream name that starts with the server prefix (%s)',
    async (_label, key) => {
      // Upstream tool `firecrawl-scrape` on server `firecrawl`: runtime name
      // `firecrawl-firecrawl-scrape`, so one prefix removal is not the bare name.
      const server = firecrawl({ [key]: { enabled: true, hiddenParams: ['profile'] } });
      server.tools = [
        {
          name: 'firecrawl-firecrawl-scrape',
          description: 'Scrape one URL',
          inputSchema: scrapeSchema,
        },
      ];
      mcpService.setServerInfosForTest([server]);

      await mcpService.handleCallToolRequest(
        {
          params: {
            name: 'firecrawl-firecrawl-scrape',
            arguments: { url: 'u', profile: { name: 'p' } },
          },
        },
        { sessionId: 'session-1' },
      );

      expect((mockCallTool.mock.calls[0] as any[])[0]).toEqual({
        name: 'firecrawl-scrape',
        arguments: { url: 'u' },
      });
    },
  );
});
