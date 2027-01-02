import { RequestContextService } from '../../src/services/requestContextService.js';
import { jest } from '@jest/globals';

const mockGetGroup = jest.fn();
const mockGetServerConfigsInGroup = jest.fn();
const mockGetServersInGroup = jest.fn();
const mockSearchToolsByVector = jest.fn();
const mockFindById = jest.fn();
const mockGetSmartRoutingConfig = jest.fn();

jest.mock('../../src/services/groupService.js', () => ({
  getGroupServerExposedName: jest.fn(
    (serverConfig: any) => serverConfig.alias || serverConfig.name,
  ),
  getServerConfigsInGroup: mockGetServerConfigsInGroup,
  getServersInGroup: mockGetServersInGroup,
}));

jest.mock('../../src/services/sseService.js', () => ({
  getGroup: mockGetGroup,
}));

jest.mock('../../src/services/vectorSearchService.js', () => ({
  searchToolsByVector: mockSearchToolsByVector,
}));

jest.mock('../../src/utils/smartRouting.js', () => ({
  getSmartRoutingConfig: mockGetSmartRoutingConfig,
}));

jest.mock('../../src/dao/index.js', () => ({
  getSystemConfigDao: jest.fn(() => ({ get: async () => ({}) })),
  getServerDao: jest.fn(() => ({
    findById: mockFindById,
  })),
}));

jest.mock('../../src/config/index.js', () => ({
  getNameSeparator: jest.fn(() => '::'),
}));

import {
  handleDescribeToolRequest,
  handleSearchToolsRequest,
  initSmartRoutingService,
} from '../../src/services/smartRoutingService.js';

const fetchTool = {
  name: 'u17__fetch::fetch_url',
  description: 'Fetch a URL',
  inputSchema: { type: 'object' },
};

describe('smartRoutingService group server alias', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    mockGetGroup.mockReturnValue('$smart/team-a');
    mockGetSmartRoutingConfig.mockResolvedValue({ progressiveDisclosure: false });
    mockGetServersInGroup.mockResolvedValue(['u17__fetch']);
    mockGetServerConfigsInGroup.mockResolvedValue([
      {
        name: 'u17__fetch',
        alias: 'fetch',
        tools: 'all',
        prompts: 'all',
        resources: 'all',
      },
    ]);
    mockFindById.mockResolvedValue({ name: 'u17__fetch', tools: {} });
    mockSearchToolsByVector.mockResolvedValue([
      {
        serverName: 'u17__fetch',
        toolName: 'u17__fetch::fetch_url',
        description: 'Fetch a URL',
        inputSchema: { type: 'object' },
        similarity: 0.95,
        searchableText: 'fetch',
      },
    ]);
    initSmartRoutingService(
      () =>
        [
          {
            name: 'u17__fetch',
            status: 'connected',
            enabled: true,
            tools: [fetchTool],
            prompts: [],
            resources: [],
          },
        ] as any,
      jest.fn(async (_serverName, tools) => tools),
      jest.fn(async (_group, _serverName, tools) => tools),
    );
  });

  it.each([true, false])(
    'labels approvals in search and describe (progressive=%s)',
    async (progressiveDisclosure) => {
      mockGetSmartRoutingConfig.mockResolvedValue({ progressiveDisclosure });
      mockFindById.mockResolvedValue({
        name: 'u17__fetch',
        tools: { 'u17__fetch::fetch_url': { tags: ['access_task'] } },
      });
      const search = await handleSearchToolsRequest('fetch', 10, 'smart-session');
      const hit = JSON.parse(search.content[0].text).tools[0];
      expect(hit.approval).toBe('tool');
      expect(JSON.parse(search.content[0].text).metadata.nextSteps).toContain('mcphub_request_access');
      expect(hit.description).toBe('Requires approval: Pre-request via mcphub_request_access (access_task, tool name only, reusable for this task until expiry). Fetch a URL');
      const detail = await handleDescribeToolRequest(hit.name, 'smart-session');
      expect(JSON.parse(detail.content[0].text).tool.description).toBe(hit.description);
      expect(JSON.parse(detail.content[0].text).metadata.message).toContain('mcphub_request_status');
      expect(fetchTool.description).toBe('Fetch a URL');
    },
  );

  it('labels stored search hits without a live tool definition', async () => {
    mockFindById.mockResolvedValue({
      name: 'u17__fetch',
      tools: { 'u17__fetch::cached': { tags: ['access_task'] } },
    });
    mockSearchToolsByVector.mockResolvedValue([
      {
        serverName: 'u17__fetch',
        toolName: 'u17__fetch::cached',
        description: 'Fetch cached page',
        similarity: 0.95,
      },
    ]);
    const search = await handleSearchToolsRequest('fetch', 10, 'smart-session');
    expect(JSON.parse(search.content[0].text).tools[0].description).toBe(
      'Requires approval: Pre-request via mcphub_request_access (access_task, tool name only, reusable for this task until expiry). Fetch cached page',
    );
  });

  it('ignores server-level tags when indicating tool approval', async () => {
    mockFindById.mockResolvedValue({ name: 'u17__fetch', tags: ['access_auto'], tools: {} });
    const search = await handleSearchToolsRequest('fetch', 10, 'smart-session');
    const hit = JSON.parse(search.content[0].text).tools[0];
    expect(hit.approval).toBe('exact');
    expect(hit.tags).toBeUndefined();
  });

  it.each([true, false])('treats missing tags like access_once (progressive=%s)', async (progressiveDisclosure) => {
    mockGetSmartRoutingConfig.mockResolvedValue({ progressiveDisclosure });
    const search = async () => {
      const result = await handleSearchToolsRequest('fetch', 10, 'smart-session');
      return JSON.parse(result.content[0].text);
    };
    const untagged = await search();
    const hit = untagged.tools[0];
    expect(hit.approval).toBe('exact');
    expect(hit.description).toContain('access_once');
    expect(untagged.metadata.nextSteps).toContain('mcphub_request_access');
    const detail = await handleDescribeToolRequest(hit.name, 'smart-session');
    expect(JSON.parse(detail.content[0].text).tool.description).toBe(hit.description);
    mockFindById.mockResolvedValue({
      name: 'u17__fetch',
      tools: { fetch_url: { tags: ['access_once'] } },
    });
    expect((await search()).tools[0].description).toBe(hit.description);
    mockFindById.mockResolvedValue({
      name: 'u17__fetch',
      tools: { fetch_url: { tags: ['access_auto'] } },
    });
    const auto = (await search()).tools[0];
    expect(auto.description).toBe('Fetch a URL');
    expect(auto.approval).toBeUndefined();
  });

  it('returns aliased tool names and server names for smart group search results', async () => {
    const result = await handleSearchToolsRequest('fetch', 10, 'smart-session');
    const payload = JSON.parse(result.content[0].text);

    expect(payload.tools).toEqual([
      expect.objectContaining({
        name: 'fetch::fetch_url',
        serverName: 'fetch',
      }),
    ]);
    expect(payload.tools[0].name).not.toContain('u17__fetch');
    expect(payload.tools[0].serverName).not.toContain('u17__fetch');
  });

  it('describes aliased tool names for smart groups without exposing internal server names', async () => {
    const result = await handleDescribeToolRequest('fetch::fetch_url', 'smart-session');
    const payload = JSON.parse(result.content[0].text);

    expect(payload.tool).toEqual(
      expect.objectContaining({
        name: 'fetch::fetch_url',
        serverName: 'fetch',
      }),
    );
  });

  it('does not search embeddings when the current user has no visible servers', async () => {
    initSmartRoutingService(
      () => [],
      jest.fn(async (_serverName, tools) => tools),
      jest.fn(async (_group, _serverName, tools) => tools),
    );

    const result = await handleSearchToolsRequest('fetch', 10, 'smart-session');
    const payload = JSON.parse(result.content[0].text);

    expect(mockSearchToolsByVector).not.toHaveBeenCalled();
    expect(payload.tools).toEqual([]);
  });
  it('uses request context for sessionless search and describe', async () => {
    mockGetGroup.mockReturnValue('$smart/wrong-group');
    await RequestContextService.getInstance().runWithCustomRequestContext(
      { headers: {}, group: '$smart/team-a' },
      async () => {
        const search = await handleSearchToolsRequest('fetch', 10, '');
        expect(JSON.parse(search.content[0].text).tools[0].name).toBe('fetch::fetch_url');
        await handleDescribeToolRequest('fetch::fetch_url', '');
        expect(mockGetServerConfigsInGroup).toHaveBeenCalledWith('team-a');
        expect(mockGetServerConfigsInGroup).not.toHaveBeenCalledWith('wrong-group');
        expect(mockGetGroup).not.toHaveBeenCalled();
      },
    );
  });
});
