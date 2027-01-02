import { afterEach, beforeEach, expect, it, jest } from '@jest/globals';
import { createHmac } from 'node:crypto';
import { queryApproval } from '../../src/services/approvalWebhook.js';
import { approvalMode } from '../../src/services/toolAccess.js';
import { createApprovalGate, handleApprovalBatch } from '../../src/services/approvalGate.js';
import type { ServerInfo, Tool } from '../../src/types/index.js';
const mockSubject = {
  authMethod: 'bearer_key_system',
  credential: { keyId: 'real', keyName: 'real agent' },
};
jest.mock('../../src/services/authorization/index.js', () => ({
  resolveAuthorizationSubject: () => mockSubject,
}));
const env = process.env;
const secret = 'x'.repeat(32);
const info = { name: 'server' } as ServerInfo;
const tool = {} as Tool;
const gate = createApprovalGate({
  group: 'route',
  tags: () => undefined,
  task: 'LAB-256',
  withoutHiddenArguments: (_i, _n, args) => args,
  onRequired: () => {},
  audit: () => undefined,
});
const sent: Record<string, unknown>[] = [];
let decision: string;
beforeEach(() => {
  process.env = {
    ...env,
    MCPHUB_APPROVAL_WEBHOOK_URL: 'https://example.test',
    MCPHUB_APPROVAL_SECRET: secret,
  };
  sent.length = 0;
  decision = 'missing';
  jest.spyOn(globalThis, 'fetch').mockImplementation(async (_, init) => {
    const data = JSON.parse(String(init?.body));
    sent.push(data);
    if (decision === '413') return new Response('', { status: 413 });
    const raw = JSON.stringify({
      results:
        decision === 'short'
          ? []
          : data.items?.map((_: unknown, i: number) => ({
              decision,
              requestId: 'receipt-' + i,
              requestNumber: 12,
              task: data.task,
            })),
      nonce: decision === 'stale' ? 'wrong' : data.nonce,
      decision: ['stale', 'unsigned'].includes(decision) ? 'allow' : decision,
      reason: 'Original reason',
      requestId: 'receipt',
      requestNumber: 12,
    });
    const signature = createHmac('sha256', secret)
      .update('mcphub-approval-response-v1\n' + raw)
      .digest('hex');
    return new Response(raw, {
      headers: { 'x-mcphub-approval-signature': decision === 'unsigned' ? '' : signature },
    });
  });
});
afterEach(() => {
  jest.restoreAllMocks();
  process.env = env;
  mockSubject.authMethod = 'bearer_key_system';
});
it('proxies raw plans and status using only authenticated identity', async () => {
  decision = 'pending';
  const args = { password: 'x'.repeat(70000), keyId: 'fake' };
  await handleApprovalBatch(
    {
      name: 'mcphub_request_access',
      arguments: { keyId: 'fake', reason: 'Review', items: [{ tool: 'name', arguments: args }] },
    },
    async (name, a) => gate.plan(info, tool, name, a),
  );
  expect(sent[0]).toMatchObject({
    keyId: 'real',
    keyName: 'real agent',
    operation: 'plan',
    items: [{ mode: 'exact', arguments: args }],
    task: expect.any(String),
  });
  await handleApprovalBatch(
    { name: 'mcphub_request_status', arguments: { requestIds: ['receipt'] } },
    async () => undefined,
  );
  expect(sent[1]).toMatchObject({ operation: 'status', requestId: 'receipt' });
});
it.each([
  'missing',
  'deny',
  'expired',
  'consumed',
  'pending',
  'stale',
  'unsigned',
  'unknown',
  '413',
])('blocks %s with one check and no plan', async (status) => {
  decision = status;
  await expect(gate.preparedHttpArguments(info, tool, 'write', {})).rejects.toMatchObject({
    status: ['stale', 'unsigned', 'unknown'].includes(status)
      ? 'unavailable'
      : status === '413'
        ? 'too_large'
        : status,
  });
  expect(sent).toEqual([expect.objectContaining({ task: 'LAB-256', operation: 'invoke' })]);
});
it('checks every invocation including after an allow', async () => {
  decision = 'allow';
  await expect(gate.preparedHttpArguments(info, tool, 'write', {})).resolves.toEqual({});
  decision = 'consumed';
  await expect(gate.preparedHttpArguments(info, tool, 'write', {})).rejects.toThrow(
    /#12.*Original reason/,
  );
  expect(sent).toHaveLength(2);
});
it('refuses non-system caller', async () => {
  mockSubject.authMethod = 'anonymous';
  await expect(queryApproval({ operation: 'status', requestId: 'receipt' })).rejects.toMatchObject({
    status: 'unregistered',
  });
  expect(sent).toHaveLength(0);
});

it('forwards eligible targets once and merges receipts in original order', async () => {
  decision = 'pending';
  const result = await handleApprovalBatch(
    {
      name: 'mcphub_request_access',
      arguments: {
        task: 'LAB-256',
        reason: 'check',
        items: [
          { tool: 'read' },
          { tool: 'open' },
          { tool: 'missing' },
          { tool: 'write', arguments: { id: 7 } },
        ],
      },
    },
    async (tool, args) => {
      if (tool === 'open') return;
      if (tool === 'missing') throw Error();
      return {
        server: 'server',
        route: 'route',
        tool,
        mode: tool === 'read' ? 'tool' : 'exact',
        arguments: tool === 'read' ? undefined : args,
      };
    },
  );
  expect(sent).toEqual([
    expect.objectContaining({
      operation: 'plan',
      task: 'LAB-256',
      reason: 'check',
      items: [
        { server: 'server', route: 'route', tool: 'read', mode: 'tool' },
        { server: 'server', route: 'route', tool: 'write', mode: 'exact', arguments: { id: 7 } },
      ],
    }),
  ]);
  expect(JSON.parse(result.content[0].text)).toMatchObject([
    { tool: 'read', requestId: 'receipt-0', requestNumber: 12 },
    { tool: 'open', decision: 'not_required' },
    { tool: 'missing', decision: 'unavailable' },
    { tool: 'write', requestId: 'receipt-1', requestNumber: 12 },
  ]);
});

it.each(['short', 'stale', 'unsigned', '413'])(
  'fails the whole eligible batch on %s without retrying separately',
  async (response) => {
    decision = response;
    const result = await handleApprovalBatch(
      {
        name: 'mcphub_request_access',
        arguments: {
          task: 'LAB-256',
          reason: 'Review',
          items: [
            { tool: 'one', arguments: {} },
            { tool: 'two', arguments: {} },
          ],
        },
      },
      async (name, args) => gate.plan(info, tool, name, args),
    );
    expect(sent).toHaveLength(1);
    const expected = response === '413' ? 'too_large' : 'unavailable';
    expect(JSON.parse(result.content[0].text)).toMatchObject([
      { tool: 'one', decision: expected },
      { tool: 'two', decision: expected },
    ]);
  },
);
it('requires an explicit arguments object for untagged tools even without inputs', async () => {
  const result = await handleApprovalBatch(
    {
      name: 'mcphub_request_access',
      arguments: { reason: 'Review', items: [{ tool: 'no-arguments-provided' }] },
    },
    async (name, args) => gate.plan(info, tool, name, args),
  );
  expect(sent).toHaveLength(0);
  expect(JSON.parse(result.content[0].text)).toMatchObject([
    { decision: 'missing', next: expect.stringContaining('{}') },
  ]);
});

it('requires exact approval unless there is one unambiguous exception', () => {
  expect(approvalMode()).toBe('exact');
  expect(approvalMode([])).toBe('exact');
  expect(approvalMode(['finance'])).toBe('exact');
  expect(approvalMode(['access_once'])).toBe('exact');
  expect(approvalMode(['access_auto', 'access_task'])).toBe('exact');
  expect(approvalMode(['access_auto', 'access_once'])).toBe('exact');
  expect(approvalMode(['access_task', 'access_typo'])).toBe('exact');
  expect(approvalMode(['finance', ' ACCESS_AUTO '])).toBeUndefined();
  expect(approvalMode([' ACCESS_TASK ', 'access_task'])).toBe('tool');
});

it('refuses an untagged HTTP call when the approval service is unconfigured', async () => {
  delete process.env.MCPHUB_APPROVAL_WEBHOOK_URL;
  await expect(gate.preparedHttpArguments(info, tool, 'write', {})).rejects.toMatchObject({
    status: 'unavailable',
  });
  expect(sent).toHaveLength(0);
});
