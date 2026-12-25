import { describe, expect, it, jest } from '@jest/globals';
import { createHmac } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import {
  PrivilegedApprovalService,
  requiresToolApproval,
  approvalMode,
  describeApproval,
} from '../../src/services/privilegedApprovalService.js';
import { logger } from '../../src/utils/logger.js';

const secret = 'test-key-for-privileged-approval-checks';
const webhook = new URL('https://approvals.example.test/webhook');
const digest = (kind: 'request' | 'response', body: string) =>
  createHmac('sha256', secret).update(`mcphub-approval-${kind}-v1\n${body}`).digest('hex');

function setup() {
  const db = new DatabaseSync(':memory:');
  let time = Date.now();
  let decision: 'pending' | 'allow' | 'deny' | 'expired' = 'pending';
  let requestNumber: number | undefined;
  let signResponse = true;
  let wrongId = false;
  let wrongNonce = false;
  let expired = false;
  const requests: Array<{
    requestId: string;
    keyId: string;
    keyName?: string;
    arguments?: unknown;
  }> = [];
  const send = jest.fn<typeof fetch>(async (_url, init) => {
    const raw = String(init?.body);
    expect(new Headers(init?.headers).get('x-mcphub-approval-signature')).toBe(
      digest('request', raw),
    );
    expect(init?.redirect).toBe('error');
    const incoming = JSON.parse(raw);
    requests.push(incoming);
    const body = JSON.stringify({
      requestId: wrongId ? 'another' : incoming.requestId,
      nonce: wrongNonce ? 'stale' : incoming.nonce,
      until: expired ? time : time + 3600000,
      decision,
      requestNumber,
    });
    return new Response(body, {
      headers: {
        'x-mcphub-approval-signature': signResponse ? digest('response', body) : '0'.repeat(64),
      },
    });
  });
  const service = new PrivilegedApprovalService(db, send, () => time);
  const invocation = {
    subject: {
      authMethod: 'bearer_key_system' as const,
      credential: { keyId: 'agent-a', keyName: 'multica-homelab-copilot' },
    },
    server: 'scratch',
    serverId: 'scratch-id',
    serverConfig: { url: 'https://scratch.example.test/mcp' },
    tool: 'rename',
    groupId: 'group-id',
    sessionId: 'client-session',
    arguments: { id: 7, name: 'approved' },
  };
  return {
    service,
    db,
    requests,
    send,
    invocation,
    setNumber: (value: number) => {
      requestNumber = value;
    },
    setDecision: (next: typeof decision) => {
      decision = next;
    },
    advance: (ms: number) => {
      time += ms;
    },
    invalidSignature: () => {
      signResponse = false;
    },
    wrongNonce: () => {
      wrongNonce = true;
    },
    expired: () => {
      expired = true;
    },
    invalidId: () => {
      wrongId = true;
    },
    authorize: (call = invocation) => service.authorize(call, webhook, secret),
  };
}

describe('privileged tool approvals', () => {
  it('adds a single approval cue only for gated descriptions', () => {
    const cue = 'Requires approval: Pre-request via mcphub_request_access (reusable tool).';
    expect(describeApproval('', ['privileged_tool'])).toBe(cue);
    expect(describeApproval('Read', [' Privileged_Values '])).toBe(
      'Requires approval: Pre-request via mcphub_request_access (exact arguments, one use). Read',
    );
    expect(describeApproval('Requires approval: Save', ['privileged_tool'])).toBe(`${cue} Save`);
    expect(describeApproval(`${cue} Save`, ['privileged_tool'])).toBe(`${cue} Save`);
    expect(describeApproval('Read', ['unprivileged'])).toBe('Read');
  });

  it('matches the configured tool tag case-insensitively', () => {
    expect(requiresToolApproval([' billing ', ' Privileged '])).toBe(true);
    expect(requiresToolApproval(['unprivileged'])).toBe(false);
    expect(approvalMode([' Privileged_Values '])).toBe('exact');
    expect(approvalMode(['privileged_tool', 'privileged_values'])).toBe('exact');
  });

  it('sends only authenticated key identity and exact arguments without a toggle', async () => {
    const t = setup();
    try {
      const request = {
        ...t.invocation,
        arguments: { id: 4, agentName: 'untrusted', name: 'change' },
      };
      await t.service.review(request, webhook, secret, 'plan');
      expect(t.requests[0]).toMatchObject({
        keyId: 'agent-a',
        keyName: 'multica-homelab-copilot',
        arguments: request.arguments,
      });
      await expect(
        t.authorize({ ...t.invocation, arguments: { id: 1, name: 'a'.repeat(18000) } }),
      ).rejects.toMatchObject({ status: 'unavailable' });
      expect(t.send).toHaveBeenCalledTimes(1);
    } finally {
      t.db.close();
    }
  });

  it('reuses pending IDs and atomically consumes a matching approval once', async () => {
    const test = setup();
    try {
      await expect(test.authorize()).rejects.toMatchObject({ status: 'pending' });
      const id = test.requests[0].requestId;
      test.setDecision('allow');
      const calls = await Promise.allSettled([test.authorize(), test.authorize()]);
      expect(calls.filter((call) => call.status === 'fulfilled')).toEqual([
        { status: 'fulfilled', value: id },
      ]);
      expect(test.requests.map((r) => r.requestId)).toEqual([id, id, id]);
      await expect(test.authorize()).rejects.toMatchObject({ status: 'consumed' });
      expect(test.send).toHaveBeenCalledTimes(3);
    } finally {
      test.db.close();
    }
  });

  it('isolates callers, changed arguments and expiry while preserving dedicated keys across sessions', async () => {
    const test = setup();
    try {
      const otherCaller = {
        ...test.invocation,
        subject: {
          authMethod: 'bearer_key_system' as const,
          credential: { keyId: 'agent-b', keyName: 'multica-homelab-copilot' },
        },
      };
      await expect(test.authorize()).rejects.toMatchObject({ status: 'pending' });
      await expect(test.authorize(otherCaller)).rejects.toMatchObject({ status: 'pending' });
      await expect(
        test.authorize({ ...test.invocation, sessionId: 'different' }),
      ).rejects.toMatchObject({ status: 'pending' });
      await expect(
        test.authorize({
          ...test.invocation,
          arguments: { ...test.invocation.arguments, name: 'different' },
        }),
      ).rejects.toMatchObject({ status: 'pending' });
      expect(test.requests[0].requestId).toBe(test.requests[2].requestId);
      test.advance(72 * 3600_000);
      await expect(test.authorize()).rejects.toMatchObject({ status: 'pending' });
      expect(new Set(test.requests.map((r) => r.requestId)).size).toBe(4);
    } finally {
      test.db.close();
    }
  });

  it('rejects secret-bearing exact arguments and respects signed denial', async () => {
    const t = setup();
    try {
      await expect(
        t.authorize({
          ...t.invocation,
          arguments: { ...t.invocation.arguments, accessToken: 'synthetic' },
        }),
      ).rejects.toMatchObject({ status: 'unavailable' });
      expect(t.send).not.toHaveBeenCalled();
      t.setDecision('deny');
      await expect(t.authorize(t.invocation)).rejects.toMatchObject({ status: 'denied' });
      expect(t.requests[0].arguments).toEqual(t.invocation.arguments);
    } finally {
      t.db.close();
    }
  });

  it('plans without spending, consumes once after reconnect and retains the old receipt', async () => {
    const t = setup();
    try {
      const plan = () => t.service.review(t.invocation, webhook, secret, 'plan');
      const { requestId } = await plan();
      t.advance(23 * 3600000);
      t.setDecision('allow');
      const status = () =>
        t.service.status({ subject: t.invocation.subject, receipt: requestId }, webhook, secret);
      expect((await status()).decision).toBe('allow');
      expect((await plan()).requestId).toBe(requestId);
      await expect(t.authorize({ ...t.invocation, sessionId: 'new-session' })).resolves.toBe(
        requestId,
      );
      await expect(t.authorize()).rejects.toMatchObject({ status: 'consumed' });
      t.setDecision('pending');
      expect((await plan()).requestId).not.toBe(requestId);
      t.setDecision('allow');
      expect((await status()).decision).toBe('consumed');
    } finally {
      t.db.close();
    }
  });
  it('rechecks reusable grants with different arguments and preserves route boundaries', async () => {
    const t = setup();
    try {
      expect(approvalMode(['privileged_tool', 'privileged'])).toBe('exact');
      expect(approvalMode([' PRIVILEGED_TOOL '])).toBe('tool');
      const call = { ...t.invocation, mode: 'tool' as const };
      t.setDecision('allow');
      const receipt = await t.authorize(call);
      await expect(t.authorize({ ...call, arguments: { ...call.arguments, id: 9 } })).resolves.toBe(
        receipt,
      );
      expect(t.requests[0].arguments).toBeUndefined();
      expect(await t.authorize({ ...call, route: 'other' } as typeof call)).not.toBe(receipt);
      t.setDecision('deny');
      await expect(t.authorize(call)).rejects.toMatchObject({ status: 'denied' });
    } finally {
      t.db.close();
    }
  });

  it('links a plan, pending fallback and reusable calls to one receipt and Slack number', async () => {
    const t = setup();
    try {
      const call = { ...t.invocation, mode: 'tool' as const };
      const plan = await t.service.review({ ...call, reason: 'Edit' }, webhook, secret, 'plan');
      expect(plan.requestNumber).toBeUndefined();
      t.setNumber(15);
      const invoke = (traceparent: string) =>
        t.service.authorize(
          { ...call, arguments: { id: 9 }, dispatchContext: { traceparent, 'client/attempt': traceparent } },
          webhook,
          secret,
        );
      await expect(invoke('first')).rejects.toMatchObject({
        approvalId: plan.requestId,
        status: 'pending',
        requestNumber: 15,
      });
      const query = { subject: call.subject, receipt: plan.requestId };
      expect(await t.service.status(query, webhook, secret)).toMatchObject({
        requestId: plan.requestId,
        requestNumber: 15,
        decision: 'pending',
      });
      t.setDecision('allow');
      await expect(invoke('second')).resolves.toBe(plan.requestId);
      await expect(invoke('third')).resolves.toBe(plan.requestId);
      expect(new Set(t.requests.map((r) => r.requestId)).size).toBe(1);
      t.setDecision('pending');
      await expect(
        t.service.authorize(
          {
            ...call,
            dispatchContext: { headers: { 'X-Tenant': 'different' } },
          },
          webhook,
          secret,
        ),
      ).rejects.toMatchObject({ status: 'pending' });
      expect(t.requests.at(-1)?.requestId).not.toBe(plan.requestId);
    } finally {
      t.db.close();
    }
  });

  it('renews an expired fallback receipt once and still blocks dispatch', async () => {
    const t = setup();
    try {
      t.setDecision('expired');
      await expect(t.authorize()).rejects.toMatchObject({ status: 'expired' });
      expect(t.requests).toHaveLength(2);
      expect(t.requests[0].requestId).not.toBe(t.requests[1].requestId);
    } finally {
      t.db.close();
    }
  });

  it('rejects an expired grant and sends nothing for a non-system credential', async () => {
    const t = setup();
    try {
      t.setDecision('allow');
      t.expired();
      await expect(t.authorize()).rejects.toMatchObject({ status: 'unavailable' });
      await expect(
        t.service.authorize(
          { ...t.invocation, subject: { authMethod: 'anonymous' } },
          webhook,
          secret,
        ),
      ).rejects.toMatchObject({ status: 'unregistered' });
      expect(t.send).toHaveBeenCalledTimes(1);
    } finally {
      t.db.close();
    }
  });

  it('logs opt-in comparison fingerprints without exposing scope values or changing approval IDs', async () => {
    const test = setup();
    const info = jest.spyOn(logger, 'info').mockImplementation(() => undefined);
    const before = process.env.MCPHUB_APPROVAL_DIAGNOSTICS;
    const first = {
      ...test.invocation,
      dispatchContext: { traceparent: 'test-trace-a', 'private field name': 'private value' },
    };
    const second = {
      ...first,
      dispatchContext: { ...first.dispatchContext, traceparent: 'test-trace-b', target: 'other' },
    };
    try {
      delete process.env.MCPHUB_APPROVAL_DIAGNOSTICS;
      await expect(test.authorize(first)).rejects.toMatchObject({ status: 'pending' });
      expect(info).not.toHaveBeenCalled();

      process.env.MCPHUB_APPROVAL_DIAGNOSTICS = 'true';
      await expect(test.authorize(first)).rejects.toMatchObject({
        status: 'pending',
        approvalId: test.requests[0].requestId,
      });
      await expect(test.authorize(second)).rejects.toMatchObject({ status: 'pending' });
      const [a, b] = info.mock.calls.map(
        ([, entry]) => entry as { fingerprints: Record<string, string> },
      );
      expect(a.fingerprints.serverConfig).toBe(b.fingerprints.serverConfig);
      expect(a.fingerprints.arguments).toBe(b.fingerprints.arguments);
      expect(a.fingerprints.dispatchContext).not.toBe(b.fingerprints.dispatchContext);
      expect(test.requests[2].requestId).toBe(test.requests[0].requestId);
      expect(JSON.stringify(info.mock.calls)).toContain('traceparent');
      expect(JSON.stringify(info.mock.calls)).not.toMatch(
        /test-trace|private field name|private value|agent-a|scratch\.example|client-session/,
      );
    } finally {
      if (before === undefined) delete process.env.MCPHUB_APPROVAL_DIAGNOSTICS;
      else process.env.MCPHUB_APPROVAL_DIAGNOSTICS = before;
      info.mockRestore();
      test.db.close();
    }
  });

  it.each(['invalidSignature', 'invalidId', 'wrongNonce'] as const)(
    'rejects %s even for a matching exact request',
    async (failure) => {
      const test = setup();
      try {
        test.setDecision('allow');
        test[failure]();
        await expect(test.authorize()).rejects.toThrow('Invalid approval');
        expect(test.requests[0].arguments).toEqual(test.invocation.arguments);
      } finally {
        test.db.close();
      }
    },
  );
});
