import { createHmac, randomUUID, timingSafeEqual } from 'node:crypto';
import { resolveAuthorizationSubject } from './authorization/index.js';

export type Target = {
  server: string;
  route: string;
  tool: string;
  mode: 'tool' | 'exact';
  arguments?: unknown;
};
type Plan = { operation: 'plan'; items: Target[]; task: string; reason: string };
type Query =
  | (Target & { operation: 'invoke'; task: unknown })
  | { operation: 'status'; requestId: string };

const actions = {
  pending: 'Wait and check mcphub_request_status with the requestId.',
  deny: 'Stop. Review the original request with the reviewer.',
  unregistered: 'Ask the administrator to register your system key.',
  unavailable: 'Approval unavailable. Check service configuration or retry status.',
  too_large: 'Request too large for transport. Reduce the payload before requesting access.',
  consumed:
    'Already used. Check the prior outcome before requesting another use via mcphub_request_access.',
  expired: 'Expired. Request again via mcphub_request_access.',
  missing:
    'First use mcphub_request_access with a justification. Reuse the returned task when calling.',
  allow: 'Call the tool with the same task and approved scope.',
};
type Decision = keyof typeof actions;
type Receipt = {
  decision: Decision;
  requestId?: string;
  requestNumber?: number;
  reason?: string;
  task?: string;
  until?: number;
  decisionReason?: string;
};

function readReceipt({
  decision,
  requestId,
  requestNumber,
  reason,
  task,
  until,
  decisionReason,
}: Receipt) {
  if (
    typeof decision !== 'string' ||
    !Object.prototype.hasOwnProperty.call(actions, decision) ||
    (['allow', 'pending'].includes(decision) && (typeof requestId !== 'string' || !requestId))
  )
    throw Error();
  return {
    decision,
    requestId,
    requestNumber,
    reason,
    task,
    until,
    decisionReason,
    next: actions[decision],
  };
}

export class ToolApprovalError extends Error {
  readonly receipt;
  constructor(
    readonly status: Decision,
    requestId?: string,
    requestNumber?: number,
    details?: Receipt,
  ) {
    super(
      [
        status,
        requestNumber && '#' + requestNumber,
        requestId,
        details?.reason,
        details?.decisionReason,
        actions[status],
      ]
        .filter(Boolean)
        .join(' · '),
    );
    this.receipt = { ...details, status, requestId, requestNumber, next: actions[status] };
  }
}

// Only explicitly selected fields cross the boundary. Never accept a caller from tool input.
export function queryApproval(query: Plan): Promise<Receipt[]>;
export function queryApproval(query: Query): Promise<Receipt>;
export async function queryApproval(query: Plan | Query): Promise<Receipt | Receipt[]> {
  const subject = resolveAuthorizationSubject();
  const keyId = subject.credential?.keyId;
  if (subject.authMethod !== 'bearer_key_system' || !keyId)
    throw new ToolApprovalError('unregistered');
  try {
    const url = new URL(process.env.MCPHUB_APPROVAL_WEBHOOK_URL ?? '');
    const secret = process.env.MCPHUB_APPROVAL_SECRET;
    if (
      url.protocol !== 'https:' ||
      url.username ||
      url.password ||
      !secret ||
      Buffer.byteLength(secret) < 32
    )
      throw Error();
    const sign = (direction: string, data: string) =>
      createHmac('sha256', secret)
        .update('mcphub-approval-' + direction + '-v1\n' + data)
        .digest('hex');
    const nonce = randomUUID();
    const body = JSON.stringify({
      ...query,
      version: 3,
      keyId,
      keyName: subject.credential?.keyName,
      nonce,
      sentAt: new Date().toISOString(),
    });
    const response = await fetch(url, {
      method: 'POST',
      redirect: 'error',
      signal: AbortSignal.timeout(8000),
      headers: {
        'content-type': 'application/json',
        'x-mcphub-approval-signature': sign('request', body),
      },
      body,
    });
    if (response.status === 413) throw new ToolApprovalError('too_large');
    if (!response.ok) throw Error();
    const raw = await response.text();
    const signature = response.headers.get('x-mcphub-approval-signature') ?? '';
    if (!timingSafeEqual(Buffer.from(signature), Buffer.from(sign('response', raw)))) throw Error();
    const answer = JSON.parse(raw);
    if (answer.nonce !== nonce) throw Error();
    if (query.operation === 'plan') {
      if (!Array.isArray(answer.results) || answer.results.length !== query.items.length)
        throw Error();
      return answer.results.map(readReceipt) as Receipt[];
    }
    if (query.operation === 'status' && query.requestId !== answer.requestId) throw Error();
    return readReceipt(answer);
  } catch (error) {
    if (error instanceof ToolApprovalError) throw error;
    throw new ToolApprovalError('unavailable');
  }
}
