import { randomUUID } from 'node:crypto';
import type { Client } from '../clients/mcpSdkClient.js';
import type { ServerInfo, Tool, ToolPolicyAudit } from '../types/index.js';
import { containsStagingRef } from './fileStaging/dispatch.js';
import { queryApproval, ToolApprovalError, type Target } from './approvalWebhook.js';
// Add the cue only when presenting tools. Keep stored descriptions and embeddings unchanged.
export const describeApproval = (description: string, tags?: readonly string[]): string => {
  const mode = approvalMode(tags);
  if (!mode) return description;
  const scope = mode === 'exact' ? 'exact arguments, one use' : 'tool name only, reusable';
  const cue = `Requires approval: Pre-request via mcphub_request_access (${scope}).`;
  const body = description.replace(
    /^Requires approval:\s*(?:Pre-request via mcphub_request_access \([^)]+\)\.\s*)?/i,
    '',
  );
  return body ? `${cue} ${body}` : cue;
};

export const approvalMode = (tags?: readonly string[]) => {
  const normalized = tags?.map((tag) => tag.trim().toLowerCase());
  // Legacy tags stay gated until operators finish migrating existing servers.
  if (normalized?.includes('privileged_values') || normalized?.includes('privileged'))
    return 'exact';
  if (normalized?.includes('privileged_tool')) return 'tool';
  return undefined;
};

const approvalTools: Tool[] = [
  {
    name: 'mcphub_request_access',
    description:
      `Discover first. Before calling tools marked Requires approval, prefer one batch for all known needs on this route with a shared reason. Each batch groups new items on one Slack card. ` +
      'For privileged_tool, send the listed tool name only. Approval is reusable until expiry. ' +
      'For privileged_values (also legacy privileged), send the listed name and exact arguments for one use. Changed arguments need a new approval. ' +
      'Pre-request newly needed tools later with the same task. Never guess arguments. Check pending requestIds together with mcphub_request_status. Do not resubmit. ' +
      'Invoke only allowed items on this route with task on call_tool (direct MCP: _meta.mcphubTask). Stop on denial.',
    inputSchema: {
      type: 'object',
      properties: {
        task: {
          type: 'string',
          description:
            'Ticket or unique session ID. If omitted, reuse the generated task from the result.',
        },
        reason: {
          type: 'string',
          description: 'Explain the goal and intended changes to the reviewer. Omit secrets.',
          minLength: 1,
        },
        items: {
          type: 'array',
          minItems: 1,
          items: {
            type: 'object',
            properties: { tool: { type: 'string' }, arguments: { type: 'object' } },
            required: ['tool'],
          },
        },
      },
      required: ['items', 'reason'],
    },
  },
  {
    name: 'mcphub_request_status',
    description:
      'Check unchanged receipt IDs from mcphub_request_access. Report the Slack requestNumber when available. Wait while pending. Stop on denial. This check never consumes a grant.',
    inputSchema: {
      type: 'object',
      properties: {
        requestIds: { type: 'array', items: { type: 'string' }, minItems: 1 },
      },
      required: ['requestIds'],
    },
  },
];
const batchEnabled = () => Boolean(process.env.MCPHUB_APPROVAL_WEBHOOK_URL);
const managementName = (name: string) => approvalTools.some((t) => t.name === name);

export const isApprovalRequest = (name: string) => batchEnabled() && managementName(name);

export function withApprovalTools<T extends { tools: Tool[] }>(result: T) {
  if (!batchEnabled()) return result;
  return {
    ...result,
    tools: [...result.tools.filter((t) => !managementName(t.name)), ...approvalTools],
  };
}

interface Context {
  group: string;
  task: unknown;
  tags(info: ServerInfo, tool: Tool): readonly string[] | undefined;
  withoutHiddenArguments<T>(info: ServerInfo, name: string, args: T): T;
  onRequired(): void;
  audit(): ToolPolicyAudit | undefined;
}
export function createApprovalGate(ctx: Context) {
  function plan(info: ServerInfo, tool: Tool, name: string, args: unknown): Target | undefined {
    const mode = approvalMode(ctx.tags(info, tool));
    if (!mode) return;
    return {
      server: info.name,
      route: ctx.group,
      tool: name,
      mode,
      arguments: mode === 'exact' ? ctx.withoutHiddenArguments(info, name, args) : undefined,
    };
  }
  async function check(target: Target) {
    const audit = ctx.audit();
    try {
      if (containsStagingRef(target.arguments)) throw new ToolApprovalError('unavailable');
      const result = await queryApproval({ ...target, operation: 'invoke', task: ctx.task });
      if (result.decision !== 'allow')
        throw new ToolApprovalError(
          result.decision,
          result.requestId,
          result.requestNumber,
          result,
        );
      if (audit) audit.reason = 'approval-allowed:' + result.requestId;
    } catch (error) {
      if (audit) {
        audit.decision = 'deny';
        audit.reason =
          'approval-' + (error instanceof ToolApprovalError ? error.status : 'unavailable');
      }
      throw error;
    }
  }
  async function preparedHttpArguments(info: ServerInfo, tool: Tool, name: string, args: unknown) {
    const target = plan(info, tool, name, args);
    if (target) {
      ctx.onRequired();
      await check(target);
    }
    return ctx.withoutHiddenArguments(info, name, args);
  }
  function mcpApproval(info: ServerInfo, tool: Tool, name: string, args: unknown) {
    const target = plan(info, tool, name, args);
    if (!target) return;
    ctx.onRequired();
    if (containsStagingRef(args)) throw new ToolApprovalError('unavailable');
    // The transport supplies a private copy after hidden arguments have been removed.
    return (toolParams: Parameters<Client['callTool']>[0]) => {
      // Pre-approval has no client metadata. Forward only known transport fields
      // so per-call IDs cannot split grants or inject unreviewed upstream options.
      if (toolParams._meta) {
        toolParams._meta = Object.fromEntries(
          Object.entries(toolParams._meta).filter(([name]) =>
            [
              'progressToken',
              'traceparent',
              'tracestate',
              'openai/session',
              'x-codex-turn-metadata',
            ].includes(name),
          ),
        );
      }

      return check({
        ...target,
        arguments: target.mode === 'exact' ? (toolParams.arguments ?? {}) : undefined,
      });
    };
  }
  return { plan, preparedHttpArguments, mcpApproval };
}
// Route resolution and ordinary policy checks belong to the caller. Planning never invokes a tool.
export async function handleApprovalBatch(
  params: { name: string; arguments?: Record<string, unknown> },
  resolve: (name: string, args: Record<string, unknown>) => Promise<Target | undefined>,
) {
  const status = params.name === 'mcphub_request_status';
  const input = params.arguments;
  const reason = typeof input?.reason === 'string' ? input.reason : '';
  const items = status ? input?.requestIds : input?.items;

  if (!Array.isArray(items) || !items.length || (!status && !reason.trim()))
    throw Error('Provide receipts or requested tools with a justification.');
  const task = input?.task ?? randomUUID();
  if (typeof task !== 'string' || !task.trim()) throw Error('Supply a nonempty task or omit it.');
  const results: Record<string, unknown>[] = [];
  const targets: Target[] = [];
  const slots: number[] = [];
  for (const item of items) {
    try {
      if (status) {
        if (typeof item !== 'string') throw Error();
        results.push(await queryApproval({ operation: 'status', requestId: item }));
        continue;
      }
      const args = item?.arguments ?? {};
      if (
        typeof item?.tool !== 'string' ||
        managementName(item.tool) ||
        typeof args !== 'object' ||
        Array.isArray(args) ||
        containsStagingRef(args)
      )
        throw Error();
      const target = await resolve(item.tool, args);
      if (!target) {
        results.push({ tool: item.tool, decision: 'not_required' });
        continue;
      }
      if (target.mode === 'exact' && item.arguments == null) {
        results.push({
          tool: item.tool,
          decision: 'missing',
          next: 'Supply exact arguments, including {} for no parameters.',
        });
        continue;
      }
      // Local failures and ungated tools keep their positions, outside the signed batch.
      slots.push(results.length);
      targets.push(target);
      results.push({ tool: item.tool, mode: target.mode });
    } catch (error) {
      const failure =
        error instanceof ToolApprovalError ? error : new ToolApprovalError('unavailable');
      results.push({ tool: item?.tool, decision: failure.status, next: failure.message });
    }
  }
  if (targets.length) {
    try {
      const replies = await queryApproval({ operation: 'plan', task, reason, items: targets });
      slots.forEach((slot, index) => Object.assign(results[slot], replies[index]));
    } catch (error) {
      const failure =
        error instanceof ToolApprovalError ? error : new ToolApprovalError('unavailable');
      for (const slot of slots)
        Object.assign(results[slot], { decision: failure.status, next: failure.message });
    }
  }
  return { content: [{ type: 'text' as const, text: JSON.stringify(results) }] };
}
