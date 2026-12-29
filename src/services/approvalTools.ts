import type { Tool } from '../types/index.js';
import { containsStagingRef } from './fileStaging/dispatch.js';
import {
  type ApprovalInvocation,
  approvalStatus,
  planApproval,
  ToolApprovalError,
} from './privilegedApprovalService.js';

const MAX_ITEMS = 20;
const MAX_REASON = 240;

export const approvalTools: Tool[] = [
  {
    name: 'mcphub_request_access',
    description:
      `Discover first. Before calling tools marked Requires approval, batch the privileged calls here on this route (up to ${MAX_ITEMS} per batch). ` +
      'For privileged_tool, send the listed tool name only. Approval is reusable until expiry. ' +
      'For privileged_values (also legacy privileged), send the listed name and exact arguments for one use. Changed arguments need a new approval. ' +
      'Give one shared reason for Slack review. Pre-request newly needed tools the same way. ' +
      'Keep each requestId and check mcphub_request_status while pending. Do not resubmit. ' +
      'Only invoke allowed items on this route, without receipt IDs. Stop on denial.',
    inputSchema: {
      type: 'object',
      properties: {
        reason: {
          type: 'string',
          description: 'Explain the goal and intended changes to the reviewer. Omit secrets.',
          minLength: 1,
          maxLength: MAX_REASON,
        },
        items: {
          type: 'array',
          minItems: 1,
          maxItems: MAX_ITEMS,
          items: {
            type: 'object',
            properties: {
              tool: { type: 'string', description: 'Tool name as listed on this route.' },
              arguments: {
                type: 'object',
                description: 'Exact inputs for privileged_values. Omit for privileged_tool.',
              },
            },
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
        requestIds: { type: 'array', items: { type: 'string' }, minItems: 1, maxItems: MAX_ITEMS },
      },
      required: ['requestIds'],
    },
  },
];
export const approvalsEnabled = () => Boolean(process.env.MCPHUB_APPROVAL_WEBHOOK_URL);
export const isApprovalTool = (name: string) => approvalTools.some((t) => t.name === name);

// Route lookup and ordinary policy checks stay in the router. This adapter never dispatches a tool.
export async function handleApprovalBatch(
  name: string,
  input: Record<string, unknown> | undefined,
  subject: ApprovalInvocation['subject'],
  resolve: (
    tool: string,
    args: Record<string, unknown>,
  ) => Promise<Omit<ApprovalInvocation, 'subject' | 'reason'> | undefined>,
) {
  const status = name === 'mcphub_request_status';
  const items = status ? input?.requestIds : input?.items;
  const reason = typeof input?.reason === 'string' ? input.reason : '';
  if (
    !Array.isArray(items) ||
    !items.length ||
    items.length > MAX_ITEMS ||
    (!status && (!reason.trim() || reason.length > MAX_REASON))
  )
    throw new Error(`Expected 1–${MAX_ITEMS} items and a job reason for new requests`);

  const results = [];
  for (const item of items) {
    try {
      if (status) {
        if (typeof item !== 'string') throw new Error('Invalid receipt');
        results.push(await approvalStatus({ subject, receipt: item }));
        continue;
      }
      const args = item?.arguments ?? {};
      if (
        typeof item?.tool !== 'string' ||
        isApprovalTool(item.tool) ||
        typeof args !== 'object' ||
        Array.isArray(args) ||
        containsStagingRef(args)
      )
        throw new Error('Invalid plan');
      const target = await resolve(item.tool, args);
      if (!target) {
        results.push({ tool: item.tool, decision: 'not_required' });
        continue;
      }
      const response = await planApproval({ ...target, subject, reason });
      results.push({ tool: item.tool, mode: target.mode, ...response });
    } catch (error) {
      results.push({ decision: error instanceof ToolApprovalError ? error.status : 'unavailable' });
    }
  }
  return { content: [{ type: 'text' as const, text: JSON.stringify(results) }] };
}
