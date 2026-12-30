import type { Client } from '../../clients/mcpSdkClient.js';
import type { ServerInfo, Tool, ToolPolicyAudit } from '../../types/index.js';
import { collectPassthroughHeaders } from '../../utils/passthroughHeaders.js';
import { resolveAuthorizationSubject } from '../authorization/index.js';
import { containsStagingRef } from '../fileStaging/dispatch.js';
import { RequestContextService } from '../requestContextService.js';
import {
  type ApprovalInvocation,
  approvalMode,
  authorizePrivilegedTool,
  ToolApprovalError,
} from './service.js';

interface Context {
  group: string;
  tags(info: ServerInfo, tool: Tool): readonly string[] | undefined;
  httpHeaders(names?: string[]): Record<string, string> | undefined;
  withoutHiddenArguments<T>(info: ServerInfo, name: string, args: T): T;
  onRequired(): void;
  audit(): ToolPolicyAudit | undefined;
}

function mcpHeaders(info: ServerInfo) {
  if (!info.config?.passthroughHeaders?.length) return undefined;
  const headers = collectPassthroughHeaders(
    RequestContextService.getInstance().getHeaders(),
    info.config.passthroughHeaders,
  );
  return Object.keys(headers).length ? headers : undefined;
}

// Both paths bind the same resolved target. Only invocation consumes approval.
export function createApprovalGate(ctx: Context) {
  function target(info: ServerInfo, tool: Tool, name: string, policy?: ToolPolicyAudit) {
    const mode = approvalMode(ctx.tags(info, tool));
    if (!mode) return undefined;
    return {
      mode,
      server: info.name,
      serverConfig: info.config,
      serverId: policy?.serverId,
      tool: name,
      route: ctx.group,
      groupId: policy?.groupId,
    } as const;
  }

  function plan(
    info: ServerInfo,
    tool: Tool,
    name: string,
    args: unknown,
    policy: ToolPolicyAudit,
  ) {
    const scope = target(info, tool, name, policy);
    if (!scope) return undefined;
    const headers = info.openApiClient
      ? ctx.httpHeaders(info.config?.openapi?.passthroughHeaders)
      : info.graphqlClient
        ? ctx.httpHeaders(info.config?.graphql?.passthroughHeaders)
        : mcpHeaders(info);
    return {
      ...scope,
      dispatchContext: { headers },
      arguments: ctx.withoutHiddenArguments(info, name, args),
    };
  }

  function approvalFor(info: ServerInfo, tool: Tool, name: string) {
    const audit = ctx.audit();
    const scope = target(info, tool, name, audit);
    if (!scope) return undefined;
    ctx.onRequired();
    return async (args: unknown, dispatchContext: ApprovalInvocation['dispatchContext']) => {
      try {
        if (containsStagingRef(args)) throw new ToolApprovalError('unavailable');
        const id = await authorizePrivilegedTool({
          ...scope,
          subject: resolveAuthorizationSubject(),
          arguments: args,
          dispatchContext,
        });
        if (audit) audit.reason = `approval-allowed:${id}`;
      } catch (error) {
        if (audit && error instanceof ToolApprovalError) {
          audit.decision = 'deny';
          audit.reason = `approval-${error.status}${error.approvalId ? `:${error.approvalId}` : ''}`;
        }
        throw error;
      }
    };
  }

  async function preparedHttpArguments(
    info: ServerInfo,
    tool: Tool,
    name: string,
    args: unknown,
    headers?: Record<string, string>,
    stateId?: string,
  ) {
    const prepared = ctx.withoutHiddenArguments(info, name, args);
    const approve = approvalFor(info, tool, name);
    if (approve) await approve(prepared, { headers, stateId });
    return prepared;
  }

  function mcpApproval(info: ServerInfo, tool: Tool, name: string, args: unknown) {
    const approve = approvalFor(info, tool, name);
    if (!approve) return undefined;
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

      return approve(toolParams.arguments ?? {}, {
        ...toolParams._meta,
        headers: mcpHeaders(info),
      });
    };
  }
  return { plan, preparedHttpArguments, mcpApproval };
}
