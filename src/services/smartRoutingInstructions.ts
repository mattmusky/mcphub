import { getSmartRoutingConfig } from '../utils/smartRouting.js';
import { normalizeCodeModeConfig, type ResolvedCodeModeConfig } from './codeMode/types.js';

// Built-in initialize instructions for $smart and $smart/<group>. Clients put
// them in the system prompt; those that defer tool loading show the model only
// tool names, so this says when to reach for the meta-tools, not how they work.

const SEARCH_PREFIX =
  "This server exposes tools from many MCP servers behind search. When you need a capability and don't know which tool provides it, call search_tools with a short description of the task";

const APPROVAL_HINT =
  'Follow the approval cue on each result. Call access_auto directly. Request access_task by tool name only and access_once (default) with exact arguments, including {} for no inputs. ' +
  'Prefer one mcphub_request_access batch for gated tools you know you need together. Request new needs later under the same task. Wait for allow via mcphub_request_status before using call_tool with the returned task.';

export const SMART_ROUTING_INSTRUCTION = `${SEARCH_PREFIX}. ${APPROVAL_HINT} Use call_tool with the exact tool name from the results and the arguments its schema asks for.`;

// describe_tool exists exactly when search hits can come back without an
// inputSchema (see buildSmartRoutingMetaTools): always under progressive
// disclosure, past the first fullSchemaTopN hits otherwise.
export const buildSearchInstruction = (
  progressiveDisclosure: boolean,
  fullSchemaTopN: number | undefined,
): string => {
  if (progressiveDisclosure) {
    return `${SEARCH_PREFIX}. Results carry no parameter schema: call describe_tool on the tool you pick to get it. ${APPROVAL_HINT} Use call_tool with the exact tool name and the arguments that schema asks for.`;
  }
  if (fullSchemaTopN !== undefined) {
    return `${SMART_ROUTING_INSTRUCTION} If the result you pick has no inputSchema, call describe_tool on it first to get one.`;
  }
  return SMART_ROUTING_INSTRUCTION;
};

// Only when and why: the execute_code description carries the sandbox API and
// the configured limits, so they are not repeated (or allowed to drift) here.
export const buildCodeModeInstruction = (codeMode: ResolvedCodeModeConfig): string | undefined => {
  if (!codeMode.enabled) {
    return undefined;
  }
  const readOnly = codeMode.readOnlyVariantEnabled
    ? ' Use execute_code_read instead when the task only reads data.'
    : '';
  return `Use call_tool with the approved task for gated tools. Prefer execute_code over chaining search_tools and call_tool for access_auto tools when a task needs several tool calls, feeds one result into the next, spans servers, or returns large output that only needs filtering or counting: do that work in the sandbox and return only the result. See its tool description for the sandbox API and limits.${readOnly}`;
};

/** The built-in hints for a smart routing route, or undefined when smart routing is off. */
export const getSmartRoutingInstructions = async (): Promise<string | undefined> => {
  const smartRoutingConfig = await getSmartRoutingConfig();
  if (!smartRoutingConfig.enabled) {
    return undefined;
  }
  const codeModeHint = buildCodeModeInstruction(
    normalizeCodeModeConfig(smartRoutingConfig.codeMode),
  );
  const searchHint = buildSearchInstruction(
    smartRoutingConfig.progressiveDisclosure ?? false,
    smartRoutingConfig.fullSchemaTopN,
  );
  return [searchHint, codeModeHint].filter(Boolean).join('\n\n');
};
