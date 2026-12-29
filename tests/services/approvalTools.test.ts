import { expect, it, jest } from '@jest/globals';
import { handleApprovalBatch, withApprovalTools } from '../../src/services/approvals/tools.js';

const request = 'mcphub_request_access';

it('keeps approval tool names available upstream when the webhook is disabled', () => {
  const env = jest.replaceProperty(process, 'env', {
    ...process.env,
    MCPHUB_APPROVAL_WEBHOOK_URL: '',
  });
  try {
    const listed = { tools: [{ name: request, inputSchema: { type: 'object' as const } }] };
    expect(withApprovalTools(listed)).toBe(listed);
    process.env.MCPHUB_APPROVAL_WEBHOOK_URL = 'https://example.test';
    const enabled = withApprovalTools(listed);
    expect(enabled.tools.map((t) => t.name)).toEqual([request, 'mcphub_request_status']);
  } finally {
    env.restore();
  }
});

it('rejects invalid batches before route resolution', async () => {
  const resolve = jest.fn(async () => undefined);
  const item = { tool: 'server-tool' };
  for (const args of [
    { items: [item], reason: ' ' },
    { items: [item], reason: 'a'.repeat(241) },
    { items: [], reason: 'Test' },
    { items: Array(21).fill(item), reason: 'Test' },
  ]) {
    await expect(
      handleApprovalBatch({ name: request, arguments: args }, resolve),
    ).rejects.toThrow();
  }
  expect(resolve).not.toHaveBeenCalled();
});
