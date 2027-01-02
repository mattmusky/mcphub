import type { Target } from './approvalWebhook.js';

// Only a configured tool tag can relax the default. Never inherit access from a server.
export const approvalMode = (tags?: readonly string[]): Target['mode'] | undefined => {
  const access = new Set(
    tags?.map((tag) => tag.trim().toLowerCase()).filter((tag) => tag.startsWith('access_')),
  );
  // Missing, conflicting and unknown access tags all require exact approval.
  if (access.size === 1) {
    if (access.has('access_auto')) return undefined;
    if (access.has('access_task')) return 'tool';
  }
  return 'exact';
};
