import { isHostedModeEnabled } from '../services/hostedMode.js';
import { resolveBearerAuthHeaderName, resolveForwardAuthTokenHeaderName } from './bearerAuth.js';
import { getCachedSystemConfig } from './systemConfigCache.js';

const sensitiveHeaders = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'x-auth-token',
  'x-api-key',
]);

export const isSafePassthroughHeader = (name: string): boolean => {
  const normalized = name.trim().toLowerCase();
  const systemConfig = getCachedSystemConfig();
  // Hosted mode always accepts Authorization as a platform credential.
  const allowAuthorization =
    systemConfig?.routing?.allowAuthorizationPassthrough === true && !isHostedModeEnabled();
  // An opt-in must never forward the headers used for MCPHub authentication.
  return (
    Boolean(normalized) &&
    (!sensitiveHeaders.has(normalized) || (normalized === 'authorization' && allowAuthorization)) &&
    normalized !== resolveBearerAuthHeaderName(systemConfig).toLowerCase() &&
    normalized !== resolveForwardAuthTokenHeaderName(systemConfig)?.toLowerCase()
  );
};

const headerValueToString = (value: string | string[] | undefined): string | undefined => {
  if (Array.isArray(value)) {
    return value[0];
  }

  return typeof value === 'string' ? value : undefined;
};

const getHeaderValue = (
  headers: Record<string, string | string[] | undefined>,
  name: string,
): string | string[] | undefined => {
  if (headers[name]) {
    return headers[name];
  }

  const lowerName = name.toLowerCase();
  if (headers[lowerName]) {
    return headers[lowerName];
  }

  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === lowerName) {
      return value;
    }
  }

  return undefined;
};

export const collectPassthroughHeaders = (
  requestHeaders: Record<string, string | string[] | undefined> | null,
  passthroughHeaderNames?: string[],
): Record<string, string> => {
  if (
    !requestHeaders ||
    !Array.isArray(passthroughHeaderNames) ||
    passthroughHeaderNames.length === 0
  ) {
    return {};
  }

  const passthroughHeaders: Record<string, string> = {};

  for (const headerName of passthroughHeaderNames) {
    const normalizedHeaderName = headerName.trim();
    if (!isSafePassthroughHeader(normalizedHeaderName)) {
      continue;
    }

    const headerValue = headerValueToString(getHeaderValue(requestHeaders, normalizedHeaderName));

    if (headerValue !== undefined) {
      passthroughHeaders[normalizedHeaderName] = headerValue;
    }
  }

  return passthroughHeaders;
};
