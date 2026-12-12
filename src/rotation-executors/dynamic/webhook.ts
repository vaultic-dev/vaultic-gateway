import { BadRequest } from '../lib/errors.js';
import { SsrfBlockedError } from '../lib/ssrf-guard.js';
import { fetchWithSsrfGuard } from '../lib/http.js';
import { signPayload } from '../lib/hmac.js';
import {
  leaseExternalName,
  type DynamicSecretBaseInput,
  type DynamicSecretCreateInput,
  type DynamicSecretCreateResult,
  type DynamicSecretProvider,
  type DynamicSecretRenewInput,
  type DynamicSecretRevokeInput,
  type DynamicSecretSummary,
} from './types.js';

export type WebhookDynamicSettings = { endpoint: string };

function endpointOf(input: DynamicSecretBaseInput): string {
  return (input.settings as unknown as WebhookDynamicSettings).endpoint;
}

function errMessage(e: unknown): string {
  if (e instanceof Error) {
    return e.name === 'AbortError' || e.name === 'TimeoutError' ? 'Request timed out' : e.message;
  }
  return String(e);
}

/**
 * POSTs `{ phase, key, ... }` to the customer endpoint, signed with the root secret
 * (`x-vaultic-signature: sha256=<hmac>`, same scheme as outbound webhooks). Not retried: create
 * is not idempotent on the customer side, so a failure surfaces instead of minting twice.
 * Returns the parsed JSON body (or null when the endpoint replied with none).
 */
async function call(
  input: DynamicSecretBaseInput,
  phase: 'test' | 'create' | 'renew' | 'revoke',
  extra: Record<string, unknown>
): Promise<Record<string, unknown> | null> {
  const endpoint = endpointOf(input);
  const body = JSON.stringify({ phase, key: input.key, ...extra });
  let res: Response;
  try {
    res = await fetchWithSsrfGuard(endpoint, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-vaultic-signature': signPayload(input.rootCredential.secret!, body),
      },
      body,
    });
  } catch (e) {
    if (e instanceof SsrfBlockedError) {
      throw BadRequest(`Refusing to POST dynamic-secret ${phase} for "${input.key}" to non-public endpoint: ${e.message}`);
    }
    throw BadRequest(`Webhook ${phase} for "${input.key}" failed against ${endpoint}: ${errMessage(e)}`);
  }
  if (!res.ok) {
    throw BadRequest(`Webhook ${phase} for "${input.key}" failed against ${endpoint}: HTTP ${res.status}`);
  }
  return (await res.json().catch(() => null)) as Record<string, unknown> | null;
}

/**
 * The escape hatch for any system without a built-in provider. Vaultic POSTs signed JSON to a
 * customer endpoint, which creates/destroys the credential itself:
 *
 *   create → { phase: "create", key, leaseId, externalId, ttlSeconds, expiresAt }
 *            ← 2xx JSON { "value": { "<field>": "<string>", ... }, "externalId"?, "expiresAt"?,
 *                         "revocationData"? }
 *   renew  → { phase: "renew", key, externalId, newExpiresAt }          ← 2xx
 *   revoke → { phase: "revoke", key, externalId, revocationData? }      ← 2xx (idempotent)
 *   test   → { phase: "test", key }                                     ← 2xx
 *
 * `value` is returned to the caller exactly once and never stored. Endpoints must be public
 * (SSRF-guarded, redirects re-validated) and should verify the signature.
 */
export const webhookDynamicProvider: DynamicSecretProvider = {
  name: 'webhook',
  minTtlSeconds: 60,
  maxTtlSeconds: 31 * 24 * 3600,

  validateSettings(raw: unknown): WebhookDynamicSettings {
    const r = (raw ?? {}) as Record<string, unknown>;
    if (typeof r.endpoint !== 'string' || !r.endpoint) throw BadRequest('settings.endpoint is required.');
    let url: URL;
    try {
      url = new URL(r.endpoint);
    } catch {
      throw BadRequest('settings.endpoint must be a valid URL.');
    }
    if (url.protocol !== 'https:' && url.protocol !== 'http:') {
      throw BadRequest('settings.endpoint must be an http(s) URL.');
    }
    return { endpoint: url.toString() };
  },

  validateRootCredential(raw: unknown) {
    const r = (raw ?? {}) as Record<string, unknown>;
    if (typeof r.secret !== 'string' || r.secret.length < 16) {
      throw BadRequest('Root credential must be { "secret": "..." } (at least 16 characters, used to sign requests).');
    }
    return { secret: r.secret };
  },

  async validateRoot(input: DynamicSecretBaseInput): Promise<DynamicSecretSummary> {
    await call(input, 'test', {});
    return { summary: `Webhook ${new URL(endpointOf(input)).hostname} acknowledged the test request` };
  },

  async create(input: DynamicSecretCreateInput): Promise<DynamicSecretCreateResult> {
    const externalId = leaseExternalName(input.key, input.leaseId);
    const body = await call(input, 'create', {
      leaseId: input.leaseId,
      externalId,
      ttlSeconds: input.ttlSeconds,
      expiresAt: input.expiresAt,
    });
    const value = body?.value;
    if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length === 0) {
      throw BadRequest(`Webhook create for "${input.key}" returned no "value" object.`);
    }
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (typeof v !== 'string') throw BadRequest(`Webhook create for "${input.key}": value.${k} must be a string.`);
      out[k] = v;
    }
    let expiresAt: string | undefined;
    if (typeof body?.expiresAt === 'string') {
      const t = Date.parse(body.expiresAt);
      if (Number.isNaN(t)) throw BadRequest(`Webhook create for "${input.key}" returned an invalid expiresAt.`);
      expiresAt = new Date(t).toISOString();
    }
    return {
      externalId: typeof body?.externalId === 'string' && body.externalId ? body.externalId : externalId,
      value: out,
      revocationData: typeof body?.revocationData === 'string' ? body.revocationData : undefined,
      expiresAt,
    };
  },

  async renew(input: DynamicSecretRenewInput): Promise<DynamicSecretSummary> {
    await call(input, 'renew', { externalId: input.externalId, newExpiresAt: input.newExpiresAt });
    return { summary: `Webhook extended "${input.externalId}" until ${input.newExpiresAt}` };
  },

  async revoke(input: DynamicSecretRevokeInput): Promise<DynamicSecretSummary> {
    await call(input, 'revoke', { externalId: input.externalId, revocationData: input.revocationData });
    return { summary: `Webhook revoked "${input.externalId}"` };
  },
};
