import { BadRequest } from '../lib/errors.js';
import { apiCall, failure } from './api.js';
import {
  leaseExternalName,
  type DynamicSecretBaseInput,
  type DynamicSecretCreateInput,
  type DynamicSecretCreateResult,
  type DynamicSecretProvider,
  type DynamicSecretRevokeInput,
  type DynamicSecretSummary,
} from './types.js';

const API = 'https://api.cloudflare.com/client/v4';
const TOKEN_ID_REGEX = /^[a-f0-9]{32}$/i;

export type CloudflareDynamicSettings = { policies: Record<string, unknown>[] };

function headers(input: DynamicSecretBaseInput) {
  return { authorization: `Bearer ${input.rootCredential.apiToken}`, 'content-type': 'application/json' };
}

const errPaths = ['errors'];

/**
 * Per-lease Cloudflare API tokens (`POST /user/tokens` with `expires_on`, so Cloudflare itself
 * stops honouring the token at expiry). `policies` is the Cloudflare policy array verbatim —
 * effect, resources and permission_groups. The root credential is an API token that has the
 * "API Tokens: Edit" user permission and can itself grant every permission group listed.
 */
export const cloudflareDynamicProvider: DynamicSecretProvider = {
  name: 'cloudflare-api-token',
  minTtlSeconds: 300,
  maxTtlSeconds: 31 * 24 * 3600,

  validateSettings(raw: unknown): CloudflareDynamicSettings {
    const r = (raw ?? {}) as Record<string, unknown>;
    if (!Array.isArray(r.policies) || r.policies.length === 0 || r.policies.length > 20) {
      throw BadRequest('settings.policies must list 1-20 Cloudflare token policies.');
    }
    r.policies.forEach((p, i) => {
      const o = p as Record<string, unknown> | null;
      if (
        !o || typeof o !== 'object' ||
        (o.effect !== 'allow' && o.effect !== 'deny') ||
        !o.resources || typeof o.resources !== 'object' || Array.isArray(o.resources) ||
        !Array.isArray(o.permission_groups) || o.permission_groups.length === 0
      ) {
        throw BadRequest(`settings.policies[${i}] needs "effect" (allow|deny), "resources" and non-empty "permission_groups".`);
      }
    });
    return { policies: r.policies as Record<string, unknown>[] };
  },

  validateRootCredential(raw: unknown) {
    const r = (raw ?? {}) as Record<string, unknown>;
    if (typeof r.apiToken !== 'string' || !r.apiToken) throw BadRequest('Root credential must be { "apiToken": "..." }.');
    return { apiToken: r.apiToken };
  },

  async validateRoot(input: DynamicSecretBaseInput): Promise<DynamicSecretSummary> {
    const label = `Cloudflare test for "${input.key}"`;
    const res = await apiCall(label, `${API}/user/tokens/verify`, { headers: headers(input) });
    if (!res.ok || res.body?.result?.status !== 'active') throw failure(label, res, ...errPaths);
    return { summary: 'Cloudflare root token verified (active)' };
  },

  async create(input: DynamicSecretCreateInput): Promise<DynamicSecretCreateResult> {
    const s = input.settings as unknown as CloudflareDynamicSettings;
    const name = leaseExternalName(input.key, input.leaseId);
    const label = `Creating Cloudflare token for "${input.key}"`;
    const res = await apiCall(label, `${API}/user/tokens`, {
      method: 'POST',
      headers: headers(input),
      body: JSON.stringify({ name, policies: s.policies, expires_on: input.expiresAt }),
    });
    const t = res.body?.result;
    if (!res.ok || !t?.id || !t?.value) throw failure(label, res, ...errPaths);
    return { externalId: String(t.id), value: { apiToken: String(t.value), tokenId: String(t.id), name } };
  },

  async revoke(input: DynamicSecretRevokeInput): Promise<DynamicSecretSummary> {
    if (!TOKEN_ID_REGEX.test(input.externalId)) throw BadRequest(`Lease token id "${input.externalId}" is invalid.`);
    const label = `Revoking Cloudflare token "${input.externalId}"`;
    const res = await apiCall(label, `${API}/user/tokens/${input.externalId}`, { method: 'DELETE', headers: headers(input) });
    if (res.status === 404) return { summary: `Cloudflare token "${input.externalId}" was already gone` };
    if (!res.ok) throw failure(label, res, ...errPaths);
    return { summary: `Deleted Cloudflare token "${input.externalId}"` };
  },
};
