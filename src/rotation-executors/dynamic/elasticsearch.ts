import { BadRequest } from '../lib/errors.js';
import { apiCall, failure, httpUrl } from './api.js';
import {
  leaseExternalName,
  type DynamicSecretBaseInput,
  type DynamicSecretCreateInput,
  type DynamicSecretCreateResult,
  type DynamicSecretProvider,
  type DynamicSecretRevokeInput,
  type DynamicSecretSummary,
} from './types.js';

export type ElasticsearchDynamicSettings = {
  url: string;
  /** Elasticsearch role descriptors the key is limited to (verbatim) */
  roleDescriptors: Record<string, unknown>;
};

function auth(input: DynamicSecretBaseInput): string {
  const c = input.rootCredential;
  return c.apiKey ? `ApiKey ${c.apiKey}` : `Basic ${Buffer.from(`${c.username}:${c.password}`).toString('base64')}`;
}

const hdr = (input: DynamicSecretBaseInput) => ({ authorization: auth(input), 'content-type': 'application/json' });
const urlOf = (input: DynamicSecretBaseInput) => (input.settings as unknown as ElasticsearchDynamicSettings).url;

/**
 * Per-lease Elasticsearch / OpenSearch-compatible API keys (`POST /_security/api_key`). The key
 * carries `expiration` natively, so the cluster stops accepting it at expiry even if Vaultic's
 * sweep is down. Root credential: an `apiKey` (the base64 "encoded" form) or `username` +
 * `password` with the `manage_api_key` cluster privilege.
 */
export const elasticsearchDynamicProvider: DynamicSecretProvider = {
  name: 'elasticsearch-api-key',
  minTtlSeconds: 60,
  maxTtlSeconds: 365 * 24 * 3600,

  validateSettings(raw: unknown): ElasticsearchDynamicSettings {
    const r = (raw ?? {}) as Record<string, unknown>;
    const rd = r.roleDescriptors;
    if (!rd || typeof rd !== 'object' || Array.isArray(rd) || Object.keys(rd).length === 0 || Object.keys(rd).length > 20) {
      throw BadRequest('settings.roleDescriptors must be an object of 1-20 role descriptors (cluster/indices privileges).');
    }
    return { url: httpUrl(r.url, 'url'), roleDescriptors: rd as Record<string, unknown> };
  },

  validateRootCredential(raw: unknown): Record<string, string> {
    const r = (raw ?? {}) as Record<string, unknown>;
    if (typeof r.apiKey === 'string' && r.apiKey) return { apiKey: r.apiKey };
    if (typeof r.username === 'string' && r.username && typeof r.password === 'string' && r.password) {
      return { username: r.username, password: r.password };
    }
    throw BadRequest('Root credential must be { "apiKey": "..." } or { "username": "...", "password": "..." }.');
  },

  async validateRoot(input: DynamicSecretBaseInput): Promise<DynamicSecretSummary> {
    const label = `Elasticsearch test for "${input.key}"`;
    const res = await apiCall(label, `${urlOf(input)}/_security/_authenticate`, { headers: hdr(input), guardHost: true });
    if (!res.ok) throw failure(label, res, 'error.reason');
    return { summary: `Authenticated to ${new URL(urlOf(input)).host} as ${String(res.body?.username ?? 'root')}` };
  },

  async create(input: DynamicSecretCreateInput): Promise<DynamicSecretCreateResult> {
    const s = input.settings as unknown as ElasticsearchDynamicSettings;
    const label = `Creating Elasticsearch API key for "${input.key}"`;
    const res = await apiCall(label, `${s.url}/_security/api_key`, {
      method: 'POST',
      headers: hdr(input),
      guardHost: true,
      body: JSON.stringify({
        name: leaseExternalName(input.key, input.leaseId),
        expiration: `${input.ttlSeconds}s`,
        role_descriptors: s.roleDescriptors,
      }),
    });
    if (!res.ok || !res.body?.id || !res.body?.encoded) throw failure(label, res, 'error.reason');
    return {
      externalId: String(res.body.id),
      value: { apiKey: String(res.body.encoded), id: String(res.body.id), url: s.url },
    };
  },

  async revoke(input: DynamicSecretRevokeInput): Promise<DynamicSecretSummary> {
    const label = `Revoking Elasticsearch API key "${input.externalId}"`;
    const res = await apiCall(label, `${urlOf(input)}/_security/api_key`, {
      method: 'DELETE',
      headers: hdr(input),
      guardHost: true,
      body: JSON.stringify({ ids: [input.externalId] }),
    });
    if (!res.ok) throw failure(label, res, 'error.reason');
    return { summary: `Invalidated Elasticsearch API key "${input.externalId}"` };
  },
};
