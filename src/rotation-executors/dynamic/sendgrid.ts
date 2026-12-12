import { BadRequest } from '../lib/errors.js';
import { apiCall, failure, stringList } from './api.js';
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

const API = 'https://api.sendgrid.com/v3';
const SCOPE_REGEX = /^[a-z0-9_.]{2,80}$/;
const KEY_ID_REGEX = /^[A-Za-z0-9_-]{6,64}$/;

export type SendgridDynamicSettings = { scopes: string[] };

const hdr = (input: DynamicSecretBaseInput) => ({
  authorization: `Bearer ${input.rootCredential.apiKey}`,
  'content-type': 'application/json',
});

/**
 * Per-lease SendGrid API keys limited to the listed scopes (e.g. "mail.send"). SendGrid keys
 * don't expire, so Vaultic's expiry sweep deletes them. The root key needs the API Keys scopes
 * (api_keys.create/read/delete) and cannot grant scopes it doesn't hold.
 */
export const sendgridDynamicProvider: DynamicSecretProvider = {
  name: 'sendgrid-api-key',
  minTtlSeconds: 60,
  maxTtlSeconds: 31 * 24 * 3600,

  validateSettings(raw: unknown): SendgridDynamicSettings {
    return { scopes: stringList((raw ?? {}) as Record<string, unknown>, 'scopes', SCOPE_REGEX, 100) };
  },

  validateRootCredential(raw: unknown) {
    const r = (raw ?? {}) as Record<string, unknown>;
    if (typeof r.apiKey !== 'string' || !r.apiKey) throw BadRequest('Root credential must be { "apiKey": "..." }.');
    return { apiKey: r.apiKey };
  },

  async validateRoot(input: DynamicSecretBaseInput): Promise<DynamicSecretSummary> {
    const label = `SendGrid test for "${input.key}"`;
    const res = await apiCall(label, `${API}/api_keys?limit=1`, { headers: hdr(input) });
    if (!res.ok) throw failure(label, res, 'errors');
    return { summary: 'SendGrid root key accepted (api_keys.read)' };
  },

  async create(input: DynamicSecretCreateInput): Promise<DynamicSecretCreateResult> {
    const s = input.settings as unknown as SendgridDynamicSettings;
    const label = `Creating SendGrid key for "${input.key}"`;
    const res = await apiCall(label, `${API}/api_keys`, {
      method: 'POST',
      headers: hdr(input),
      body: JSON.stringify({ name: leaseExternalName(input.key, input.leaseId), scopes: s.scopes }),
    });
    if (!res.ok || !res.body?.api_key || !res.body?.api_key_id) throw failure(label, res, 'errors');
    return { externalId: String(res.body.api_key_id), value: { apiKey: String(res.body.api_key) } };
  },

  async renew(input: DynamicSecretRenewInput): Promise<DynamicSecretSummary> {
    if (!KEY_ID_REGEX.test(input.externalId)) throw BadRequest(`Lease key id "${input.externalId}" is invalid.`);
    const label = `Renewing SendGrid key "${input.externalId}"`;
    const res = await apiCall(label, `${API}/api_keys/${input.externalId}`, { headers: hdr(input) });
    if (res.status === 404) throw BadRequest(`SendGrid key "${input.externalId}" no longer exists; it cannot be renewed.`);
    if (!res.ok) throw failure(label, res, 'errors');
    return { summary: `Extended "${input.externalId}" until ${input.newExpiresAt}` };
  },

  async revoke(input: DynamicSecretRevokeInput): Promise<DynamicSecretSummary> {
    if (!KEY_ID_REGEX.test(input.externalId)) throw BadRequest(`Lease key id "${input.externalId}" is invalid.`);
    const label = `Revoking SendGrid key "${input.externalId}"`;
    const res = await apiCall(label, `${API}/api_keys/${input.externalId}`, { method: 'DELETE', headers: hdr(input) });
    if (res.status === 404) return { summary: `SendGrid key "${input.externalId}" was already gone` };
    if (!res.ok) throw failure(label, res, 'errors');
    return { summary: `Deleted SendGrid API key "${input.externalId}"` };
  },
};
