import { ClientSecretCredential } from '@azure/identity';
import { BadRequest } from '../lib/errors.js';
import { apiCall, failure, requireString } from './api.js';
import {
  leaseExternalName,
  type DynamicSecretBaseInput,
  type DynamicSecretCreateInput,
  type DynamicSecretCreateResult,
  type DynamicSecretProvider,
  type DynamicSecretRevokeInput,
  type DynamicSecretSummary,
} from './types.js';

const GRAPH = 'https://graph.microsoft.com/v1.0';
const GUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export type AzureDynamicSettings = {
  tenantId: string;
  /** object id of the target app registration the client secrets are added to */
  applicationObjectId: string;
  /** application (client) id of that app registration — handed to the consumer */
  applicationClientId: string;
};

async function token(input: DynamicSecretBaseInput): Promise<string> {
  const s = input.settings as unknown as AzureDynamicSettings;
  try {
    const t = await new ClientSecretCredential(s.tenantId, input.rootCredential.clientId!, input.rootCredential.clientSecret!)
      .getToken('https://graph.microsoft.com/.default');
    if (!t?.token) throw new Error('no access token returned');
    return t.token;
  } catch (e) {
    throw BadRequest(`Authenticating the Azure root app for "${input.key}" failed: ${e instanceof Error ? e.message : String(e)}`);
  }
}

async function graph(input: DynamicSecretBaseInput, label: string, path: string, method: string, body?: unknown) {
  const s = input.settings as unknown as AzureDynamicSettings;
  return apiCall(label, `${GRAPH}/applications/${s.applicationObjectId}${path}`, {
    method,
    headers: { authorization: `Bearer ${await token(input)}`, 'content-type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

/**
 * Per-lease client secrets on an Azure AD app registration (`addPassword` with `endDateTime`,
 * so Entra stops accepting the secret at expiry; `removePassword` on revoke). The root
 * credential is another app registration with Application.ReadWrite.OwnedBy (and ownership of
 * the target app) or Application.ReadWrite.All. New secrets can take a minute to propagate.
 */
export const azureDynamicProvider: DynamicSecretProvider = {
  name: 'azure-app-secret',
  minTtlSeconds: 300,
  maxTtlSeconds: 365 * 24 * 3600,

  validateSettings(raw: unknown): AzureDynamicSettings {
    const r = (raw ?? {}) as Record<string, unknown>;
    const out = {
      tenantId: requireString(r, 'tenantId'),
      applicationObjectId: requireString(r, 'applicationObjectId'),
      applicationClientId: requireString(r, 'applicationClientId'),
    };
    for (const [k, v] of Object.entries(out)) {
      if (!GUID_REGEX.test(v)) throw BadRequest(`settings.${k} must be a GUID.`);
    }
    return out;
  },

  validateRootCredential(raw: unknown) {
    const r = (raw ?? {}) as Record<string, unknown>;
    if (typeof r.clientId !== 'string' || !GUID_REGEX.test(r.clientId) || typeof r.clientSecret !== 'string' || !r.clientSecret) {
      throw BadRequest('Root credential must be { "clientId": "<guid>", "clientSecret": "..." }.');
    }
    return { clientId: r.clientId, clientSecret: r.clientSecret };
  },

  async validateRoot(input: DynamicSecretBaseInput): Promise<DynamicSecretSummary> {
    const label = `Azure test for "${input.key}"`;
    const res = await graph(input, label, '', 'GET');
    if (!res.ok) throw failure(label, res, 'error.message');
    return { summary: `Graph access to application ${(input.settings as unknown as AzureDynamicSettings).applicationObjectId} verified` };
  },

  async create(input: DynamicSecretCreateInput): Promise<DynamicSecretCreateResult> {
    const s = input.settings as unknown as AzureDynamicSettings;
    const label = `Creating Azure client secret for "${input.key}"`;
    const res = await graph(input, label, '/addPassword', 'POST', {
      passwordCredential: { displayName: leaseExternalName(input.key, input.leaseId), endDateTime: input.expiresAt },
    });
    if (!res.ok || !res.body?.keyId || !res.body?.secretText) throw failure(label, res, 'error.message');
    return {
      externalId: String(res.body.keyId),
      value: { tenantId: s.tenantId, clientId: s.applicationClientId, clientSecret: String(res.body.secretText) },
      expiresAt: typeof res.body.endDateTime === 'string' ? res.body.endDateTime : undefined,
    };
  },

  async revoke(input: DynamicSecretRevokeInput): Promise<DynamicSecretSummary> {
    if (!GUID_REGEX.test(input.externalId)) throw BadRequest(`Lease key id "${input.externalId}" is invalid.`);
    const label = `Revoking Azure client secret "${input.externalId}"`;
    const res = await graph(input, label, '/removePassword', 'POST', { keyId: input.externalId });
    // Graph answers an unknown keyId with 400 "No password credential found" (older tenants: 404).
    const msg = String(res.body?.error?.message ?? '');
    if (res.status === 404 || (res.status === 400 && /no password credential/i.test(msg))) {
      return { summary: `Azure client secret "${input.externalId}" was already gone` };
    }
    if (!res.ok) throw failure(label, res, 'error.message');
    return { summary: `Removed Azure client secret "${input.externalId}"` };
  },
};
