import { GoogleAuth } from 'google-auth-library';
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

const SA_EMAIL_REGEX = /^[a-z][a-z0-9-]{4,28}[a-z0-9]@[a-z][a-z0-9-]{4,28}[a-z0-9]\.iam\.gserviceaccount\.com$/;
const SCOPE_REGEX = /^https:\/\/www\.googleapis\.com\/auth\/[A-Za-z0-9._\/-]+$/;
const DEFAULT_SCOPES = ['https://www.googleapis.com/auth/cloud-platform'];

export type GcpDynamicSettings = { serviceAccountEmail: string; scopes: string[] };

async function rootToken(input: DynamicSecretBaseInput): Promise<string> {
  let credentials: Record<string, unknown>;
  try {
    credentials = JSON.parse(input.rootCredential.serviceAccountKey!);
  } catch {
    throw BadRequest('Root credential serviceAccountKey is not valid JSON.');
  }
  try {
    const client = await new GoogleAuth({ credentials, scopes: DEFAULT_SCOPES }).getClient();
    const { token } = await client.getAccessToken();
    if (!token) throw new Error('no access token returned');
    return token;
  } catch (e) {
    throw BadRequest(`Authenticating the GCP root service account for "${input.key}" failed: ${e instanceof Error ? e.message : String(e)}`);
  }
}

async function generate(input: DynamicSecretBaseInput, lifetimeSeconds: number) {
  const s = input.settings as unknown as GcpDynamicSettings;
  const label = `GCP generateAccessToken for "${input.key}"`;
  const res = await apiCall(
    label,
    `https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/${encodeURIComponent(s.serviceAccountEmail)}:generateAccessToken`,
    {
      method: 'POST',
      headers: { authorization: `Bearer ${await rootToken(input)}`, 'content-type': 'application/json' },
      body: JSON.stringify({ scope: s.scopes, lifetime: `${lifetimeSeconds}s` }),
    }
  );
  if (!res.ok || !res.body?.accessToken) throw failure(label, res, 'error.message');
  return res.body as { accessToken: string; expireTime: string };
}

/**
 * GCP service-account impersonation: each lease is an OAuth access token for the target service
 * account, minted by the root service account via `generateAccessToken` (the GCP analogue of STS
 * AssumeRole). Tokens expire natively (max 1h) and can't be revoked or extended. The root
 * account needs roles/iam.serviceAccountTokenCreator on the target.
 */
export const gcpImpersonationDynamicProvider: DynamicSecretProvider = {
  name: 'gcp-service-account-impersonation',
  minTtlSeconds: 60,
  maxTtlSeconds: 3600,

  validateSettings(raw: unknown): GcpDynamicSettings {
    const r = (raw ?? {}) as Record<string, unknown>;
    const serviceAccountEmail = requireString(r, 'serviceAccountEmail');
    if (!SA_EMAIL_REGEX.test(serviceAccountEmail)) {
      throw BadRequest('settings.serviceAccountEmail must be a service account email, e.g. app@project.iam.gserviceaccount.com.');
    }
    const scopes = r.scopes === undefined ? DEFAULT_SCOPES : r.scopes;
    if (!Array.isArray(scopes) || scopes.length === 0 || scopes.length > 20 || scopes.some(x => typeof x !== 'string' || !SCOPE_REGEX.test(x))) {
      throw BadRequest('settings.scopes must be a list of https://www.googleapis.com/auth/... scopes.');
    }
    return { serviceAccountEmail, scopes: scopes as string[] };
  },

  validateRootCredential(raw: unknown) {
    const r = (raw ?? {}) as Record<string, unknown>;
    if (typeof r.serviceAccountKey !== 'string' || !r.serviceAccountKey) {
      throw BadRequest('Root credential must be { "serviceAccountKey": "<service account key JSON as a string>" }.');
    }
    try {
      const k = JSON.parse(r.serviceAccountKey) as Record<string, unknown>;
      if (typeof k.client_email !== 'string' || typeof k.private_key !== 'string') throw new Error();
    } catch {
      throw BadRequest('serviceAccountKey must be a service account key file (JSON with client_email and private_key).');
    }
    return { serviceAccountKey: r.serviceAccountKey };
  },

  async validateRoot(input: DynamicSecretBaseInput): Promise<DynamicSecretSummary> {
    await generate(input, 600);
    return { summary: `Impersonating ${(input.settings as unknown as GcpDynamicSettings).serviceAccountEmail} succeeded` };
  },

  async create(input: DynamicSecretCreateInput): Promise<DynamicSecretCreateResult> {
    const t = await generate(input, input.ttlSeconds);
    return {
      externalId: leaseExternalName(input.key, input.leaseId),
      value: { accessToken: t.accessToken, expiration: t.expireTime },
      expiresAt: t.expireTime,
    };
  },

  async revoke(input: DynamicSecretRevokeInput): Promise<DynamicSecretSummary> {
    return { summary: `GCP token "${input.externalId}" recorded as revoked; it remains valid until its native expiry` };
  },
};
