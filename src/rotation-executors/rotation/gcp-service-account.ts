import { GoogleAuth } from 'google-auth-library';
import type {
  RotationExecutionInput,
  RotationExecutionResult,
  RotationExecutor,
  RotationRetirementInput,
  RotationRetirementResult,
} from './types.js';
import { BadRequest } from '../lib/errors.js';

const IAM_API_BASE = 'https://iam.googleapis.com/v1';
const REQUEST_TIMEOUT_MS = 15_000;
const CLOUD_PLATFORM_SCOPE = 'https://www.googleapis.com/auth/cloud-platform';

/** The service-account JSON key file's own shape — this is `currentValue`/`newValue` verbatim,
 *  not a Vaultic-specific wrapper, so a rotated secret is a drop-in replacement for the
 *  downstream `GOOGLE_APPLICATION_CREDENTIALS` file it came from. */
interface GcpServiceAccountKey {
  type?: string;
  project_id?: string;
  private_key_id?: string;
  private_key?: string;
  client_email?: string;
  [k: string]: unknown;
}

function parseGcpKey(value: string, key: string, label = 'Current value'): GcpServiceAccountKey {
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    throw BadRequest(`${label} for "${key}" isn't valid JSON — expected a GCP service account key file.`);
  }
  const record = parsed as GcpServiceAccountKey | null;
  if (
    !record ||
    typeof record.project_id !== 'string' || !record.project_id ||
    typeof record.client_email !== 'string' || !record.client_email ||
    typeof record.private_key !== 'string' || !record.private_key
  ) {
    throw BadRequest(
      `${label} for "${key}" doesn't look like a GCP service account key file — missing ` +
        `"project_id"/"client_email"/"private_key".`
    );
  }
  return record;
}

function gcpErrorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

async function accessTokenFor(credentials: GcpServiceAccountKey, key: string): Promise<string> {
  const auth = new GoogleAuth({ credentials, scopes: [CLOUD_PLATFORM_SCOPE] });
  try {
    const client = await auth.getClient();
    const { token } = await client.getAccessToken();
    if (!token) throw new Error('no access token returned');
    return token;
  } catch (e) {
    throw BadRequest(
      `GCP service account rotation for "${key}" failed authenticating with the service account key: ${gcpErrorMessage(e)}`
    );
  }
}

interface IamCreateKeyResponse {
  name?: string; // projects/{p}/serviceAccounts/{email}/keys/{keyId}
  privateKeyData?: string; // base64-encoded JSON key file
}

function keyIdFromName(name: string): string {
  return name.split('/').pop() ?? name;
}

/**
 * GCP IAM service account key rotation: the same create/verify/delete shape as aws-iam.ts, using
 * Google's equivalent resource — `POST /v1/{serviceAccount}/keys` mints a new key (returned as a
 * base64-encoded JSON key file, `DELETE /v1/{serviceAccount}/keys/{keyId}` removes one. GCP allows
 * up to 10 user-managed keys per service account (vs. AWS IAM's 2), so — unlike aws-iam — this
 * executor does not translate a create failure into "retire first"; hitting the cap after normal
 * rotation cadence would mean several outstanding un-retired keys, which is itself worth
 * surfacing as the raw API error rather than papering over.
 *
 * Self-service: authenticates using the current key's own credentials via `google-auth-library`'s
 * `GoogleAuth`, which handles the service-account JWT-bearer OAuth2 flow — no ambient GCP
 * credentials on the server. The service account needs `iam.serviceAccountKeys.create` and
 * `iam.serviceAccountKeys.delete` on itself (e.g. the predefined `roles/iam.serviceAccountKeyAdmin`
 * role scoped to its own resource), the GCP analogue of aws-iam's self-scoped IAM policy.
 *
 * Verification calls `serviceAccounts.get` (needs `iam.serviceAccounts.get`, part of the same
 * predefined role) with the *new* key before trusting it, mirroring aws-iam's `GetUser` check; on
 * failure the new key is deleted and the original is left untouched.
 *
 * Fixed Google API host, so — like aws-iam/cloudflare — no SSRF concern and no
 * ROTATION_ALLOWED_HOSTS involvement. `retire()` is deferred from `execute()` so the grace window
 * is real, matching aws-iam.
 */
export const gcpServiceAccountRotationExecutor: RotationExecutor = {
  name: 'gcp-service-account',

  async execute(input: RotationExecutionInput): Promise<RotationExecutionResult> {
    const oldKey = parseGcpKey(input.currentValue, input.key);
    const resourcePath = `projects/${oldKey.project_id}/serviceAccounts/${oldKey.client_email}`;
    const oldToken = await accessTokenFor(oldKey, input.key);

    let createRes: Response;
    try {
      createRes = await fetch(`${IAM_API_BASE}/${resourcePath}/keys`, {
        method: 'POST',
        headers: { authorization: `Bearer ${oldToken}`, 'content-type': 'application/json' },
        body: JSON.stringify({}),
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
    } catch (e) {
      throw BadRequest(
        `GCP service account rotation for "${input.key}" failed creating a new key: ${gcpErrorMessage(e)}`
      );
    }
    const created = (await createRes.json().catch(() => null)) as IamCreateKeyResponse | null;
    if (!createRes.ok || !created?.name || !created.privateKeyData) {
      const body = (await createRes.text?.().catch(() => '')) ?? '';
      throw BadRequest(
        `GCP service account rotation for "${input.key}" failed creating a new key: HTTP ${createRes.status}${body ? ` — ${body}` : ''}`
      );
    }

    const newKeyId = keyIdFromName(created.name);
    const newKeyJson = Buffer.from(created.privateKeyData, 'base64').toString('utf8');
    let newKey: GcpServiceAccountKey;
    try {
      newKey = parseGcpKey(newKeyJson, input.key, 'The newly-created key');
    } catch (e) {
      await fetch(`${IAM_API_BASE}/${resourcePath}/keys/${newKeyId}`, {
        method: 'DELETE',
        headers: { authorization: `Bearer ${oldToken}` },
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      }).catch(() => undefined);
      throw e;
    }

    try {
      const newToken = await accessTokenFor(newKey, input.key);
      const verifyRes = await fetch(`${IAM_API_BASE}/${resourcePath}`, {
        headers: { authorization: `Bearer ${newToken}` },
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
      if (!verifyRes.ok) {
        throw new Error(`GetServiceAccount returned HTTP ${verifyRes.status}`);
      }
    } catch (e) {
      await fetch(`${IAM_API_BASE}/${resourcePath}/keys/${newKeyId}`, {
        method: 'DELETE',
        headers: { authorization: `Bearer ${oldToken}` },
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      }).catch(() => undefined);
      const message = e instanceof Error ? e.message : String(e);
      throw BadRequest(
        `GCP service account rotation for "${input.key}" created a new key but it failed ` +
          `verification: ${message}. The new key was deleted; the original key is untouched.`
      );
    }

    const oldKeyId = oldKey.private_key_id ?? '(unknown)';
    return {
      newValue: newKeyJson,
      summary:
        `Rotated GCP service account "${oldKey.client_email}" key: created ${newKeyId.slice(0, 8)}... ` +
        `and verified it works. The old key ${String(oldKeyId).slice(0, 8)}... is still active until ` +
        `it is retired.`,
      previousCredential: 'retained',
    };
  },

  async retire(input: RotationRetirementInput): Promise<RotationRetirementResult> {
    const oldKey = parseGcpKey(input.previousValue, input.key, 'Previous value');
    const newKey = parseGcpKey(input.currentValue, input.key);
    const resourcePath = `projects/${newKey.project_id}/serviceAccounts/${newKey.client_email}`;

    if (!oldKey.private_key_id) {
      throw BadRequest(
        `GCP service account retirement for "${input.key}" can't tell which key to delete: the ` +
          `previous value is missing "private_key_id".`
      );
    }

    // Authenticate as the new key, not the one being deleted — see aws-iam.ts's retire().
    const newToken = await accessTokenFor(newKey, input.key);
    let res: Response;
    try {
      res = await fetch(`${IAM_API_BASE}/${resourcePath}/keys/${oldKey.private_key_id}`, {
        method: 'DELETE',
        headers: { authorization: `Bearer ${newToken}` },
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
    } catch (e) {
      throw BadRequest(
        `GCP service account retirement for "${input.key}" failed deleting the old key ` +
          `${oldKey.private_key_id.slice(0, 8)}...: ${gcpErrorMessage(e)}`
      );
    }
    if (!res.ok && res.status !== 404) {
      throw BadRequest(
        `GCP service account retirement for "${input.key}" failed deleting the old key ` +
          `${oldKey.private_key_id.slice(0, 8)}...: HTTP ${res.status}`
      );
    }

    return {
      summary: `Deleted the previous GCP service account key ${oldKey.private_key_id.slice(0, 8)}....`,
    };
  },
};
