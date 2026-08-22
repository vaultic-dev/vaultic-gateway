import { ClientSecretCredential } from '@azure/identity';
import type {
  RotationExecutionInput,
  RotationExecutionResult,
  RotationExecutor,
  RotationRetirementInput,
  RotationRetirementResult,
} from './types.js';
import { BadRequest } from '../lib/errors.js';

const GRAPH_API_BASE = 'https://graph.microsoft.com/v1.0';
const GRAPH_SCOPE = 'https://graph.microsoft.com/.default';
const REQUEST_TIMEOUT_MS = 15_000;

interface AzureServicePrincipalCredentials {
  tenantId: string;
  clientId: string;
  clientSecret: string;
  /** the app registration's AAD *object* id (not the appId/clientId) — Graph's addPassword/
   *  removePassword address applications by this id, so it has to travel with the credential */
  objectId: string;
}

function parseAzureCredentials(value: string, key: string, label = 'Current value'): AzureServicePrincipalCredentials {
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    throw BadRequest(
      `${label} for "${key}" isn't valid JSON — expected ` +
        `{"tenantId":"...","clientId":"...","clientSecret":"...","objectId":"..."}.`
    );
  }
  const record = parsed as Record<string, unknown> | null;
  const tenantId = record?.tenantId;
  const clientId = record?.clientId;
  const clientSecret = record?.clientSecret;
  const objectId = record?.objectId;
  if (
    typeof tenantId !== 'string' || !tenantId ||
    typeof clientId !== 'string' || !clientId ||
    typeof clientSecret !== 'string' || !clientSecret ||
    typeof objectId !== 'string' || !objectId
  ) {
    throw BadRequest(
      `${label} for "${key}" is missing one of "tenantId"/"clientId"/"clientSecret"/"objectId" — ` +
        `expected {"tenantId":"...","clientId":"...","clientSecret":"...","objectId":"..."}.`
    );
  }
  return { tenantId, clientId, clientSecret, objectId };
}

function azureErrorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

async function graphToken(creds: AzureServicePrincipalCredentials, key: string): Promise<string> {
  try {
    const credential = new ClientSecretCredential(creds.tenantId, creds.clientId, creds.clientSecret);
    const token = await credential.getToken(GRAPH_SCOPE);
    if (!token?.token) throw new Error('no access token returned');
    return token.token;
  } catch (e) {
    throw BadRequest(
      `Azure service principal rotation for "${key}" failed authenticating with the client secret: ${azureErrorMessage(e)}`
    );
  }
}

interface GraphAddPasswordResponse {
  keyId?: string;
  secretText?: string;
  error?: { message?: string };
}

/**
 * Azure AD app registration ("service principal") client secret rotation via Microsoft Graph's
 * `addPassword`/`removePassword` actions on the `applications` resource — the same API `az ad app
 * credential reset` and the Azure Portal use. Same create/verify/delete shape as aws-iam.ts and
 * gcp-service-account.ts: `POST /applications/{objectId}/addPassword` mints a new secret (its
 * plaintext value, `secretText`, is returned only in this response — Graph never redisplays it),
 * `POST /applications/{objectId}/removePassword` (body `{"keyId": "..."}`) removes one. App
 * registrations can hold multiple simultaneously-valid client secrets, so — like the other
 * SDK-driven providers here — deleting the old one is deferred to `retire()` rather than folded
 * into `execute()`.
 *
 * Self-service: authenticates via `@azure/identity`'s `ClientSecretCredential` using the secret's
 * *own* current tenant/client id/secret (client-credentials OAuth2 flow) — no ambient Azure
 * credentials on the server. The service principal needs Graph API permission to manage its own
 * credentials (`Application.ReadWrite.OwnedBy`, scoped to applications it owns, is the minimal
 * grant — broader than aws-iam's self-scoped IAM policy since Azure AD app permissions aren't
 * natively self-referential the way an IAM policy's `${aws:username}` variable is).
 *
 * Verification: acquiring a token with the *new* secret is itself a strong signal (a wrong secret
 * fails at the token endpoint with AADSTS7000215), reinforced with a `GET /applications/{objectId}`
 * call before trusting it — mirroring aws-iam's `GetUser` check. On failure the new secret is
 * removed and the original is left untouched.
 *
 * Fixed Microsoft Graph host, so — like aws-iam/gcp-service-account — no SSRF concern and no
 * ROTATION_ALLOWED_HOSTS involvement.
 */
export const azureServicePrincipalRotationExecutor: RotationExecutor = {
  name: 'azure-service-principal',

  async execute(input: RotationExecutionInput): Promise<RotationExecutionResult> {
    const oldCreds = parseAzureCredentials(input.currentValue, input.key);
    const displayName = input.options.name ?? `vaultic-rotated-${Date.now()}`;
    const oldToken = await graphToken(oldCreds, input.key);

    let addRes: Response;
    try {
      addRes = await fetch(`${GRAPH_API_BASE}/applications/${oldCreds.objectId}/addPassword`, {
        method: 'POST',
        headers: { authorization: `Bearer ${oldToken}`, 'content-type': 'application/json' },
        body: JSON.stringify({ passwordCredential: { displayName } }),
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
    } catch (e) {
      throw BadRequest(
        `Azure service principal rotation for "${input.key}" failed adding a new client secret: ${azureErrorMessage(e)}`
      );
    }
    const added = (await addRes.json().catch(() => null)) as GraphAddPasswordResponse | null;
    if (!addRes.ok || !added?.keyId || !added.secretText) {
      throw BadRequest(
        `Azure service principal rotation for "${input.key}" failed adding a new client secret: ` +
          `${added?.error?.message ?? `HTTP ${addRes.status}`}`
      );
    }

    const newCreds: AzureServicePrincipalCredentials = {
      tenantId: oldCreds.tenantId,
      clientId: oldCreds.clientId,
      clientSecret: added.secretText,
      objectId: oldCreds.objectId,
    };

    try {
      const newToken = await graphToken(newCreds, input.key);
      const verifyRes = await fetch(`${GRAPH_API_BASE}/applications/${oldCreds.objectId}`, {
        headers: { authorization: `Bearer ${newToken}` },
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
      if (!verifyRes.ok) throw new Error(`GET applications/{id} returned HTTP ${verifyRes.status}`);
    } catch (e) {
      await fetch(`${GRAPH_API_BASE}/applications/${oldCreds.objectId}/removePassword`, {
        method: 'POST',
        headers: { authorization: `Bearer ${oldToken}`, 'content-type': 'application/json' },
        body: JSON.stringify({ keyId: added.keyId }),
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      }).catch(() => undefined);
      const message = e instanceof Error ? e.message : String(e);
      throw BadRequest(
        `Azure service principal rotation for "${input.key}" added a new client secret but it ` +
          `failed verification: ${message}. The new secret was removed; the original is untouched.`
      );
    }

    return {
      newValue: JSON.stringify(newCreds),
      summary:
        `Rotated Azure service principal "${oldCreds.clientId}" client secret: added "${displayName}" ` +
        `(${added.keyId.slice(0, 8)}...) and verified it works. The old secret is still active ` +
        `until it is retired.`,
      previousCredential: 'retained',
    };
  },

  async retire(input: RotationRetirementInput): Promise<RotationRetirementResult> {
    // previousValue is validated for shape (same contract as every other rotation-secret value)
    // even though only currentValue's fields are needed to make the Graph call below.
    parseAzureCredentials(input.previousValue, input.key, 'Previous value');
    const newCreds = parseAzureCredentials(input.currentValue, input.key);
    const oldKeyId = input.options.previousKeyId;
    if (!oldKeyId) {
      throw BadRequest(
        `Azure service principal retirement for "${input.key}" needs --option previousKeyId=<guid> ` +
          `— the client secret returned by Graph's addPassword doesn't itself encode a lookup-by-value.`
      );
    }

    // Authenticate as the new secret, not the one being removed — see aws-iam.ts's retire().
    const newToken = await graphToken(newCreds, input.key);
    let res: Response;
    try {
      res = await fetch(`${GRAPH_API_BASE}/applications/${newCreds.objectId}/removePassword`, {
        method: 'POST',
        headers: { authorization: `Bearer ${newToken}`, 'content-type': 'application/json' },
        body: JSON.stringify({ keyId: oldKeyId }),
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
    } catch (e) {
      throw BadRequest(
        `Azure service principal retirement for "${input.key}" failed removing the old client ` +
          `secret ${oldKeyId.slice(0, 8)}...: ${azureErrorMessage(e)}`
      );
    }
    if (!res.ok && res.status !== 404) {
      throw BadRequest(
        `Azure service principal retirement for "${input.key}" failed removing the old client ` +
          `secret ${oldKeyId.slice(0, 8)}...: HTTP ${res.status}`
      );
    }

    return {
      summary: `Removed the previous Azure service principal client secret ${oldKeyId.slice(0, 8)}....`,
    };
  },
};
