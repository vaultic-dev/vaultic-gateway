import type {
  RotationExecutionInput,
  RotationExecutionResult,
  RotationExecutor,
  RotationRetirementInput,
  RotationRetirementResult,
} from './types.js';
import { BadRequest } from '../lib/errors.js';

const SENDGRID_API_BASE = 'https://api.sendgrid.com/v3';
const REQUEST_TIMEOUT_MS = 10_000;

interface SendgridApiKeyCredentials {
  apiKeyId: string;
  apiKey: string;
}

function parseSendgridCredentials(value: string, key: string): SendgridApiKeyCredentials {
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    throw BadRequest(
      `Current value for "${key}" isn't valid JSON — expected {"apiKeyId":"...","apiKey":"..."}.`
    );
  }
  const apiKeyId = (parsed as Record<string, unknown> | null)?.apiKeyId;
  const apiKey = (parsed as Record<string, unknown> | null)?.apiKey;
  if (typeof apiKeyId !== 'string' || typeof apiKey !== 'string' || !apiKeyId || !apiKey) {
    throw BadRequest(
      `Current value for "${key}" is missing "apiKeyId"/"apiKey" — expected ` +
        `{"apiKeyId":"...","apiKey":"..."}.`
    );
  }
  return { apiKeyId, apiKey };
}

function sendgridErrorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

async function sendgridFetch(
  path: string,
  bearer: string,
  init: RequestInit,
  key: string,
  failureVerb: string
): Promise<Response> {
  try {
    return await fetch(`${SENDGRID_API_BASE}${path}`, {
      ...init,
      headers: { authorization: `Bearer ${bearer}`, 'content-type': 'application/json', ...init.headers },
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
  } catch (e) {
    throw BadRequest(
      `SendGrid rotation for "${key}" failed ${failureVerb}: ${sendgridErrorMessage(e)}`
    );
  }
}

interface SendgridCreateKeyResponse {
  api_key_id?: string;
  api_key?: string;
  name?: string;
  errors?: Array<{ message?: string }>;
}

/**
 * SendGrid API key rotation. Unlike Cloudflare's roll-in-place endpoint, SendGrid has no way to
 * change an existing key's secret value — the only lever is create a new key (`POST /api_keys`)
 * and delete the old one (`DELETE /api_keys/:id`), the same two-phase dance as aws-iam.ts.
 *
 * Self-service: `input.currentValue` names the key being rotated and is also the credential used
 * to authenticate the create call — a SendGrid API key with the "API Keys: Full Access"
 * permission can create and delete keys for itself.
 *
 * Talks to SendGrid's own fixed API host, so — like cloudflare.ts and aws-iam.ts — no SSRF
 * concern and no ROTATION_ALLOWED_HOSTS involvement.
 *
 * `execute()` creates the new key and verifies it authenticates (a scoped-down GET against the
 * new key itself) before returning; if verification fails the new key is deleted and the
 * original is left untouched. Deleting the old key is deferred to `retire()` so the grace window
 * is real: SendGrid raises no limit on the number of live API keys, so there's no equivalent of
 * aws-iam's two-key cap forcing an early retirement.
 */
export const sendgridRotationExecutor: RotationExecutor = {
  name: 'sendgrid',

  async execute(input: RotationExecutionInput): Promise<RotationExecutionResult> {
    const oldCreds = parseSendgridCredentials(input.currentValue, input.key);
    const name = input.options.name ?? `vaultic-rotated-${Date.now()}`;

    const createRes = await sendgridFetch(
      '/api_keys',
      oldCreds.apiKey,
      { method: 'POST', body: JSON.stringify({ name }) },
      input.key,
      'creating a new API key'
    );
    const created = (await createRes.json().catch(() => null)) as SendgridCreateKeyResponse | null;
    if (!createRes.ok || !created?.api_key_id || !created.api_key) {
      const message = created?.errors?.[0]?.message ?? `HTTP ${createRes.status}`;
      throw BadRequest(`SendGrid rotation for "${input.key}" failed creating a new API key: ${message}`);
    }

    const newCreds: SendgridApiKeyCredentials = { apiKeyId: created.api_key_id, apiKey: created.api_key };

    try {
      const verifyRes = await sendgridFetch(
        `/api_keys/${encodeURIComponent(created.api_key_id)}`,
        newCreds.apiKey,
        { method: 'GET' },
        input.key,
        'verifying the new API key'
      );
      if (!verifyRes.ok) {
        throw BadRequest(
          `SendGrid rotation for "${input.key}" created a new API key but it failed verification ` +
            `(HTTP ${verifyRes.status}).`
        );
      }
    } catch (e) {
      await sendgridFetch(
        `/api_keys/${encodeURIComponent(created.api_key_id)}`,
        oldCreds.apiKey,
        { method: 'DELETE' },
        input.key,
        'cleaning up after a failed verification'
      ).catch(() => undefined);
      const message = e instanceof Error ? e.message : String(e);
      throw BadRequest(`${message} The new key was deleted; the original key is untouched.`);
    }

    return {
      newValue: JSON.stringify(newCreds),
      summary:
        `Rotated SendGrid API key: created "${name}" (${created.api_key_id.slice(0, 8)}...) and ` +
        `verified it works. The old key ${oldCreds.apiKeyId.slice(0, 8)}... is still active until ` +
        `it is retired.`,
      previousCredential: 'retained',
    };
  },

  async retire(input: RotationRetirementInput): Promise<RotationRetirementResult> {
    const oldCreds = parseSendgridCredentials(input.previousValue, input.key);
    const newCreds = parseSendgridCredentials(input.currentValue, input.key);

    // Authenticate as the new key, not the one being deleted — see aws-iam.ts's retire() for why.
    const res = await sendgridFetch(
      `/api_keys/${encodeURIComponent(oldCreds.apiKeyId)}`,
      newCreds.apiKey,
      { method: 'DELETE' },
      input.key,
      'deleting the old API key'
    );
    if (!res.ok && res.status !== 404) {
      throw BadRequest(
        `SendGrid retirement for "${input.key}" failed deleting the old API key ` +
          `${oldCreds.apiKeyId.slice(0, 8)}...: HTTP ${res.status}`
      );
    }

    return {
      summary: `Deleted the previous SendGrid API key ${oldCreds.apiKeyId.slice(0, 8)}....`,
    };
  },
};
