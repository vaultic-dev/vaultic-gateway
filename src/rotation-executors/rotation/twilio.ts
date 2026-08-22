import type {
  RotationExecutionInput,
  RotationExecutionResult,
  RotationExecutor,
  RotationRetirementInput,
  RotationRetirementResult,
} from './types.js';
import { BadRequest } from '../lib/errors.js';

const TWILIO_API_BASE = 'https://api.twilio.com/2010-04-01';
const REQUEST_TIMEOUT_MS = 10_000;

interface TwilioApiKeyCredentials {
  accountSid: string;
  apiKeySid: string;
  apiKeySecret: string;
}

function parseTwilioCredentials(value: string, key: string): TwilioApiKeyCredentials {
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    throw BadRequest(
      `Current value for "${key}" isn't valid JSON — expected ` +
        `{"accountSid":"AC...","apiKeySid":"SK...","apiKeySecret":"..."}.`
    );
  }
  const record = parsed as Record<string, unknown> | null;
  const accountSid = record?.accountSid;
  const apiKeySid = record?.apiKeySid;
  const apiKeySecret = record?.apiKeySecret;
  if (
    typeof accountSid !== 'string' || !accountSid ||
    typeof apiKeySid !== 'string' || !apiKeySid ||
    typeof apiKeySecret !== 'string' || !apiKeySecret
  ) {
    throw BadRequest(
      `Current value for "${key}" is missing "accountSid"/"apiKeySid"/"apiKeySecret" — expected ` +
        `{"accountSid":"AC...","apiKeySid":"SK...","apiKeySecret":"..."}.`
    );
  }
  return { accountSid, apiKeySid, apiKeySecret };
}

function twilioBasicAuth(sid: string, secret: string): string {
  return `Basic ${Buffer.from(`${sid}:${secret}`).toString('base64')}`;
}

function twilioErrorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

interface TwilioKeyResponse {
  sid?: string;
  secret?: string;
  message?: string;
}

/**
 * Twilio API Key rotation. Twilio Auth Tokens (the account-level credential) support only a
 * "primary/secondary" swap via the console/undocumented endpoints, but API Keys — Twilio's
 * recommended credential for programmatic access precisely because they're independently
 * mintable and revocable — have a real, documented REST resource: `POST /Accounts/:Sid/Keys.json`
 * creates a new SID/secret pair, `DELETE /Accounts/:Sid/Keys/:KeySid.json` removes one. Same
 * create/verify/delete shape as aws-iam.ts.
 *
 * Self-service: an API key SID + secret can authenticate as itself (HTTP Basic, `sid:secret`) for
 * any call an Account SID + Auth Token pair could make, including managing other API keys under
 * the same account.
 *
 * Talks to Twilio's own fixed API host — like cloudflare/aws-iam/sendgrid, no SSRF concern and no
 * ROTATION_ALLOWED_HOSTS involvement.
 *
 * `retire()` is deferred rather than folded into `execute()` so the grace window is real: Twilio
 * does not cap the number of live API keys per account the way AWS IAM caps access keys at two.
 */
export const twilioRotationExecutor: RotationExecutor = {
  name: 'twilio',

  async execute(input: RotationExecutionInput): Promise<RotationExecutionResult> {
    const oldCreds = parseTwilioCredentials(input.currentValue, input.key);
    const friendlyName = input.options.name ?? `vaultic-rotated-${Date.now()}`;

    let createRes: Response;
    try {
      createRes = await fetch(`${TWILIO_API_BASE}/Accounts/${oldCreds.accountSid}/Keys.json`, {
        method: 'POST',
        headers: {
          authorization: twilioBasicAuth(oldCreds.apiKeySid, oldCreds.apiKeySecret),
          'content-type': 'application/x-www-form-urlencoded',
        },
        body: new URLSearchParams({ FriendlyName: friendlyName }).toString(),
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
    } catch (e) {
      throw BadRequest(
        `Twilio rotation for "${input.key}" failed creating a new API key: ${twilioErrorMessage(e)}`
      );
    }
    const created = (await createRes.json().catch(() => null)) as TwilioKeyResponse | null;
    if (!createRes.ok || !created?.sid || !created.secret) {
      throw BadRequest(
        `Twilio rotation for "${input.key}" failed creating a new API key: ` +
          `${created?.message ?? `HTTP ${createRes.status}`}`
      );
    }

    const newCreds: TwilioApiKeyCredentials = {
      accountSid: oldCreds.accountSid,
      apiKeySid: created.sid,
      apiKeySecret: created.secret,
    };

    // Verify by listing the account's own Keys with the new credential — a lightweight call
    // any valid API key can make about its own account.
    let verifyRes: Response;
    try {
      verifyRes = await fetch(`${TWILIO_API_BASE}/Accounts/${oldCreds.accountSid}/Keys.json?PageSize=1`, {
        headers: { authorization: twilioBasicAuth(newCreds.apiKeySid, newCreds.apiKeySecret) },
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
    } catch (e) {
      await fetch(`${TWILIO_API_BASE}/Accounts/${oldCreds.accountSid}/Keys/${created.sid}.json`, {
        method: 'DELETE',
        headers: { authorization: twilioBasicAuth(oldCreds.apiKeySid, oldCreds.apiKeySecret) },
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      }).catch(() => undefined);
      throw BadRequest(
        `Twilio rotation for "${input.key}" created a new API key but it failed verification: ` +
          `${twilioErrorMessage(e)}. The new key was deleted; the original key is untouched.`
      );
    }
    if (!verifyRes.ok) {
      await fetch(`${TWILIO_API_BASE}/Accounts/${oldCreds.accountSid}/Keys/${created.sid}.json`, {
        method: 'DELETE',
        headers: { authorization: twilioBasicAuth(oldCreds.apiKeySid, oldCreds.apiKeySecret) },
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      }).catch(() => undefined);
      throw BadRequest(
        `Twilio rotation for "${input.key}" created a new API key but it failed verification ` +
          `(HTTP ${verifyRes.status}). The new key was deleted; the original key is untouched.`
      );
    }

    return {
      newValue: JSON.stringify(newCreds),
      summary:
        `Rotated Twilio API key: created "${friendlyName}" (${created.sid.slice(0, 6)}...) and ` +
        `verified it works. The old key ${oldCreds.apiKeySid.slice(0, 6)}... is still active until ` +
        `it is retired.`,
      previousCredential: 'retained',
    };
  },

  async retire(input: RotationRetirementInput): Promise<RotationRetirementResult> {
    const oldCreds = parseTwilioCredentials(input.previousValue, input.key);
    const newCreds = parseTwilioCredentials(input.currentValue, input.key);

    let res: Response;
    try {
      // Authenticate as the new key, not the one being deleted — see aws-iam.ts's retire().
      res = await fetch(
        `${TWILIO_API_BASE}/Accounts/${newCreds.accountSid}/Keys/${oldCreds.apiKeySid}.json`,
        {
          method: 'DELETE',
          headers: { authorization: twilioBasicAuth(newCreds.apiKeySid, newCreds.apiKeySecret) },
          signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
        }
      );
    } catch (e) {
      throw BadRequest(
        `Twilio retirement for "${input.key}" failed deleting the old API key ` +
          `${oldCreds.apiKeySid.slice(0, 6)}...: ${twilioErrorMessage(e)}`
      );
    }
    if (!res.ok && res.status !== 404) {
      throw BadRequest(
        `Twilio retirement for "${input.key}" failed deleting the old API key ` +
          `${oldCreds.apiKeySid.slice(0, 6)}...: HTTP ${res.status}`
      );
    }

    return {
      summary: `Deleted the previous Twilio API key ${oldCreds.apiKeySid.slice(0, 6)}....`,
    };
  },
};
