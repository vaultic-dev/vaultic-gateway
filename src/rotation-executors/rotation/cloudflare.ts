import type {
  RotationExecutionInput,
  RotationExecutionResult,
  RotationExecutor,
} from './types.js';
import { BadRequest } from '../lib/errors.js';

const CLOUDFLARE_API_BASE = 'https://api.cloudflare.com/client/v4';
const REQUEST_TIMEOUT_MS = 10_000;

interface CloudflareTokenCredentials {
  tokenId: string;
  value: string;
}

interface CloudflareRollResponse {
  success?: boolean;
  result?: { value?: string };
  errors?: Array<{ message?: string }>;
}

function parseCloudflareCredentials(value: string, key: string): CloudflareTokenCredentials {
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    throw BadRequest(
      `Current value for "${key}" isn't valid JSON — expected {"tokenId":"...","value":"..."}.`
    );
  }
  const tokenId = (parsed as Record<string, unknown> | null)?.tokenId;
  const tokenValue = (parsed as Record<string, unknown> | null)?.value;
  if (typeof tokenId !== 'string' || typeof tokenValue !== 'string' || !tokenId || !tokenValue) {
    throw BadRequest(
      `Current value for "${key}" is missing "tokenId"/"value" — expected ` +
        `{"tokenId":"...","value":"..."}.`
    );
  }
  return { tokenId, value: tokenValue };
}

function cloudflareErrorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

/**
 * Cloudflare API token rotation: uses Cloudflare's own rotate-in-place endpoint
 * (`PUT /user/tokens/:id/value`) rather than a create/verify/delete dance — the token's scopes,
 * resources, and policies stay exactly as they were; only the secret value changes.
 *
 * Talks to Cloudflare's own fixed API host, not a customer-supplied one — like aws-iam, that
 * means no SSRF concern and no ROTATION_ALLOWED_HOSTS involvement (contrast with mysql/redis/
 * postgres, and with gitlab.ts below, whose target host *is* customer-controlled).
 *
 * Self-service: the token authenticates its own roll request — Cloudflare API tokens are
 * permitted to modify themselves this way, the same "any principal can rotate its own
 * credential" shape as postgres/mysql/aws-iam.
 */
export const cloudflareRotationExecutor: RotationExecutor = {
  name: 'cloudflare',

  async execute(
    input: RotationExecutionInput
  ): Promise<RotationExecutionResult> {
    const { tokenId, value } = parseCloudflareCredentials(input.currentValue, input.key);

    let res: Response;
    try {
      res = await fetch(
        `${CLOUDFLARE_API_BASE}/user/tokens/${encodeURIComponent(tokenId)}/value`,
        {
          method: 'PUT',
          headers: { authorization: `Bearer ${value}`, 'content-type': 'application/json' },
          signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
        }
      );
    } catch (e) {
      throw BadRequest(
        `Cloudflare rotation for "${input.key}" failed calling the roll-token API: ${cloudflareErrorMessage(e)}`
      );
    }

    const body = (await res.json().catch(() => null)) as CloudflareRollResponse | null;
    if (!res.ok || !body?.success || !body.result?.value) {
      const message = body?.errors?.[0]?.message ?? `HTTP ${res.status}`;
      throw BadRequest(`Cloudflare rotation for "${input.key}" failed: ${message}`);
    }

    return {
      newValue: JSON.stringify({ tokenId, value: body.result.value }),
      summary: `Rolled Cloudflare API token ${tokenId.slice(0, 6)}... to a new value (scopes/policies unchanged).`,
      // Rolling in place is what makes the scopes survive, and it is also what makes the old
      // value die immediately: one token id, one live value. No retire() — see types.ts.
      previousCredential: 'cutover',
    };
  },
};
