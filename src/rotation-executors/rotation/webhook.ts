import type {
  PreviousCredentialState,
  RotationExecutionInput,
  RotationExecutionResult,
  RotationExecutor,
  RotationRetirementInput,
  RotationRetirementResult,
} from './types.js';
import { BadRequest } from '../lib/errors.js';
import { SsrfBlockedError } from '../lib/ssrf-guard.js';
import { fetchWithSsrfGuard } from '../lib/http.js';
import { signPayload } from '../lib/hmac.js';
import { generatePassword } from './shared.js';

const MAX_ATTEMPTS = 3;
const RETRY_BASE_DELAY_MS = 500;

function sleep(ms: number): Promise<void> {
  return new Promise(resolve => setTimeout(resolve, ms));
}

function deliveryErrorMessage(e: unknown): string {
  if (e instanceof Error) {
    if (e.name === 'AbortError' || e.name === 'TimeoutError') return 'Request timed out';
    return e.message;
  }
  return String(e);
}

function endpointOrThrow(input: { key: string; options: Record<string, string | undefined> }): string {
  const endpoint = input.options.endpoint;
  if (!endpoint) {
    throw BadRequest(
      `generic-webhook rotation for "${input.key}" requires --option endpoint=<url>.`
    );
  }
  return endpoint;
}

interface DeliveryOutcome {
  attempt: number;
  /** parsed JSON response body, or null when the endpoint returned no/invalid JSON */
  body: Record<string, unknown> | null;
}

/**
 * POSTs `payload` to the customer endpoint with the same HMAC signing as outbound webhook
 * deliveries, retrying transient failures with backoff. Shared by both rotation phases so
 * retirement gets the identical SSRF guard, signature, and retry semantics as application.
 */
async function deliver(
  key: string,
  endpoint: string,
  secret: string | undefined,
  payload: Record<string, unknown>,
  what: string
): Promise<DeliveryOutcome> {
  const body = JSON.stringify(payload);
  const headers: Record<string, string> = { 'content-type': 'application/json' };
  if (secret) headers['x-vaultic-signature'] = signPayload(secret, body);

  let lastError = '';
  for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
    try {
      const res = await fetchWithSsrfGuard(endpoint, { method: 'POST', headers, body });
      if (res.ok) {
        const parsed = (await res.json().catch(() => null)) as Record<string, unknown> | null;
        return { attempt, body: parsed };
      }
      lastError = `HTTP ${res.status}`;
    } catch (e) {
      if (e instanceof SsrfBlockedError) {
        throw BadRequest(
          `Refusing to POST ${what} payload for "${key}" to non-public endpoint: ${e.message}`
        );
      }
      lastError = deliveryErrorMessage(e);
    }
    if (attempt < MAX_ATTEMPTS) await sleep(RETRY_BASE_DELAY_MS * 2 ** (attempt - 1));
  }

  throw BadRequest(
    `generic-webhook ${what} for "${key}" failed after ${MAX_ATTEMPTS} attempts against ` +
      `${endpoint}: ${lastError}`
  );
}

/**
 * The escape hatch for services with no rotation API: Vaultic itself generates the new value
 * (or takes one supplied via `--option newValue=...`), HMAC-signs it with the same scheme as
 * outbound webhook deliveries (`signPayload`, `lib/webhooks.ts`), and POSTs
 * `{ secretKey, newValue }` to a customer-supplied endpoint. That endpoint is responsible for
 * applying the new value to the target system and responding 2xx on success; Vaultic then
 * stores the same value it sent.
 *
 * Unlike ordinary webhook event dispatch (fire-and-forget, single attempt, failure just
 * recorded in WebhookDelivery — see `dispatchEvent`), this call is synchronous: the caller is
 * blocked waiting for the new value. So a transient failure (the customer endpoint momentarily
 * 502ing, a blip in connectivity) is worth a bounded retry with backoff rather than immediately
 * failing the whole rotation — capped at 3 attempts so a wedged endpoint doesn't hang the
 * request indefinitely.
 *
 * ## Two-phase rotation
 *
 * Whether the old credential survives is a property of the customer's system, which Vaultic
 * cannot inspect — so the endpoint declares it. Responding with a JSON body containing
 * `{"previousCredential": "retained"}` means the endpoint accepted the new value *without*
 * invalidating the old one, and Vaultic reports the grace window as real. Anything else
 * (including no body at all, the pre-existing behaviour) is treated as `cutover`, which is the
 * safe default: it under-promises rather than telling a caller a grace window works when it
 * does not.
 *
 * An endpoint that declares `retained` should also handle the retirement call — the same
 * endpoint, with `{ secretKey, previousValue, phase: "retire" }` — which Vaultic sends once the
 * grace window has elapsed. The application payload is unchanged from before this protocol
 * existed, so endpoints that never opt in keep working exactly as they did.
 */
export const genericWebhookRotationExecutor: RotationExecutor = {
  name: 'generic-webhook',

  async execute(
    input: RotationExecutionInput
  ): Promise<RotationExecutionResult> {
    const endpoint = endpointOrThrow(input);
    const newValue = input.options.newValue ?? generatePassword();

    const { attempt, body } = await deliver(
      input.key,
      endpoint,
      input.options.secret,
      { secretKey: input.key, newValue },
      'rotation'
    );

    const previousCredential: PreviousCredentialState =
      body?.previousCredential === 'retained' ? 'retained' : 'cutover';

    return {
      newValue,
      summary:
        `Rotated "${input.key}" via generic-webhook (POST to ${new URL(endpoint).hostname}, ` +
        `attempt ${attempt}/${MAX_ATTEMPTS})` +
        (previousCredential === 'retained'
          ? ' — endpoint reported the previous credential is still valid.'
          : ''),
      previousCredential,
    };
  },

  async retire(
    input: RotationRetirementInput
  ): Promise<RotationRetirementResult> {
    const endpoint = endpointOrThrow(input);

    const { attempt } = await deliver(
      input.key,
      endpoint,
      input.options.secret,
      { secretKey: input.key, previousValue: input.previousValue, phase: 'retire' },
      'retirement'
    );

    return {
      summary:
        `Retired the previous credential for "${input.key}" via generic-webhook ` +
        `(POST to ${new URL(endpoint).hostname}, attempt ${attempt}/${MAX_ATTEMPTS}).`,
    };
  },
};
