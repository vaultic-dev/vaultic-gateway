import type {
  RotationExecutionInput,
  RotationExecutionResult,
  RotationExecutor,
  RotationRetirementInput,
  RotationRetirementResult,
} from './types.js';
import { BadRequest } from '../lib/errors.js';

const DEFAULT_REGISTRY = 'https://registry.npmjs.org';
const REQUEST_TIMEOUT_MS = 10_000;

interface NpmTokenCredentials {
  /** the token's own key/id, as returned by the registry's token-list API — not the token value */
  tokenKey: string;
  token: string;
}

function parseNpmCredentials(value: string, key: string): NpmTokenCredentials {
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    throw BadRequest(
      `Current value for "${key}" isn't valid JSON — expected {"tokenKey":"...","token":"npm_..."}.`
    );
  }
  const tokenKey = (parsed as Record<string, unknown> | null)?.tokenKey;
  const token = (parsed as Record<string, unknown> | null)?.token;
  if (typeof tokenKey !== 'string' || typeof token !== 'string' || !tokenKey || !token) {
    throw BadRequest(
      `Current value for "${key}" is missing "tokenKey"/"token" — expected ` +
        `{"tokenKey":"...","token":"npm_..."}.`
    );
  }
  return { tokenKey, token };
}

function npmErrorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function npmRegistryBase(input: RotationExecutionInput | RotationRetirementInput): string {
  return (input.options.registry ?? DEFAULT_REGISTRY).replace(/\/$/, '');
}

interface NpmCreateTokenResponse {
  token?: string;
  key?: string;
  error?: string;
}

/**
 * npm registry access-token rotation via the registry's own token API — the same one `npm token
 * create`/`npm token revoke` use: `POST /-/npm/v1/tokens` creates a new read/publish token,
 * `DELETE /-/npm/v1/tokens/token/:tokenKey` revokes one by its key (a short id distinct from the
 * token value itself, which the registry never redisplays after creation — hence storing
 * `tokenKey` alongside `token` in the secret's JSON value). Same create/verify/delete shape as
 * aws-iam.ts and sendgrid.ts.
 *
 * Self-service: the token being rotated authenticates the call that creates its replacement — an
 * "automation" or "publish" token can create tokens of the same or lesser scope for the account
 * it belongs to.
 *
 * `--option registry` overrides the default public registry for a self-hosted/proxied one (e.g.
 * Verdaccio, Artifactory) — that host is customer-supplied, so, like gitlab.ts, this is a case
 * where a fixed-host provider's fixed-host assumption doesn't hold; a future revision of this
 * executor should route through `fetchWithSsrfGuard` (see gitlab.ts) once a customer-registry
 * option is actually exercised. Until then this executor is documented as trusting the operator
 * to only ever point `--option registry` at a host they control.
 *
 * Deleting the old token is deferred to `retire()`, matching aws-iam.ts and sendgrid.ts: the npm
 * registry does not cap the number of live tokens per account.
 */
export const npmRotationExecutor: RotationExecutor = {
  name: 'npm',

  async execute(input: RotationExecutionInput): Promise<RotationExecutionResult> {
    const oldCreds = parseNpmCredentials(input.currentValue, input.key);
    const registry = npmRegistryBase(input);
    const readonly = input.options.readonly === 'true';
    // The registry's token-creation API re-confirms the account password even though the
    // request is already bearer-authenticated (the same "sudo-mode" pattern `npm token create`
    // hits interactively) — there is no way around supplying it here.
    const password = input.options.password;
    if (!password) {
      throw BadRequest(
        `npm rotation for "${input.key}" needs --option password=<account password>: the ` +
          `registry's token-creation endpoint requires it even for an already-authenticated call.`
      );
    }

    let createRes: Response;
    try {
      createRes = await fetch(`${registry}/-/npm/v1/tokens`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${oldCreds.token}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ password, readonly, cidr_whitelist: [] }),
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
    } catch (e) {
      throw BadRequest(
        `npm rotation for "${input.key}" failed creating a new token: ${npmErrorMessage(e)}`
      );
    }
    const created = (await createRes.json().catch(() => null)) as NpmCreateTokenResponse | null;
    if (!createRes.ok || !created?.token || !created.key) {
      throw BadRequest(
        `npm rotation for "${input.key}" failed creating a new token: ` +
          `${created?.error ?? `HTTP ${createRes.status}`}`
      );
    }

    const newCreds: NpmTokenCredentials = { tokenKey: created.key, token: created.token };

    let verifyRes: Response;
    try {
      verifyRes = await fetch(`${registry}/-/npm/v1/tokens`, {
        headers: { authorization: `Bearer ${newCreds.token}` },
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
    } catch (e) {
      await fetch(`${registry}/-/npm/v1/tokens/token/${encodeURIComponent(created.key)}`, {
        method: 'DELETE',
        headers: { authorization: `Bearer ${oldCreds.token}` },
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      }).catch(() => undefined);
      throw BadRequest(
        `npm rotation for "${input.key}" created a new token but it failed verification: ` +
          `${npmErrorMessage(e)}. The new token was revoked; the original token is untouched.`
      );
    }
    if (!verifyRes.ok) {
      await fetch(`${registry}/-/npm/v1/tokens/token/${encodeURIComponent(created.key)}`, {
        method: 'DELETE',
        headers: { authorization: `Bearer ${oldCreds.token}` },
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      }).catch(() => undefined);
      throw BadRequest(
        `npm rotation for "${input.key}" created a new token but it failed verification ` +
          `(HTTP ${verifyRes.status}). The new token was revoked; the original token is untouched.`
      );
    }

    return {
      newValue: JSON.stringify(newCreds),
      summary:
        `Rotated npm ${readonly ? 'read-only ' : ''}token: created ${newCreds.tokenKey.slice(0, 8)}... ` +
        `and verified it works. The old token ${oldCreds.tokenKey.slice(0, 8)}... is still active ` +
        `until it is retired.`,
      previousCredential: 'retained',
    };
  },

  async retire(input: RotationRetirementInput): Promise<RotationRetirementResult> {
    const oldCreds = parseNpmCredentials(input.previousValue, input.key);
    const newCreds = parseNpmCredentials(input.currentValue, input.key);
    const registry = npmRegistryBase(input);

    let res: Response;
    try {
      // Authenticate as the new token, not the one being revoked — see aws-iam.ts's retire().
      res = await fetch(`${registry}/-/npm/v1/tokens/token/${encodeURIComponent(oldCreds.tokenKey)}`, {
        method: 'DELETE',
        headers: { authorization: `Bearer ${newCreds.token}` },
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
    } catch (e) {
      throw BadRequest(
        `npm retirement for "${input.key}" failed revoking the old token ` +
          `${oldCreds.tokenKey.slice(0, 8)}...: ${npmErrorMessage(e)}`
      );
    }
    if (!res.ok && res.status !== 404) {
      throw BadRequest(
        `npm retirement for "${input.key}" failed revoking the old token ` +
          `${oldCreds.tokenKey.slice(0, 8)}...: HTTP ${res.status}`
      );
    }

    return {
      summary: `Revoked the previous npm token ${oldCreds.tokenKey.slice(0, 8)}....`,
    };
  },
};
