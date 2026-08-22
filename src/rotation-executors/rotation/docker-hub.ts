import type {
  RotationExecutionInput,
  RotationExecutionResult,
  RotationExecutor,
  RotationRetirementInput,
  RotationRetirementResult,
} from './types.js';
import { BadRequest } from '../lib/errors.js';

const DOCKER_HUB_API_BASE = 'https://hub.docker.com/v2';
const REQUEST_TIMEOUT_MS = 10_000;

interface DockerHubTokenCredentials {
  username: string;
  /** the token's uuid, as returned at creation — needed to delete it later since Docker Hub
   *  never redisplays (or lets you look up) a token's value or uuid from the value alone */
  tokenUuid: string;
  token: string;
}

function parseDockerHubCredentials(value: string, key: string): DockerHubTokenCredentials {
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    throw BadRequest(
      `Current value for "${key}" isn't valid JSON — expected ` +
        `{"username":"...","tokenUuid":"...","token":"dckr_pat_..."}.`
    );
  }
  const record = parsed as Record<string, unknown> | null;
  const username = record?.username;
  const tokenUuid = record?.tokenUuid;
  const token = record?.token;
  if (
    typeof username !== 'string' || !username ||
    typeof tokenUuid !== 'string' || !tokenUuid ||
    typeof token !== 'string' || !token
  ) {
    throw BadRequest(
      `Current value for "${key}" is missing "username"/"tokenUuid"/"token" — expected ` +
        `{"username":"...","tokenUuid":"...","token":"dckr_pat_..."}.`
    );
  }
  return { username, tokenUuid, token };
}

function dockerHubErrorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

interface DockerHubLoginResponse {
  token?: string;
  detail?: string;
}

/**
 * Exchanges a Docker Hub personal access token for the short-lived JWT the Hub API's own
 * management endpoints (`/v2/access-tokens/*`) require — Hub API tokens authenticate the Registry
 * API (image push/pull) directly, but managing *other* tokens goes through `/v2/users/login`
 * first, same as the `docker login` CLI flow with a PAT in place of a password.
 */
async function dockerHubLogin(username: string, password: string, key: string): Promise<string> {
  let res: Response;
  try {
    res = await fetch(`${DOCKER_HUB_API_BASE}/users/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ username, password }),
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
  } catch (e) {
    throw BadRequest(
      `Docker Hub rotation for "${key}" failed logging in to obtain a management token: ${dockerHubErrorMessage(e)}`
    );
  }
  const body = (await res.json().catch(() => null)) as DockerHubLoginResponse | null;
  if (!res.ok || !body?.token) {
    throw BadRequest(
      `Docker Hub rotation for "${key}" failed logging in to obtain a management token: ` +
        `${body?.detail ?? `HTTP ${res.status}`}`
    );
  }
  return body.token;
}

interface DockerHubCreateTokenResponse {
  uuid?: string;
  token?: string;
  detail?: string;
}

/**
 * Docker Hub personal access token (PAT) rotation. There's no roll-in-place endpoint, so this is
 * the same create/verify/delete shape as aws-iam.ts: `POST /v2/access-tokens` mints a new PAT,
 * `DELETE /v2/access-tokens/:uuid` removes one — Docker Hub allows several simultaneously active
 * PATs per account (no equivalent of AWS IAM's two-key cap), so, like aws-iam/sendgrid/twilio/npm,
 * deleting the old one is deferred to `retire()` rather than folded into `execute()`.
 *
 * Self-service: the PAT being rotated is exchanged for a management JWT (see `dockerHubLogin`
 * above) which authenticates the create call.
 *
 * A PAT's value is shown only once, at creation — Docker Hub has no lookup-by-value endpoint —
 * so the secret's JSON value carries the token's `uuid` alongside it purely so a later `retire()`
 * knows what to delete, mirroring why npm.ts's value carries `tokenKey`.
 */
export const dockerHubRotationExecutor: RotationExecutor = {
  name: 'docker-hub',

  async execute(input: RotationExecutionInput): Promise<RotationExecutionResult> {
    const oldCreds = parseDockerHubCredentials(input.currentValue, input.key);
    const tokenLabel = input.options.label ?? `vaultic-rotated-${Date.now()}`;

    const oldJwt = await dockerHubLogin(oldCreds.username, oldCreds.token, input.key);

    let createRes: Response;
    try {
      createRes = await fetch(`${DOCKER_HUB_API_BASE}/access-tokens`, {
        method: 'POST',
        headers: { authorization: `Bearer ${oldJwt}`, 'content-type': 'application/json' },
        body: JSON.stringify({ token_label: tokenLabel, scopes: ['repo:admin'] }),
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
    } catch (e) {
      throw BadRequest(
        `Docker Hub rotation for "${input.key}" failed creating a new access token: ${dockerHubErrorMessage(e)}`
      );
    }
    const created = (await createRes.json().catch(() => null)) as DockerHubCreateTokenResponse | null;
    if (!createRes.ok || !created?.uuid || !created.token) {
      throw BadRequest(
        `Docker Hub rotation for "${input.key}" failed creating a new access token: ` +
          `${created?.detail ?? `HTTP ${createRes.status}`}`
      );
    }

    const newCreds: DockerHubTokenCredentials = {
      username: oldCreds.username,
      tokenUuid: created.uuid,
      token: created.token,
    };

    try {
      await dockerHubLogin(newCreds.username, newCreds.token, input.key);
    } catch (e) {
      await fetch(`${DOCKER_HUB_API_BASE}/access-tokens/${encodeURIComponent(created.uuid)}`, {
        method: 'DELETE',
        headers: { authorization: `Bearer ${oldJwt}` },
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      }).catch(() => undefined);
      const message = e instanceof Error ? e.message : String(e);
      throw BadRequest(
        `Docker Hub rotation for "${input.key}" created a new access token but it failed ` +
          `verification: ${message} The new token was deleted; the original token is untouched.`
      );
    }

    return {
      newValue: JSON.stringify(newCreds),
      summary:
        `Rotated Docker Hub access token: created "${tokenLabel}" (${created.uuid.slice(0, 8)}...) ` +
        `and verified it works. The old token ${oldCreds.tokenUuid.slice(0, 8)}... is still active ` +
        `until it is retired.`,
      previousCredential: 'retained',
    };
  },

  async retire(input: RotationRetirementInput): Promise<RotationRetirementResult> {
    const oldCreds = parseDockerHubCredentials(input.previousValue, input.key);
    const newCreds = parseDockerHubCredentials(input.currentValue, input.key);

    // Authenticate as the new token, not the one being deleted — see aws-iam.ts's retire().
    const newJwt = await dockerHubLogin(newCreds.username, newCreds.token, input.key);

    let res: Response;
    try {
      res = await fetch(`${DOCKER_HUB_API_BASE}/access-tokens/${encodeURIComponent(oldCreds.tokenUuid)}`, {
        method: 'DELETE',
        headers: { authorization: `Bearer ${newJwt}` },
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      });
    } catch (e) {
      throw BadRequest(
        `Docker Hub retirement for "${input.key}" failed deleting the old access token ` +
          `${oldCreds.tokenUuid.slice(0, 8)}...: ${dockerHubErrorMessage(e)}`
      );
    }
    if (!res.ok && res.status !== 404) {
      throw BadRequest(
        `Docker Hub retirement for "${input.key}" failed deleting the old access token ` +
          `${oldCreds.tokenUuid.slice(0, 8)}...: HTTP ${res.status}`
      );
    }

    return {
      summary: `Deleted the previous Docker Hub access token ${oldCreds.tokenUuid.slice(0, 8)}....`,
    };
  },
};
