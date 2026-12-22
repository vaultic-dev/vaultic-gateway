import { createPrivateKey, createSign } from 'node:crypto';
import type {
  RotationExecutionInput,
  RotationExecutionResult,
  RotationExecutor,
  RotationRetirementInput,
  RotationRetirementResult,
} from './types.js';
import { BadRequest } from '../lib/errors.js';
import {
  guardedFetcher,
  httpsBaseUrl,
  readJson,
  requireOption,
  saasFetch,
  vendorErrorMessage,
} from './saas.js';

const DEFAULT_GITHUB_API = 'https://api.github.com';
const PROVIDER = 'GitHub';

function base64url(input: Buffer | string): string {
  return Buffer.from(input).toString('base64url');
}

/**
 * GitHub App JWT: RS256, `iat` 60 s in the past (clock drift), `exp` 9 minutes ahead (GitHub
 * allows at most 10), `iss` = the app's client ID or app ID.
 */
export function githubAppJwt(issuer: string, privateKeyPem: string, nowMs = Date.now()): string {
  let key;
  try {
    key = createPrivateKey(privateKeyPem.replace(/\\n/g, '\n'));
  } catch {
    throw BadRequest(`--option privateKeyPem isn't a valid PEM private key.`);
  }
  const now = Math.floor(nowMs / 1000);
  const header = base64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const payload = base64url(JSON.stringify({ iat: now - 60, exp: now + 540, iss: issuer }));
  const signer = createSign('RSA-SHA256');
  signer.update(`${header}.${payload}`);
  return `${header}.${payload}.${signer.sign(key).toString('base64url')}`;
}

function apiBase(options: Record<string, string | undefined>, key: string): { base: string; custom: boolean } {
  if (!options.apiUrl) return { base: DEFAULT_GITHUB_API, custom: false };
  const base = httpsBaseUrl(options.apiUrl, 'apiUrl', key);
  return { base, custom: base !== DEFAULT_GITHUB_API };
}

function parsePermissions(raw: string | undefined): Record<string, string> | undefined {
  if (!raw) return undefined;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw BadRequest(`--option permissions must be a JSON object, e.g. {"contents":"read"}.`);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw BadRequest(`--option permissions must be a JSON object, e.g. {"contents":"read"}.`);
  }
  for (const v of Object.values(parsed)) {
    if (typeof v !== 'string') throw BadRequest(`--option permissions values must be strings ("read"/"write").`);
  }
  return parsed as Record<string, string>;
}

interface InstallationTokenResponse {
  token?: string;
  expires_at?: string;
}

/**
 * GitHub App installation access tokens. GitHub has no API to mint a long-lived token (PATs
 * cannot be created via the API, app private keys only through the UI), but an app can issue an
 * **installation access token** at any time: `POST /app/installations/{id}/access_tokens`,
 * authenticated with a JWT signed by the app's private key. The token expires one hour after it
 * is issued.
 *
 * So this is issuance on a schedule rather than rotation of a stored credential: the secret holds
 * the current token, and a rotation config re-issues it every N minutes (less than 60). The
 * previous token keeps working until it expires; retire() revokes it early with
 * `DELETE /installation/token`, authenticated as that token.
 *
 * The app's private key is the admin credential (`--option privateKeyPem=`, stored encrypted in a
 * rotation config). `apiUrl` points at GitHub Enterprise Server; a custom host goes through the
 * SSRF-guarded fetch.
 */
export const githubAppInstallationTokenRotationExecutor: RotationExecutor = {
  name: 'github-app-installation-token',

  async execute(input: RotationExecutionInput): Promise<RotationExecutionResult> {
    const appId = requireOption(input.options, 'appId', PROVIDER, input.key);
    const installationId = requireOption(input.options, 'installationId', PROVIDER, input.key);
    if (!/^\d+$/.test(installationId)) throw BadRequest(`--option installationId must be numeric.`);
    const privateKeyPem = requireOption(input.options, 'privateKeyPem', PROVIDER, input.key);
    const { base, custom } = apiBase(input.options, input.key);

    const body: Record<string, unknown> = {};
    if (input.options.repositories) {
      body.repositories = input.options.repositories.split(',').map(r => r.trim()).filter(Boolean);
    }
    const permissions = parsePermissions(input.options.permissions);
    if (permissions) body.permissions = permissions;

    const res = await saasFetch(
      `${base}/app/installations/${installationId}/access_tokens`,
      {
        method: 'POST',
        headers: {
          authorization: `Bearer ${githubAppJwt(appId, privateKeyPem)}`,
          accept: 'application/vnd.github+json',
          'content-type': 'application/json',
          'user-agent': 'vaultic-rotation',
        },
        body: JSON.stringify(body),
      },
      { provider: PROVIDER, key: input.key, doing: 'creating an installation access token' },
      custom ? guardedFetcher : fetch
    );
    const created = (await readJson(res)) as InstallationTokenResponse | null;
    if (!res.ok || !created?.token) {
      throw BadRequest(
        `GitHub rotation for "${input.key}" failed creating an installation access token: ` +
          vendorErrorMessage(created, res.status)
      );
    }
    return {
      newValue: created.token,
      summary:
        `Issued a GitHub App installation token for installation ${installationId}` +
        (created.expires_at ? ` (expires ${created.expires_at})` : '') +
        `. The previous token keeps working until it expires or is retired.`,
      previousCredential: 'retained',
    };
  },

  async retire(input: RotationRetirementInput): Promise<RotationRetirementResult> {
    if (!input.previousValue) throw BadRequest(`No previous token to revoke for "${input.key}".`);
    if (input.previousValue === input.currentValue) {
      throw BadRequest(`Refusing to revoke "${input.key}": the previous and current tokens are the same.`);
    }
    const { base, custom } = apiBase(input.options, input.key);
    const res = await saasFetch(
      `${base}/installation/token`,
      {
        method: 'DELETE',
        headers: {
          authorization: `Bearer ${input.previousValue}`,
          accept: 'application/vnd.github+json',
          'user-agent': 'vaultic-rotation',
        },
      },
      { provider: PROVIDER, key: input.key, doing: 'revoking the previous installation token' },
      custom ? guardedFetcher : fetch
    );
    // 401: the token already expired (they last one hour) — nothing left to revoke.
    if (res.status === 401) {
      return { summary: `The previous GitHub installation token had already expired.` };
    }
    if (res.status !== 204 && !res.ok) {
      throw BadRequest(
        `GitHub retirement for "${input.key}" failed revoking the previous token: ` +
          vendorErrorMessage(await readJson(res), res.status)
      );
    }
    return { summary: `Revoked the previous GitHub installation token.` };
  },
};
