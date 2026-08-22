import { createHash, randomBytes } from 'node:crypto';
import type { RotationExecutionInput, RotationExecutionResult, RotationExecutor } from './types.js';
import { BadRequest } from '../lib/errors.js';
import { generatePassword } from './shared.js';

const ATLAS_API_BASE = 'https://cloud.mongodb.com/api/atlas/v1.0';
const REQUEST_TIMEOUT_MS = 15_000;
const DEFAULT_AUTH_DATABASE = 'admin';

function md5(value: string): string {
  return createHash('md5').update(value).digest('hex');
}

/**
 * Atlas's Admin API authenticates with HTTP Digest (RFC 7616), not a bearer token — the
 * public/private API key pair stands in for the digest username/password. There is no fetch/
 * undici support for this built in, and it's a small enough handshake (two requests: one to
 * collect the `WWW-Authenticate` challenge, one with the computed response) that pulling in a
 * dependency for it isn't worth it.
 */
async function digestFetch(
  url: string,
  publicKey: string,
  privateKey: string,
  init: { method: string; body?: string }
): Promise<Response> {
  const challengeRes = await fetch(url, {
    method: init.method,
    headers: { 'content-type': 'application/json' },
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
  });
  if (challengeRes.status !== 401) return challengeRes;

  const challenge = challengeRes.headers.get('www-authenticate');
  if (!challenge || !/^Digest /i.test(challenge)) return challengeRes;

  const params: Record<string, string> = {};
  for (const match of challenge.matchAll(/(\w+)=(?:"([^"]*)"|([^\s,]+))/g)) {
    params[match[1]] = match[2] ?? match[3];
  }
  const { realm, nonce, opaque, qop } = params;
  if (!realm || !nonce) return challengeRes;

  const uri = new URL(url).pathname + new URL(url).search;
  const nc = '00000001';
  const cnonce = randomBytes(8).toString('hex');
  const ha1 = md5(`${publicKey}:${realm}:${privateKey}`);
  const ha2 = md5(`${init.method}:${uri}`);
  const response = qop
    ? md5(`${ha1}:${nonce}:${nc}:${cnonce}:${qop}:${ha2}`)
    : md5(`${ha1}:${nonce}:${ha2}`);

  const authHeaderParts = [
    `username="${publicKey}"`,
    `realm="${realm}"`,
    `nonce="${nonce}"`,
    `uri="${uri}"`,
    `response="${response}"`,
    'algorithm=MD5',
  ];
  if (qop) authHeaderParts.push(`qop=${qop}`, `nc=${nc}`, `cnonce="${cnonce}"`);
  if (opaque) authHeaderParts.push(`opaque="${opaque}"`);

  return fetch(url, {
    method: init.method,
    headers: {
      'content-type': 'application/json',
      authorization: `Digest ${authHeaderParts.join(', ')}`,
    },
    body: init.body,
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
  });
}

function parseMongoUrl(value: string, key: string): URL {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw BadRequest(
      `Current value for "${key}" isn't a valid URL — expected a mongodb:// or mongodb+srv:// connection string.`
    );
  }
  if (url.protocol !== 'mongodb:' && url.protocol !== 'mongodb+srv:') {
    throw BadRequest(
      `Current value for "${key}" has scheme "${url.protocol}", expected mongodb:// or mongodb+srv://.`
    );
  }
  return url;
}

interface AtlasErrorBody {
  detail?: string;
  reason?: string;
}

/**
 * MongoDB Atlas database-user password rotation via the Atlas Admin API's `databaseUsers`
 * resource (`PATCH /groups/{groupId}/databaseUsers/{databaseName}/{username}`, body
 * `{"password": "..."}`) — Atlas manages cluster users centrally rather than exposing a
 * `db.changeUserPassword()` connection to run directly, so this is the one direct-credential
 * provider here that talks to a management API instead of the database itself.
 *
 * Unlike every other provider in this file, the credential being rotated (a database user's
 * password) is *not* the same credential that authenticates the rotation call: Atlas's Admin API
 * has no concept of "log in as the database user" — it authenticates with a project-scoped API
 * key pair (Project Access Manager → API Keys), which must therefore come from `--option`, the
 * same "separate admin credential" shape as postgres/mysql's `adminConnString`:
 *   --option apiPublicKey=... --option apiPrivateKey=... --option groupId=<Atlas project id>
 * `--option databaseName` overrides the auth database (defaults to "admin", the Atlas default for
 * most user types).
 *
 * A single Atlas database user has exactly one password, overwritten in place — like postgres.ts,
 * this is always `previousCredential: 'cutover'` and there is no `retire()`.
 */
export const mongodbAtlasRotationExecutor: RotationExecutor = {
  name: 'mongodb-atlas',

  async execute(input: RotationExecutionInput): Promise<RotationExecutionResult> {
    const targetUrl = parseMongoUrl(input.currentValue, input.key);
    const username = input.options.username ?? decodeURIComponent(targetUrl.username);
    if (!username) {
      throw BadRequest(
        `Could not determine the database user to rotate for "${input.key}"; pass --option username= explicitly.`
      );
    }

    const groupId = input.options.groupId;
    const apiPublicKey = input.options.apiPublicKey;
    const apiPrivateKey = input.options.apiPrivateKey;
    if (!groupId || !apiPublicKey || !apiPrivateKey) {
      throw BadRequest(
        `MongoDB Atlas rotation for "${input.key}" needs --option groupId=<atlas project id> ` +
          `--option apiPublicKey=... --option apiPrivateKey=... — an Atlas project API key pair, ` +
          `since Atlas's Admin API authenticates separately from the database user being rotated.`
      );
    }
    const databaseName = input.options.databaseName ?? DEFAULT_AUTH_DATABASE;
    const newPassword = input.options.newPassword ?? generatePassword();

    const url = `${ATLAS_API_BASE}/groups/${encodeURIComponent(groupId)}/databaseUsers/${encodeURIComponent(databaseName)}/${encodeURIComponent(username)}`;
    let res: Response;
    try {
      res = await digestFetch(url, apiPublicKey, apiPrivateKey, {
        method: 'PATCH',
        body: JSON.stringify({ password: newPassword }),
      });
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e);
      throw BadRequest(`MongoDB Atlas rotation for "${input.key}" failed calling the Atlas Admin API: ${message}`);
    }

    if (!res.ok) {
      const body = (await res.json().catch(() => null)) as AtlasErrorBody | null;
      throw BadRequest(
        `MongoDB Atlas rotation for "${input.key}" failed: ${body?.detail ?? body?.reason ?? `HTTP ${res.status}`}`
      );
    }

    const newUrl = new URL(targetUrl.toString());
    newUrl.username = encodeURIComponent(username);
    newUrl.password = newPassword;

    return {
      newValue: newUrl.toString(),
      summary: `Rotated MongoDB Atlas database user "${username}"'s password in project ${groupId} (auth db "${databaseName}").`,
      previousCredential: 'cutover',
    };
  },
};
