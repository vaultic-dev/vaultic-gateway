import { createHash, randomBytes } from 'node:crypto';
import { BadRequest } from '../lib/errors.js';
import { generatePassword } from '../rotation/shared.js';
import { failure, requireString, type ApiResult } from './api.js';
import {
  leaseExternalName,
  type DynamicSecretBaseInput,
  type DynamicSecretCreateInput,
  type DynamicSecretCreateResult,
  type DynamicSecretProvider,
  type DynamicSecretRenewInput,
  type DynamicSecretRevokeInput,
  type DynamicSecretSummary,
} from './types.js';

const ATLAS_API_BASE = 'https://cloud.mongodb.com/api/atlas/v1.0';
const REQUEST_TIMEOUT_MS = 15_000;
const ROLE_REGEX = /^[A-Za-z0-9_.-]{1,64}$/;
const GROUP_ID_REGEX = /^[a-f0-9]{24}$/i;
const HOST_REGEX = /^[A-Za-z0-9.-]{1,255}$/;

export type AtlasDynamicSettings = {
  groupId: string;
  roles: { roleName: string; databaseName: string; collectionName?: string }[];
  /** cluster SRV host, e.g. cluster0.ab1cd.mongodb.net — only used to build connectionString */
  connectionHost?: string;
};

function md5(v: string): string {
  return createHash('md5').update(v).digest('hex');
}

/** Atlas's Admin API uses HTTP Digest auth with the project API key pair. */
async function digestFetch(url: string, pub: string, priv: string, method: string, body?: string): Promise<Response> {
  const headers = { 'content-type': 'application/json', accept: 'application/json' };
  const challenge = await fetch(url, { method, headers, signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) });
  if (challenge.status !== 401) return challenge;
  const header = challenge.headers.get('www-authenticate');
  if (!header || !/^Digest /i.test(header)) return challenge;
  const p: Record<string, string> = {};
  for (const m of header.matchAll(/(\w+)=(?:"([^"]*)"|([^\s,]+))/g)) p[m[1]] = m[2] ?? m[3];
  if (!p.realm || !p.nonce) return challenge;
  const u = new URL(url);
  const uri = u.pathname + u.search;
  const nc = '00000001';
  const cnonce = randomBytes(8).toString('hex');
  const ha1 = md5(`${pub}:${p.realm}:${priv}`);
  const ha2 = md5(`${method}:${uri}`);
  const response = p.qop
    ? md5(`${ha1}:${p.nonce}:${nc}:${cnonce}:${p.qop}:${ha2}`)
    : md5(`${ha1}:${p.nonce}:${ha2}`);
  const parts = [`username="${pub}"`, `realm="${p.realm}"`, `nonce="${p.nonce}"`, `uri="${uri}"`, `response="${response}"`, 'algorithm=MD5'];
  if (p.qop) parts.push(`qop=${p.qop}`, `nc=${nc}`, `cnonce="${cnonce}"`);
  if (p.opaque) parts.push(`opaque="${p.opaque}"`);
  return fetch(url, {
    method,
    headers: { ...headers, authorization: `Digest ${parts.join(', ')}` },
    body,
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
  });
}

async function atlas(
  input: DynamicSecretBaseInput,
  label: string,
  method: string,
  path: string,
  body?: unknown
): Promise<ApiResult> {
  const s = input.settings as unknown as AtlasDynamicSettings;
  try {
    const res = await digestFetch(
      `${ATLAS_API_BASE}/groups/${s.groupId}${path}`,
      input.rootCredential.publicKey!,
      input.rootCredential.privateKey!,
      method,
      body === undefined ? undefined : JSON.stringify(body)
    );
    const text = await res.text().catch(() => '');
    let parsed: unknown = null;
    try {
      parsed = text ? JSON.parse(text) : null;
    } catch {
      parsed = text;
    }
    return { status: res.status, ok: res.ok, body: parsed };
  } catch (e) {
    throw BadRequest(`${label} failed: ${e instanceof Error ? e.message : String(e)}`);
  }
}

function userPath(username: string): string {
  return `/databaseUsers/admin/${encodeURIComponent(username)}`;
}

/**
 * Per-lease MongoDB Atlas database users via the Atlas Admin API. Atlas deletes the user itself
 * at `deleteAfterDate` (the backstop if Vaultic's sweep is down); the API only accepts dates
 * within 7 days. The root credential is a project API key pair with Project Owner.
 */
export const mongodbAtlasDynamicProvider: DynamicSecretProvider = {
  name: 'mongodb-atlas',
  minTtlSeconds: 300,
  maxTtlSeconds: 7 * 24 * 3600,

  validateSettings(raw: unknown): AtlasDynamicSettings {
    const r = (raw ?? {}) as Record<string, unknown>;
    const groupId = requireString(r, 'groupId');
    if (!GROUP_ID_REGEX.test(groupId)) throw BadRequest('settings.groupId must be the 24-character Atlas project id.');
    if (!Array.isArray(r.roles) || r.roles.length === 0 || r.roles.length > 20) {
      throw BadRequest('settings.roles must list 1-20 roles, e.g. [{ "roleName": "read", "databaseName": "app" }].');
    }
    const roles = r.roles.map((x, i) => {
      const o = (x ?? {}) as Record<string, unknown>;
      if (typeof o.roleName !== 'string' || !ROLE_REGEX.test(o.roleName)) throw BadRequest(`settings.roles[${i}].roleName is invalid.`);
      if (typeof o.databaseName !== 'string' || !ROLE_REGEX.test(o.databaseName)) throw BadRequest(`settings.roles[${i}].databaseName is invalid.`);
      if (o.collectionName !== undefined && (typeof o.collectionName !== 'string' || !ROLE_REGEX.test(o.collectionName))) {
        throw BadRequest(`settings.roles[${i}].collectionName is invalid.`);
      }
      return { roleName: o.roleName, databaseName: o.databaseName, ...(o.collectionName ? { collectionName: o.collectionName as string } : {}) };
    });
    let connectionHost: string | undefined;
    if (r.connectionHost !== undefined && r.connectionHost !== '') {
      if (typeof r.connectionHost !== 'string' || !HOST_REGEX.test(r.connectionHost)) {
        throw BadRequest('settings.connectionHost must be a hostname, e.g. cluster0.ab1cd.mongodb.net.');
      }
      connectionHost = r.connectionHost;
    }
    return { groupId, roles, connectionHost };
  },

  validateRootCredential(raw: unknown) {
    const r = (raw ?? {}) as Record<string, unknown>;
    if (typeof r.publicKey !== 'string' || !r.publicKey || typeof r.privateKey !== 'string' || !r.privateKey) {
      throw BadRequest('Root credential must be { "publicKey": "...", "privateKey": "..." } (an Atlas project API key).');
    }
    return { publicKey: r.publicKey, privateKey: r.privateKey };
  },

  async validateRoot(input: DynamicSecretBaseInput): Promise<DynamicSecretSummary> {
    const res = await atlas(input, `Atlas test for "${input.key}"`, 'GET', '/databaseUsers?itemsPerPage=1');
    if (!res.ok) throw failure(`Atlas test for "${input.key}"`, res, 'detail', 'reason');
    return { summary: `Atlas project ${(input.settings as unknown as AtlasDynamicSettings).groupId} reachable; API key accepted` };
  },

  async create(input: DynamicSecretCreateInput): Promise<DynamicSecretCreateResult> {
    const s = input.settings as unknown as AtlasDynamicSettings;
    const username = leaseExternalName(input.key, input.leaseId);
    const password = generatePassword();
    const res = await atlas(input, `Creating Atlas database user for "${input.key}"`, 'POST', '/databaseUsers', {
      databaseName: 'admin',
      groupId: s.groupId,
      username,
      password,
      roles: s.roles,
      deleteAfterDate: input.expiresAt,
    });
    if (!res.ok) throw failure(`Creating Atlas database user for "${input.key}"`, res, 'detail', 'reason');
    const value: Record<string, string> = { username, password };
    if (s.connectionHost) {
      value.host = s.connectionHost;
      value.connectionString = `mongodb+srv://${encodeURIComponent(username)}:${encodeURIComponent(password)}@${s.connectionHost}/?retryWrites=true&w=majority`;
    }
    return { externalId: username, value };
  },

  async renew(input: DynamicSecretRenewInput): Promise<DynamicSecretSummary> {
    const res = await atlas(input, `Renewing Atlas user "${input.externalId}"`, 'PATCH', userPath(input.externalId), {
      deleteAfterDate: input.newExpiresAt,
    });
    if (!res.ok) throw failure(`Renewing Atlas user "${input.externalId}"`, res, 'detail', 'reason');
    return { summary: `Atlas user "${input.externalId}" now deleted after ${input.newExpiresAt}` };
  },

  async revoke(input: DynamicSecretRevokeInput): Promise<DynamicSecretSummary> {
    const res = await atlas(input, `Revoking Atlas user "${input.externalId}"`, 'DELETE', userPath(input.externalId));
    if (res.status === 404) return { summary: `Atlas user "${input.externalId}" was already gone` };
    if (!res.ok) throw failure(`Revoking Atlas user "${input.externalId}"`, res, 'detail', 'reason');
    return { summary: `Deleted Atlas database user "${input.externalId}"` };
  },
};
