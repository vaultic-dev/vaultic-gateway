import { BadRequest } from '../lib/errors.js';
import { apiCall, failure, httpUrl, stringList } from './api.js';
import {
  leaseExternalName,
  type DynamicSecretBaseInput,
  type DynamicSecretCreateInput,
  type DynamicSecretCreateResult,
  type DynamicSecretProvider,
  type DynamicSecretRevokeInput,
  type DynamicSecretSummary,
} from './types.js';

const ACCESS_LEVELS = [10, 20, 30, 40, 50];
const SCOPE_REGEX = /^[a-z_]{3,40}$/;
const RESOURCE_ID_REGEX = /^(\d{1,12}|[A-Za-z0-9_.-]+(\/[A-Za-z0-9_.-]+)*)$/;

export type GitlabDynamicSettings = {
  gitlabUrl: string;
  resourceType: 'project' | 'group';
  resourceId: string;
  scopes: string[];
  accessLevel: number;
};

function base(s: GitlabDynamicSettings): string {
  return `${s.gitlabUrl}/api/v4/${s.resourceType}s/${encodeURIComponent(s.resourceId)}`;
}

const hdr = (input: DynamicSecretBaseInput) => ({
  'PRIVATE-TOKEN': input.rootCredential.token!,
  'content-type': 'application/json',
});

/**
 * Per-lease GitLab project/group access tokens. GitLab expiry is date-granular (`expires_at`),
 * so the lease's real expiry is that date at 00:00 UTC — at least a day out, hence the 2-day
 * minimum TTL. The root credential is a token with the `api` scope and Owner/Maintainer on the
 * project or group.
 */
export const gitlabDynamicProvider: DynamicSecretProvider = {
  name: 'gitlab-access-token',
  minTtlSeconds: 2 * 24 * 3600,
  maxTtlSeconds: 365 * 24 * 3600,

  validateSettings(raw: unknown): GitlabDynamicSettings {
    const r = (raw ?? {}) as Record<string, unknown>;
    const gitlabUrl = r.gitlabUrl === undefined ? 'https://gitlab.com' : httpUrl(r.gitlabUrl, 'gitlabUrl');
    if (r.resourceType !== 'project' && r.resourceType !== 'group') throw BadRequest('settings.resourceType must be "project" or "group".');
    const resourceId = typeof r.resourceId === 'number' ? String(r.resourceId) : r.resourceId;
    if (
      typeof resourceId !== 'string' ||
      !RESOURCE_ID_REGEX.test(resourceId) ||
      resourceId.split('/').some(seg => seg === '.' || seg === '..')
    ) {
      throw BadRequest('settings.resourceId must be the numeric id or the full path, e.g. 1234 or group/project.');
    }
    const scopes = stringList(r, 'scopes', SCOPE_REGEX, 20);
    const accessLevel = r.accessLevel === undefined ? 30 : Number(r.accessLevel);
    if (!ACCESS_LEVELS.includes(accessLevel)) throw BadRequest('settings.accessLevel must be one of 10, 20, 30, 40, 50.');
    return { gitlabUrl, resourceType: r.resourceType, resourceId, scopes, accessLevel };
  },

  validateRootCredential(raw: unknown) {
    const r = (raw ?? {}) as Record<string, unknown>;
    if (typeof r.token !== 'string' || !r.token) throw BadRequest('Root credential must be { "token": "..." }.');
    return { token: r.token };
  },

  async validateRoot(input: DynamicSecretBaseInput): Promise<DynamicSecretSummary> {
    const s = input.settings as unknown as GitlabDynamicSettings;
    const label = `GitLab test for "${input.key}"`;
    const res = await apiCall(label, base(s), { headers: hdr(input), guardHost: true });
    if (!res.ok) throw failure(label, res, 'message', 'error');
    return { summary: `GitLab ${s.resourceType} ${s.resourceId} reachable; token accepted` };
  },

  async create(input: DynamicSecretCreateInput): Promise<DynamicSecretCreateResult> {
    const s = input.settings as unknown as GitlabDynamicSettings;
    const date = input.expiresAt.slice(0, 10);
    const label = `Creating GitLab access token for "${input.key}"`;
    const res = await apiCall(label, `${base(s)}/access_tokens`, {
      method: 'POST',
      headers: hdr(input),
      guardHost: true,
      body: JSON.stringify({
        name: leaseExternalName(input.key, input.leaseId),
        scopes: s.scopes,
        access_level: s.accessLevel,
        expires_at: date,
      }),
    });
    if (!res.ok || !res.body?.token || res.body?.id === undefined) throw failure(label, res, 'message', 'error');
    return {
      externalId: String(res.body.id),
      value: { token: String(res.body.token), expiresAt: date },
      expiresAt: `${date}T00:00:00.000Z`,
    };
  },

  async revoke(input: DynamicSecretRevokeInput): Promise<DynamicSecretSummary> {
    if (!/^\d+$/.test(input.externalId)) throw BadRequest(`Lease token id "${input.externalId}" is invalid.`);
    const s = input.settings as unknown as GitlabDynamicSettings;
    const label = `Revoking GitLab token ${input.externalId}`;
    const res = await apiCall(label, `${base(s)}/access_tokens/${input.externalId}`, {
      method: 'DELETE',
      headers: hdr(input),
      guardHost: true,
    });
    if (res.status === 404) return { summary: `GitLab token ${input.externalId} was already gone` };
    if (!res.ok) throw failure(label, res, 'message', 'error');
    return { summary: `Revoked GitLab access token ${input.externalId}` };
  },
};
