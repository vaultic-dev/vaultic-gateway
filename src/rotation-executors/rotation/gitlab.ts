import type {
  RotationExecutionInput,
  RotationExecutionResult,
  RotationExecutor,
} from './types.js';
import { BadRequest } from '../lib/errors.js';
import { SsrfBlockedError } from '../lib/ssrf-guard.js';
import { fetchWithSsrfGuard } from '../lib/http.js';

const DEFAULT_GITLAB_URL = 'https://gitlab.com';

interface GitlabRotateResponse {
  token?: string;
  name?: string;
  expires_at?: string;
  message?: string;
}

function gitlabRotateUrl(baseUrl: string, key: string): string {
  let base: URL;
  try {
    base = new URL(baseUrl);
  } catch {
    throw BadRequest(`--option gitlabUrl for "${key}" isn't a valid URL.`);
  }
  if (base.protocol !== 'https:' && base.protocol !== 'http:') {
    throw BadRequest(`--option gitlabUrl for "${key}" must be http:// or https://.`);
  }
  return new URL('/api/v4/personal_access_tokens/self/rotate', base).toString();
}

function gitlabErrorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

/**
 * GitLab personal access token rotation. Unlike GitHub — which has no API to create a new PAT
 * at all, so there's no "new value" a plugin could produce (see
 * docs/integrations/rotation-providers.mdx) — GitLab has a real self-rotate endpoint:
 * `POST /personal_access_tokens/self/rotate`, authenticated with the token being rotated,
 * invalidates it and returns a fresh token with the same scopes.
 *
 * The GitLab instance URL is customer-supplied (self-hosted GitLab is common), unlike
 * cloudflare's fixed API host — so this goes through the same SSRF-guarded, redirect-following
 * fetch as outbound webhooks and generic-webhook rotation, not the ROTATION_ALLOWED_HOSTS path
 * postgres/mysql/redis use.
 */
export const gitlabRotationExecutor: RotationExecutor = {
  name: 'gitlab',

  async execute(
    input: RotationExecutionInput
  ): Promise<RotationExecutionResult> {
    const token = input.currentValue;
    if (!token) {
      throw BadRequest(
        `Current value for "${input.key}" is empty — expected a GitLab personal access token.`
      );
    }
    const url = gitlabRotateUrl(input.options.gitlabUrl ?? DEFAULT_GITLAB_URL, input.key);

    const body: Record<string, string> = {};
    if (input.options.expiresAt) body.expires_at = input.options.expiresAt;

    let res: Response;
    try {
      res = await fetchWithSsrfGuard(url, {
        method: 'POST',
        headers: { 'PRIVATE-TOKEN': token, 'content-type': 'application/json' },
        body: JSON.stringify(body),
      });
    } catch (e) {
      if (e instanceof SsrfBlockedError) {
        throw BadRequest(
          `Refusing to rotate "${input.key}" against non-public GitLab host: ${e.message}`
        );
      }
      throw BadRequest(
        `GitLab rotation for "${input.key}" failed calling the rotate-token API: ${gitlabErrorMessage(e)}`
      );
    }

    const parsed = (await res.json().catch(() => null)) as GitlabRotateResponse | null;
    if (!res.ok || !parsed?.token) {
      throw BadRequest(
        `GitLab rotation for "${input.key}" failed: ${parsed?.message ?? `HTTP ${res.status}`}`
      );
    }

    return {
      newValue: parsed.token,
      summary:
        `Rotated GitLab personal access token "${parsed.name ?? input.key}"` +
        (parsed.expires_at ? ` (expires ${parsed.expires_at})` : ''),
      // `/self/rotate` invalidates the presented token as part of issuing the replacement —
      // GitLab exposes no way to keep both live, so there is no retire(). See types.ts.
      previousCredential: 'cutover',
    };
  },
};
