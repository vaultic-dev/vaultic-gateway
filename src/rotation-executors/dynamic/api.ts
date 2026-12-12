import { BadRequest } from '../lib/errors.js';
import { assertRotationHostAllowed } from '../rotation/shared.js';

const REQUEST_TIMEOUT_MS = 15_000;

export interface ApiResult {
  status: number;
  ok: boolean;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  body: any;
}

/**
 * Small JSON-over-HTTPS helper shared by the API-backed dynamic providers. `guardHost` applies
 * the same public-host / ROTATION_ALLOWED_HOSTS gate as the database providers, for endpoints
 * the admin supplies (GitLab, Elasticsearch). Redirects are refused so a guarded host can't
 * bounce the request (and its credentials) elsewhere.
 */
export async function apiCall(
  label: string,
  url: string,
  init: RequestInit & { guardHost?: boolean }
): Promise<ApiResult> {
  const { guardHost, ...rest } = init;
  try {
    if (guardHost) await assertRotationHostAllowed(new URL(url).hostname);
    const res = await fetch(url, {
      ...rest,
      redirect: 'error',
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
    const text = await res.text().catch(() => '');
    let body: unknown = null;
    try {
      body = text ? JSON.parse(text) : null;
    } catch {
      body = text;
    }
    return { status: res.status, ok: res.ok, body };
  } catch (e) {
    if (e instanceof Error && 'statusCode' in e) throw e;
    throw BadRequest(`${label} failed: ${e instanceof Error ? e.message : String(e)}`);
  }
}

export function failure(label: string, res: ApiResult, ...messagePaths: string[]): Error {
  let detail = `HTTP ${res.status}`;
  for (const path of messagePaths) {
    let cur: unknown = res.body;
    for (const part of path.split('.')) cur = (cur as Record<string, unknown> | null)?.[part];
    if (Array.isArray(cur)) cur = (cur[0] as Record<string, unknown> | undefined)?.message;
    if (typeof cur === 'string' && cur) {
      detail = `${cur} (HTTP ${res.status})`;
      break;
    }
  }
  return BadRequest(`${label} failed: ${detail}`);
}

export function requireString(r: Record<string, unknown>, name: string, what = 'settings'): string {
  const v = r[name];
  if (typeof v !== 'string' || !v.trim()) throw BadRequest(`${what}.${name} is required.`);
  return v.trim();
}

export function stringList(r: Record<string, unknown>, name: string, re: RegExp, max = 50): string[] {
  const v = r[name];
  if (!Array.isArray(v) || v.length === 0 || v.length > max) {
    throw BadRequest(`settings.${name} must be a non-empty list (at most ${max} entries).`);
  }
  for (const item of v) {
    if (typeof item !== 'string' || !re.test(item)) {
      throw BadRequest(`settings.${name} entry "${String(item)}" is invalid.`);
    }
  }
  return v as string[];
}

export function httpUrl(raw: unknown, name: string, httpsOnly = false): string {
  if (typeof raw !== 'string' || !raw) throw BadRequest(`settings.${name} is required.`);
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw BadRequest(`settings.${name} must be a valid URL.`);
  }
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && !httpsOnly)) {
    throw BadRequest(`settings.${name} must be an ${httpsOnly ? 'https' : 'http(s)'} URL.`);
  }
  return u.toString().replace(/\/$/, '');
}
