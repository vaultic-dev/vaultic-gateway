import { BadRequest } from '../lib/errors.js';
import { fetchWithSsrfGuard } from '../lib/http.js';
import { SsrfBlockedError } from '../lib/ssrf-guard.js';

/**
 * Helpers shared by the SaaS API-key executors (openai, openrouter, datadog, okta, anthropic,
 * github-app). They follow the sendgrid/twilio pattern: a JSON value that carries the
 * credential's id (so retire() can find it), a 10 s timeout, and error messages that carry only
 * an HTTP status and the vendor's short error message, never a response body that could hold a
 * newly minted key.
 */

export const SAAS_REQUEST_TIMEOUT_MS = 10_000;

/** Parses a JSON secret value and checks the string fields it must carry. */
export function parseJsonValue(
  value: string,
  key: string,
  required: string[],
  example: string,
  optional: string[] = []
): Record<string, string> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    throw BadRequest(`Current value for "${key}" isn't valid JSON — expected ${example}.`);
  }
  const record = (parsed && typeof parsed === 'object' ? parsed : {}) as Record<string, unknown>;
  const out: Record<string, string> = {};
  const missing: string[] = [];
  for (const field of required) {
    const v = record[field];
    if (typeof v !== 'string' || !v) missing.push(field);
    else out[field] = v;
  }
  if (missing.length) {
    throw BadRequest(
      `Value for "${key}" is missing ${missing.map(m => `"${m}"`).join('/')} — expected ${example}.`
    );
  }
  for (const field of optional) {
    const v = record[field];
    if (typeof v === 'string' && v) out[field] = v;
  }
  return out;
}

export function requireOption(
  options: Record<string, string | undefined>,
  name: string,
  provider: string,
  key: string
): string {
  const v = options[name];
  if (!v) {
    throw BadRequest(`${provider} rotation for "${key}" needs --option ${name}=<value>.`);
  }
  return v;
}

/** First 8 characters of an id, for summaries. */
export function shortId(id: string): string {
  return id.length > 10 ? `${id.slice(0, 8)}...` : id;
}

/**
 * Pulls a short, human-readable error out of a vendor error body. Only well-known message
 * fields are read, and the result is capped, so an unexpected body is never echoed whole.
 */
export function vendorErrorMessage(body: unknown, status: number): string {
  const pick = (v: unknown): string | undefined => (typeof v === 'string' && v ? v : undefined);
  const b = (body && typeof body === 'object' ? body : {}) as Record<string, unknown>;
  const err = b.error;
  const firstError = Array.isArray(b.errors) ? (b.errors[0] as unknown) : undefined;
  const fromFirst =
    typeof firstError === 'string'
      ? firstError
      : firstError && typeof firstError === 'object'
        ? pick((firstError as Record<string, unknown>).detail) ??
          pick((firstError as Record<string, unknown>).message) ??
          pick((firstError as Record<string, unknown>).title)
        : undefined;
  const message =
    pick(err) ??
    (err && typeof err === 'object' ? pick((err as Record<string, unknown>).message) : undefined) ??
    pick(b.message) ??
    pick(b.errorSummary) ??
    pick(fromFirst);
  return message ? `${redactKeyHints(message).slice(0, 200)} (HTTP ${status})` : `HTTP ${status}`;
}

/**
 * Vendors echo part of a rejected key back (OpenAI: "Incorrect API key provided: sk-admin***-111").
 * The error ends up in the rotation config's lastError, the audit log, webhooks and notifications,
 * so drop any token that contains a run of masking characters, plus credential-shaped prefixes.
 */
export function redactKeyHints(message: string): string {
  return message
    .replace(/\S*[*•]{3,}\S*/g, '[redacted]')
    .replace(/\b(?:sk|rk|pk|ghs|ghp|gho|ddpat|SG|xox[abp])[-_][A-Za-z0-9_\-.]{4,}/g, '[redacted]');
}

/** fetch with the SaaS timeout; network errors become a 400 naming what was being done. */
export async function saasFetch(
  url: string,
  init: RequestInit,
  ctx: { provider: string; key: string; doing: string },
  fetcher: (url: string, init: RequestInit) => Promise<Response> = fetch
): Promise<Response> {
  try {
    return await fetcher(url, { ...init, signal: AbortSignal.timeout(SAAS_REQUEST_TIMEOUT_MS) });
  } catch (e) {
    if (e instanceof SsrfBlockedError) {
      throw BadRequest(`Refusing to rotate "${ctx.key}" against a non-public ${ctx.provider} host: ${e.message}`);
    }
    const reason = e instanceof Error ? e.message : String(e);
    throw BadRequest(`${ctx.provider} rotation for "${ctx.key}" failed ${ctx.doing}: ${reason}`);
  }
}

export async function readJson(res: Response): Promise<unknown> {
  return res.json().catch(() => null);
}

/** For customer-supplied hosts (Okta domains, GitHub Enterprise Server): SSRF-checked on every hop. */
export const guardedFetcher = (url: string, init: RequestInit): Promise<Response> =>
  fetchWithSsrfGuard(url, init);

/** Normalises a customer-supplied base URL: https only, no trailing slash, no path tricks. */
export function httpsBaseUrl(raw: string, what: string, key: string): string {
  const withScheme = /^[a-z]+:\/\//i.test(raw) ? raw : `https://${raw}`;
  let url: URL;
  try {
    url = new URL(withScheme);
  } catch {
    throw BadRequest(`${what} for "${key}" isn't a valid URL.`);
  }
  if (url.protocol !== 'https:') throw BadRequest(`${what} for "${key}" must use https://.`);
  if (url.username || url.password || url.search || url.hash) {
    throw BadRequest(`${what} for "${key}" must be a plain https://host[/path] URL.`);
  }
  return `${url.origin}${url.pathname.replace(/\/+$/, '')}`;
}
