import type {
  RotationExecutionInput,
  RotationExecutionResult,
  RotationExecutor,
  RotationRetirementInput,
  RotationRetirementResult,
} from './types.js';
import { BadRequest } from '../lib/errors.js';
import { parseJsonValue, readJson, requireOption, saasFetch, shortId, vendorErrorMessage } from './saas.js';

const PROVIDER = 'Datadog';
const EXAMPLE = '{"apiKeyId":"...","apiKey":"..."}';

/** Datadog sites and their API hosts. A fixed list, so the host is never customer-controlled. */
export const DATADOG_SITES: Record<string, string> = {
  'datadoghq.com': 'api.datadoghq.com',
  'us3.datadoghq.com': 'api.us3.datadoghq.com',
  'us5.datadoghq.com': 'api.us5.datadoghq.com',
  'datadoghq.eu': 'api.datadoghq.eu',
  'ap1.datadoghq.com': 'api.ap1.datadoghq.com',
  'ap2.datadoghq.com': 'api.ap2.datadoghq.com',
  'uk1.datadoghq.com': 'api.uk1.datadoghq.com',
  'ddog-gov.com': 'api.ddog-gov.com',
  'us2.ddog-gov.com': 'api.us2.ddog-gov.com',
};

function apiBase(options: Record<string, string | undefined>, key: string): string {
  const site = (options.site ?? 'datadoghq.com').replace(/^https?:\/\//, '').replace(/^(app|api)\./, '').toLowerCase();
  const host = DATADOG_SITES[site];
  if (!host) {
    throw BadRequest(
      `Unknown Datadog site "${options.site}" for "${key}". Use one of: ${Object.keys(DATADOG_SITES).join(', ')}.`
    );
  }
  return `https://${host}`;
}

interface CreateApiKeyResponse {
  data?: { id?: string; attributes?: { key?: string } };
}

/**
 * Datadog API key rotation through the v2 Key Management API: `POST /api/v2/api_keys` returns the
 * new key (`data.attributes.key`) and its id; `DELETE /api/v2/api_keys/{id}` removes one. Both are
 * authenticated with a personal or service access token holding `api_keys_write` /
 * `api_keys_delete` (`--option accessToken=`). The new key is verified with
 * `GET /api/v1/validate` before it is returned; if that fails it is deleted again.
 *
 * `--option site=` picks the Datadog site (default datadoghq.com) from a fixed list, so no SSRF
 * check is needed.
 */
export const datadogApiKeyRotationExecutor: RotationExecutor = {
  name: 'datadog-api-key',

  async execute(input: RotationExecutionInput): Promise<RotationExecutionResult> {
    const current = parseJsonValue(input.currentValue, input.key, ['apiKeyId', 'apiKey'], EXAMPLE);
    const accessToken = requireOption(input.options, 'accessToken', PROVIDER, input.key);
    const base = apiBase(input.options, input.key);
    const name = input.options.name ?? `vaultic-rotated-${Date.now()}`;
    const auth = { authorization: `Bearer ${accessToken}` };

    const res = await saasFetch(
      `${base}/api/v2/api_keys`,
      {
        method: 'POST',
        headers: { ...auth, 'content-type': 'application/json', accept: 'application/json' },
        body: JSON.stringify({ data: { type: 'api_keys', attributes: { name } } }),
      },
      { provider: PROVIDER, key: input.key, doing: 'creating a new API key' }
    );
    const created = (await readJson(res)) as CreateApiKeyResponse | null;
    const newId = created?.data?.id;
    const newKey = created?.data?.attributes?.key;
    if (!res.ok || !newId || !newKey) {
      throw BadRequest(
        `Datadog rotation for "${input.key}" failed creating a new API key: ${vendorErrorMessage(created, res.status)}`
      );
    }

    const verify = await saasFetch(
      `${base}/api/v1/validate`,
      { method: 'GET', headers: { 'dd-api-key': newKey, accept: 'application/json' } },
      { provider: PROVIDER, key: input.key, doing: 'verifying the new API key' }
    ).catch(e => e as Error);
    const valid = !(verify instanceof Error) && verify.ok && ((await readJson(verify)) as { valid?: boolean } | null)?.valid === true;
    if (!valid) {
      await saasFetch(
        `${base}/api/v2/api_keys/${encodeURIComponent(newId)}`,
        { method: 'DELETE', headers: auth },
        { provider: PROVIDER, key: input.key, doing: 'cleaning up after a failed verification' }
      ).catch(() => undefined);
      throw BadRequest(
        `Datadog rotation for "${input.key}" created a new API key but it failed verification ` +
          `(${verify instanceof Error ? verify.message : `HTTP ${verify.status}`}). The new key was ` +
          `deleted; the original key is untouched.`
      );
    }

    return {
      newValue: JSON.stringify({ apiKeyId: newId, apiKey: newKey }),
      summary:
        `Rotated Datadog API key: created "${name}" (${shortId(newId)}) and verified it. The previous ` +
        `key ${shortId(current.apiKeyId!)} stays active until it is retired.`,
      previousCredential: 'retained',
    };
  },

  async retire(input: RotationRetirementInput): Promise<RotationRetirementResult> {
    const previous = parseJsonValue(input.previousValue, input.key, ['apiKeyId'], EXAMPLE);
    const current = parseJsonValue(input.currentValue, input.key, ['apiKeyId'], EXAMPLE);
    if (previous.apiKeyId === current.apiKeyId) {
      throw BadRequest(`Refusing to delete the Datadog key for "${input.key}": previous and current are the same key.`);
    }
    const accessToken = requireOption(input.options, 'accessToken', PROVIDER, input.key);
    const base = apiBase(input.options, input.key);
    const res = await saasFetch(
      `${base}/api/v2/api_keys/${encodeURIComponent(previous.apiKeyId!)}`,
      { method: 'DELETE', headers: { authorization: `Bearer ${accessToken}` } },
      { provider: PROVIDER, key: input.key, doing: 'deleting the previous API key' }
    );
    if (!res.ok && res.status !== 404) {
      throw BadRequest(
        `Datadog retirement for "${input.key}" failed deleting key ${shortId(previous.apiKeyId!)}: ` +
          vendorErrorMessage(await readJson(res), res.status)
      );
    }
    return { summary: `Deleted the previous Datadog API key ${shortId(previous.apiKeyId!)}.` };
  },
};
