import type {
  RotationExecutionInput,
  RotationExecutionResult,
  RotationExecutor,
  RotationRetirementInput,
  RotationRetirementResult,
} from './types.js';
import { BadRequest } from '../lib/errors.js';
import { parseJsonValue, readJson, requireOption, saasFetch, shortId, vendorErrorMessage } from './saas.js';

const OPENROUTER_API_BASE = 'https://openrouter.ai/api/v1';
const PROVIDER = 'OpenRouter';
const EXAMPLE = '{"hash":"<64-hex>","key":"sk-or-v1-..."}';

interface CreateKeyResponse {
  data?: { hash?: string };
  key?: string;
}

/**
 * OpenRouter API key rotation with a **management API key** (created in the OpenRouter dashboard,
 * `--option managementKey=`): `POST /api/v1/keys` returns the new key once (top-level `key`) and
 * its id (`data.hash`); `DELETE /api/v1/keys/{hash}` deletes one. OpenRouter documents that a
 * deleted key may keep working for up to 300 s while the deletion propagates.
 *
 * Fixed public host, so no SSRF check.
 */
export const openRouterApiKeyRotationExecutor: RotationExecutor = {
  name: 'openrouter-api-key',

  async execute(input: RotationExecutionInput): Promise<RotationExecutionResult> {
    // Parsed only to fail early on a malformed value: the old key isn't needed to mint a new one.
    const current = parseJsonValue(input.currentValue, input.key, ['hash', 'key'], EXAMPLE);
    const managementKey = requireOption(input.options, 'managementKey', PROVIDER, input.key);
    const name = input.options.name ?? `vaultic-rotated-${Date.now()}`;
    const body: Record<string, unknown> = { name };
    if (input.options.limit) {
      const limit = Number(input.options.limit);
      if (!Number.isFinite(limit) || limit < 0) throw BadRequest(`--option limit must be a non-negative number (USD).`);
      body.limit = limit;
    }

    const res = await saasFetch(
      `${OPENROUTER_API_BASE}/keys`,
      {
        method: 'POST',
        headers: { authorization: `Bearer ${managementKey}`, 'content-type': 'application/json' },
        body: JSON.stringify(body),
      },
      { provider: PROVIDER, key: input.key, doing: 'creating a new API key' }
    );
    const created = (await readJson(res)) as CreateKeyResponse | null;
    if (!res.ok || !created?.key || !created.data?.hash) {
      throw BadRequest(
        `OpenRouter rotation for "${input.key}" failed creating a new API key: ` +
          vendorErrorMessage(created, res.status)
      );
    }
    return {
      newValue: JSON.stringify({ hash: created.data.hash, key: created.key }),
      summary:
        `Rotated OpenRouter API key: created "${name}" (${shortId(created.data.hash)}). The previous ` +
        `key ${shortId(current.hash!)} stays valid until it is retired.`,
      previousCredential: 'retained',
    };
  },

  async retire(input: RotationRetirementInput): Promise<RotationRetirementResult> {
    const previous = parseJsonValue(input.previousValue, input.key, ['hash'], EXAMPLE);
    const current = parseJsonValue(input.currentValue, input.key, ['hash'], EXAMPLE);
    if (previous.hash === current.hash) {
      throw BadRequest(`Refusing to delete the OpenRouter key for "${input.key}": previous and current are the same key.`);
    }
    const managementKey = requireOption(input.options, 'managementKey', PROVIDER, input.key);
    const res = await saasFetch(
      `${OPENROUTER_API_BASE}/keys/${encodeURIComponent(previous.hash!)}`,
      { method: 'DELETE', headers: { authorization: `Bearer ${managementKey}` } },
      { provider: PROVIDER, key: input.key, doing: 'deleting the previous API key' }
    );
    if (!res.ok && res.status !== 404) {
      throw BadRequest(
        `OpenRouter retirement for "${input.key}" failed deleting key ${shortId(previous.hash!)}: ` +
          vendorErrorMessage(await readJson(res), res.status)
      );
    }
    return {
      summary:
        `Deleted the previous OpenRouter API key ${shortId(previous.hash!)} (OpenRouter may keep ` +
        `accepting it for up to 5 minutes while the deletion propagates).`,
    };
  },
};
