import type {
  RotationExecutionInput,
  RotationExecutionResult,
  RotationExecutor,
  RotationRetirementInput,
  RotationRetirementResult,
} from './types.js';
import { BadRequest } from '../lib/errors.js';
import { parseJsonValue, readJson, requireOption, saasFetch, shortId, vendorErrorMessage } from './saas.js';

const ANTHROPIC_API_BASE = 'https://api.anthropic.com/v1';
const ANTHROPIC_VERSION = '2026-10-21';
const PROVIDER = 'Anthropic';
const EXAMPLE = '{"apiKeyId":"apikey_...","apiKey":"sk-ant-..."}';

/**
 * Anthropic API keys: **retire-only**. The Admin API can list API keys and update them (name,
 * or status `active`/`inactive`/`archived`) but has no endpoint to create one — keys are created
 * in the Claude Console. So Vaultic cannot mint the new key, only take the old one out of
 * service once consumers have moved:
 *
 *   1. create the new key in the Console,
 *   2. `vaultic secrets rotate KEY '{"apiKeyId":"...","apiKey":"..."}' --grace 1h`,
 *   3. `vaultic secrets retire KEY --provider anthropic-api-key` — sets the previous key `inactive`
 *      (not archived, so it can be re-activated if something was missed).
 *
 * Authenticates with an Admin API key (`sk-ant-admin...`, `--option adminKey=`).
 */
export const anthropicApiKeyRotationExecutor: RotationExecutor = {
  name: 'anthropic-api-key',

  async execute(input: RotationExecutionInput): Promise<RotationExecutionResult> {
    throw BadRequest(
      `Anthropic's Admin API cannot create API keys, so Vaultic cannot rotate "${input.key}" by ` +
        `itself. Create the new key in the Claude Console, store it with 'vaultic secrets rotate ` +
        `${input.key} <value> --grace <window>' as ${EXAMPLE}, then run 'vaultic secrets retire ` +
        `${input.key} --provider anthropic-api-key' to deactivate the previous key.`
    );
  },

  async retire(input: RotationRetirementInput): Promise<RotationRetirementResult> {
    const previous = parseJsonValue(input.previousValue, input.key, ['apiKeyId'], EXAMPLE);
    const current = parseJsonValue(input.currentValue, input.key, ['apiKeyId'], EXAMPLE);
    if (previous.apiKeyId === current.apiKeyId) {
      throw BadRequest(
        `Refusing to deactivate the Anthropic key for "${input.key}": the previous and current ` +
          `values name the same key (${shortId(previous.apiKeyId!)}). Did the rotation store the new key's id?`
      );
    }
    const adminKey = requireOption(input.options, 'adminKey', PROVIDER, input.key);
    const res = await saasFetch(
      `${ANTHROPIC_API_BASE}/organizations/api_keys/${encodeURIComponent(previous.apiKeyId!)}`,
      {
        method: 'POST',
        headers: {
          'x-api-key': adminKey,
          'anthropic-version': ANTHROPIC_VERSION,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ status: 'inactive' }),
      },
      { provider: PROVIDER, key: input.key, doing: 'deactivating the previous API key' }
    );
    if (!res.ok) {
      throw BadRequest(
        `Anthropic retirement for "${input.key}" failed deactivating key ${shortId(previous.apiKeyId!)}: ` +
          vendorErrorMessage(await readJson(res), res.status)
      );
    }
    return {
      summary: `Set the previous Anthropic API key ${shortId(previous.apiKeyId!)} to inactive (it can be re-activated in the Console).`,
    };
  },
};
