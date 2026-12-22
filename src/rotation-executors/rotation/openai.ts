import type {
  RotationExecutionInput,
  RotationExecutionResult,
  RotationExecutor,
  RotationRetirementInput,
  RotationRetirementResult,
} from './types.js';
import { BadRequest } from '../lib/errors.js';
import { parseJsonValue, readJson, requireOption, saasFetch, shortId, vendorErrorMessage } from './saas.js';

const OPENAI_API_BASE = 'https://api.openai.com/v1';
const PROVIDER = 'OpenAI';
const EXAMPLE = '{"projectId":"proj_...","serviceAccountId":"svc_acct_...","apiKey":"sk-..."}';

interface OpenAiProjectKey {
  projectId: string;
  serviceAccountId?: string;
  apiKey: string;
}

/**
 * Accepts the JSON shape this provider writes, or — for the very first rotation of a key that
 * was created by hand — a bare `sk-...` key plus `--option projectId=`. The bare form has no
 * service account id, so its retirement has to happen in the OpenAI dashboard.
 */
function parseValue(value: string, key: string, options: Record<string, string | undefined>): OpenAiProjectKey {
  const trimmed = value.trim();
  if (!trimmed.startsWith('{')) {
    const projectId = options.projectId;
    if (!projectId) {
      throw BadRequest(
        `Current value for "${key}" is a bare API key. Pass --option projectId=<proj_...> for ` +
          `the first rotation, or store it as ${EXAMPLE}.`
      );
    }
    return { projectId, apiKey: trimmed };
  }
  const v = parseJsonValue(value, key, ['projectId', 'apiKey'], EXAMPLE, ['serviceAccountId']);
  return { projectId: v.projectId!, serviceAccountId: v.serviceAccountId, apiKey: v.apiKey! };
}

interface CreateServiceAccountResponse {
  id?: string;
  api_key?: { id?: string; value?: string };
}

/**
 * OpenAI project API key rotation through project service accounts. The Admin API creates a
 * service account and returns its API key unredacted in the same response
 * (`POST /v1/organization/projects/{project_id}/service_accounts`); deleting the service account
 * (`DELETE .../service_accounts/{id}`) revokes its key. So each rotation mints a fresh service
 * account, and retire() deletes the previous one.
 *
 * Authenticates with an organization **admin key** (`--option adminKey=`), not with the key
 * being rotated: project keys cannot manage keys. The admin key is org-wide, so prefer storing it
 * in a rotation config (encrypted, write-only) or running through a Gateway.
 *
 * Fixed public host, so no SSRF check.
 */
export const openAiProjectKeyRotationExecutor: RotationExecutor = {
  name: 'openai-project-key',

  async execute(input: RotationExecutionInput): Promise<RotationExecutionResult> {
    const current = parseValue(input.currentValue, input.key, input.options);
    const adminKey = requireOption(input.options, 'adminKey', PROVIDER, input.key);
    const name = input.options.name ?? `vaultic-rotated-${Date.now()}`;
    const body: Record<string, unknown> = { name };
    if (input.options.expiresInSeconds) {
      const seconds = Number(input.options.expiresInSeconds);
      if (!Number.isInteger(seconds) || seconds < 1 || seconds > 31_536_000) {
        throw BadRequest(`--option expiresInSeconds must be an integer between 1 and 31536000.`);
      }
      body.expires_in_seconds = seconds;
    }

    const res = await saasFetch(
      `${OPENAI_API_BASE}/organization/projects/${encodeURIComponent(current.projectId)}/service_accounts`,
      {
        method: 'POST',
        headers: { authorization: `Bearer ${adminKey}`, 'content-type': 'application/json' },
        body: JSON.stringify(body),
      },
      { provider: PROVIDER, key: input.key, doing: 'creating a service account' }
    );
    const created = (await readJson(res)) as CreateServiceAccountResponse | null;
    if (!res.ok || !created?.id || !created.api_key?.value) {
      throw BadRequest(
        `OpenAI rotation for "${input.key}" failed creating a service account: ` +
          vendorErrorMessage(created, res.status)
      );
    }

    const next: OpenAiProjectKey = {
      projectId: current.projectId,
      serviceAccountId: created.id,
      apiKey: created.api_key.value,
    };
    return {
      newValue: JSON.stringify(next),
      summary:
        `Rotated OpenAI project key: created service account "${name}" (${shortId(created.id)}) ` +
        `in project ${current.projectId}. The previous key stays valid until it is retired.`,
      previousCredential: 'retained',
    };
  },

  async retire(input: RotationRetirementInput): Promise<RotationRetirementResult> {
    const previous = parseValue(input.previousValue, input.key, input.options);
    const current = parseValue(input.currentValue, input.key, input.options);
    const adminKey = requireOption(input.options, 'adminKey', PROVIDER, input.key);
    if (!previous.serviceAccountId) {
      throw BadRequest(
        `The previous value for "${input.key}" is a bare API key with no service account id, so ` +
          `Vaultic cannot delete it. Revoke it in the OpenAI dashboard (Project → API keys).`
      );
    }
    if (previous.serviceAccountId === current.serviceAccountId) {
      throw BadRequest(
        `Refusing to retire "${input.key}": the previous and current values name the same ` +
          `service account (${shortId(previous.serviceAccountId)}).`
      );
    }

    const res = await saasFetch(
      `${OPENAI_API_BASE}/organization/projects/${encodeURIComponent(previous.projectId)}` +
        `/service_accounts/${encodeURIComponent(previous.serviceAccountId)}`,
      { method: 'DELETE', headers: { authorization: `Bearer ${adminKey}` } },
      { provider: PROVIDER, key: input.key, doing: 'deleting the previous service account' }
    );
    if (!res.ok && res.status !== 404) {
      throw BadRequest(
        `OpenAI retirement for "${input.key}" failed deleting service account ` +
          `${shortId(previous.serviceAccountId)}: ${vendorErrorMessage(await readJson(res), res.status)}`
      );
    }
    return {
      summary: `Deleted the previous OpenAI service account ${shortId(previous.serviceAccountId)} and its key.`,
    };
  },
};
