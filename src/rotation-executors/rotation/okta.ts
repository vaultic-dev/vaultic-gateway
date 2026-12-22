import type {
  RotationExecutionInput,
  RotationExecutionResult,
  RotationExecutor,
  RotationRetirementInput,
  RotationRetirementResult,
} from './types.js';
import { BadRequest } from '../lib/errors.js';
import {
  guardedFetcher,
  httpsBaseUrl,
  parseJsonValue,
  readJson,
  requireOption,
  saasFetch,
  shortId,
  vendorErrorMessage,
} from './saas.js';

const PROVIDER = 'Okta';
const EXAMPLE = '{"clientId":"0oa...","clientSecret":"...","secretId":"ocs..."}';
const APP_ID_REGEX = /^[A-Za-z0-9]+$/;

interface OktaSecretResponse {
  id?: string;
  client_secret?: string;
}

function context(input: { key: string; options: Record<string, string | undefined> }) {
  const domain = httpsBaseUrl(requireOption(input.options, 'oktaDomain', PROVIDER, input.key), 'oktaDomain', input.key);
  const appId = requireOption(input.options, 'appId', PROVIDER, input.key);
  if (!APP_ID_REGEX.test(appId)) throw BadRequest(`--option appId must be an Okta app id (letters and digits).`);
  const apiToken = requireOption(input.options, 'apiToken', PROVIDER, input.key);
  const headers = {
    authorization: `SSWS ${apiToken}`,
    accept: 'application/json',
    'content-type': 'application/json',
  };
  return { secretsUrl: `${domain}/api/v1/apps/${appId}/credentials/secrets`, headers };
}

/**
 * Okta OAuth client secret rotation. An Okta app can hold two active client secrets at once:
 * `POST /api/v1/apps/{appId}/credentials/secrets` generates a new one (returned in full only in
 * that response), and the old one is retired with `.../{secretId}/lifecycle/deactivate` followed
 * by `DELETE .../{secretId}`.
 *
 * Authenticates with an Okta API token (`Authorization: SSWS <token>`, `--option apiToken=`). The
 * Okta domain is customer-supplied (including custom domains), so calls go through the
 * SSRF-guarded fetch.
 *
 * `secretId` is optional in the value for the first rotation of a secret created by hand: the
 * rotated value always carries it, but retiring a value without one has to happen in the Okta
 * admin console.
 */
export const oktaClientSecretRotationExecutor: RotationExecutor = {
  name: 'okta-client-secret',

  async execute(input: RotationExecutionInput): Promise<RotationExecutionResult> {
    const current = parseJsonValue(input.currentValue, input.key, ['clientId', 'clientSecret'], EXAMPLE, ['secretId']);
    const { secretsUrl, headers } = context(input);

    // Okta answers 411 to a POST without a body or Content-Length, so send an empty JSON object.
    const res = await saasFetch(
      secretsUrl,
      { method: 'POST', headers, body: '{}' },
      { provider: PROVIDER, key: input.key, doing: 'creating a new client secret' },
      guardedFetcher
    );
    const created = (await readJson(res)) as OktaSecretResponse | null;
    if (!res.ok || !created?.id || !created.client_secret) {
      const hint =
        res.status === 400
          ? ' An app can hold two active secrets; retire the previous one before rotating again.'
          : '';
      throw BadRequest(
        `Okta rotation for "${input.key}" failed creating a new client secret: ` +
          vendorErrorMessage(created, res.status) + hint
      );
    }
    return {
      newValue: JSON.stringify({ clientId: current.clientId, clientSecret: created.client_secret, secretId: created.id }),
      summary:
        `Rotated Okta client secret for client ${current.clientId}: created secret ${shortId(created.id)}. ` +
        `The previous secret stays active until it is retired.`,
      previousCredential: 'retained',
    };
  },

  async retire(input: RotationRetirementInput): Promise<RotationRetirementResult> {
    const previous = parseJsonValue(input.previousValue, input.key, ['clientId'], EXAMPLE, ['secretId']);
    const current = parseJsonValue(input.currentValue, input.key, ['clientId'], EXAMPLE, ['secretId']);
    if (!previous.secretId) {
      throw BadRequest(
        `The previous value for "${input.key}" has no "secretId", so Vaultic cannot find that ` +
          `secret. Deactivate and delete it in the Okta admin console.`
      );
    }
    if (previous.secretId === current.secretId) {
      throw BadRequest(`Refusing to retire the Okta secret for "${input.key}": previous and current are the same secret.`);
    }
    const { secretsUrl, headers } = context(input);
    const secretUrl = `${secretsUrl}/${encodeURIComponent(previous.secretId)}`;

    const deactivate = await saasFetch(
      `${secretUrl}/lifecycle/deactivate`,
      { method: 'POST', headers, body: '{}' },
      { provider: PROVIDER, key: input.key, doing: 'deactivating the previous client secret' },
      guardedFetcher
    );
    if (deactivate.status === 404) {
      return { summary: `The previous Okta client secret ${shortId(previous.secretId)} no longer exists.` };
    }
    if (!deactivate.ok) {
      throw BadRequest(
        `Okta retirement for "${input.key}" failed deactivating secret ${shortId(previous.secretId)}: ` +
          vendorErrorMessage(await readJson(deactivate), deactivate.status)
      );
    }
    const del = await saasFetch(
      secretUrl,
      { method: 'DELETE', headers },
      { provider: PROVIDER, key: input.key, doing: 'deleting the previous client secret' },
      guardedFetcher
    );
    if (!del.ok && del.status !== 404) {
      return {
        summary:
          `Deactivated the previous Okta client secret ${shortId(previous.secretId)}; deleting it ` +
          `failed (HTTP ${del.status}), so it remains listed as inactive.`,
      };
    }
    return { summary: `Deactivated and deleted the previous Okta client secret ${shortId(previous.secretId)}.` };
  },
};
