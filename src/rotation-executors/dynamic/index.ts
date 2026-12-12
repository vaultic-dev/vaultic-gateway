import { BadRequest } from '../lib/errors.js';
import { postgresDynamicProvider } from './postgres.js';
import { awsStsAssumeRoleDynamicProvider } from './aws-sts.js';
import { mysqlDynamicProvider } from './mysql.js';
import { redisDynamicProvider } from './redis.js';
import { sqlServerDynamicProvider } from './sqlserver.js';
import { webhookDynamicProvider } from './webhook.js';
import { mongodbAtlasDynamicProvider } from './mongodb-atlas.js';
import { gcpImpersonationDynamicProvider } from './gcp-impersonation.js';
import { cloudflareDynamicProvider } from './cloudflare.js';
import { gitlabDynamicProvider } from './gitlab.js';
import { sendgridDynamicProvider } from './sendgrid.js';
import { elasticsearchDynamicProvider } from './elasticsearch.js';
import { azureDynamicProvider } from './azure.js';
import { httpTemplateDynamicProvider } from './http-template.js';
import type {
  DynamicSecretBaseInput,
  DynamicSecretCreateInput,
  DynamicSecretCreateResult,
  DynamicSecretProvider,
  DynamicSecretRenewInput,
  DynamicSecretRevokeInput,
  DynamicSecretSettings,
  DynamicSecretRootCredential,
  DynamicSecretSummary,
} from './types.js';

export * from './types.js';

const PROVIDERS: DynamicSecretProvider[] = [
  postgresDynamicProvider,
  awsStsAssumeRoleDynamicProvider,
  mysqlDynamicProvider,
  redisDynamicProvider,
  sqlServerDynamicProvider,
  webhookDynamicProvider,
  mongodbAtlasDynamicProvider,
  gcpImpersonationDynamicProvider,
  cloudflareDynamicProvider,
  gitlabDynamicProvider,
  sendgridDynamicProvider,
  elasticsearchDynamicProvider,
  azureDynamicProvider,
  httpTemplateDynamicProvider,
];

export const DYNAMIC_SECRET_PROVIDERS = PROVIDERS.map(p => p.name);

function providerOrThrow(name: string): DynamicSecretProvider {
  const provider = PROVIDERS.find(p => p.name === name);
  if (!provider) {
    throw BadRequest(
      `Dynamic secret provider "${name}" is not supported. Available: ${DYNAMIC_SECRET_PROVIDERS.join(', ')}.`
    );
  }
  return provider;
}

export interface DynamicProviderInfo {
  name: string;
  minTtlSeconds: number;
  maxTtlSeconds: number;
  supportsRenew: boolean;
}

export function dynamicProviderInfo(name: string, settings?: unknown): DynamicProviderInfo {
  const p = providerOrThrow(name);
  const supportsRenew =
    p.supportsRenew && settings ? p.supportsRenew(settings as DynamicSecretSettings) : Boolean(p.renew);
  return { name: p.name, minTtlSeconds: p.minTtlSeconds, maxTtlSeconds: p.maxTtlSeconds, supportsRenew };
}

export function validateDynamicSettings(provider: string, settings: unknown): DynamicSecretSettings {
  return providerOrThrow(provider).validateSettings(settings) as unknown as DynamicSecretSettings;
}

export function validateDynamicRootCredential(provider: string, root: unknown): DynamicSecretRootCredential {
  return providerOrThrow(provider).validateRootCredential(root);
}

export async function validateDynamicRoot(
  provider: string,
  input: DynamicSecretBaseInput
): Promise<DynamicSecretSummary> {
  return providerOrThrow(provider).validateRoot(input);
}

export async function createDynamicLease(
  provider: string,
  input: DynamicSecretCreateInput
): Promise<DynamicSecretCreateResult> {
  return providerOrThrow(provider).create(input);
}

export async function renewDynamicLease(
  provider: string,
  input: DynamicSecretRenewInput
): Promise<DynamicSecretSummary> {
  const p = providerOrThrow(provider);
  if (!p.renew) {
    throw BadRequest(`Provider "${provider}" credentials can't be extended; request a new lease instead.`);
  }
  return p.renew(input);
}

export async function revokeDynamicLease(
  provider: string,
  input: DynamicSecretRevokeInput
): Promise<DynamicSecretSummary> {
  return providerOrThrow(provider).revoke(input);
}
