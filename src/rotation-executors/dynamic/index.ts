import { BadRequest } from '../lib/errors.js';
import { postgresDynamicProvider } from './postgres.js';
import { awsStsAssumeRoleDynamicProvider } from './aws-sts.js';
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

const PROVIDERS: DynamicSecretProvider[] = [postgresDynamicProvider, awsStsAssumeRoleDynamicProvider];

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

export function dynamicProviderInfo(name: string): DynamicProviderInfo {
  const p = providerOrThrow(name);
  return { name: p.name, minTtlSeconds: p.minTtlSeconds, maxTtlSeconds: p.maxTtlSeconds, supportsRenew: Boolean(p.renew) };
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
