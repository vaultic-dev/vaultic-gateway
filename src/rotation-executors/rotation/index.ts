import { postgresRotationExecutor } from "./postgres.js";
import { mysqlRotationExecutor } from "./mysql.js";
import { redisRotationExecutor } from "./redis.js";
import { awsIamRotationExecutor } from "./aws-iam.js";
import { genericWebhookRotationExecutor } from "./webhook.js";
import { cloudflareRotationExecutor } from "./cloudflare.js";
import { gitlabRotationExecutor } from "./gitlab.js";
import { sqlServerRotationExecutor } from "./sqlserver.js";
import { gcpServiceAccountRotationExecutor } from "./gcp-service-account.js";
import { sendgridRotationExecutor } from "./sendgrid.js";
import { twilioRotationExecutor } from "./twilio.js";
import { azureServicePrincipalRotationExecutor } from "./azure-service-principal.js";
import { mongodbAtlasRotationExecutor } from "./mongodb-atlas.js";
import { npmRotationExecutor } from "./npm.js";
import { dockerHubRotationExecutor } from "./docker-hub.js";
import { postgresDualRoleRotationExecutor } from "./postgres-dual-role.js";
import { openAiProjectKeyRotationExecutor } from "./openai.js";
import { githubAppInstallationTokenRotationExecutor } from "./github-app.js";
import { anthropicApiKeyRotationExecutor } from "./anthropic.js";
import { openRouterApiKeyRotationExecutor } from "./openrouter.js";
import { datadogApiKeyRotationExecutor } from "./datadog.js";
import { oktaClientSecretRotationExecutor } from "./okta.js";
import { ROTATION_PROVIDER_DESCRIPTORS } from "./catalog.js";
import type {
  RotationProviderDescriptor,
  RotationExecutionInput,
  RotationExecutionResult,
  RotationExecutor,
  RotationRetirementInput,
  RotationRetirementResult,
} from "./types.js";
import { BadRequest } from "../lib/errors.js";

export * from "./types.js";
export { ROTATION_PROVIDER_DESCRIPTORS } from "./catalog.js";

// Every provider executes server-side (the CLI never connects to a target system directly —
// see types.ts) so only the server ever needs network access or credentials to reach it.
//
// AWS RDS and GCP Cloud SQL (MySQL/Postgres) aren't separate entries here: both are wire-protocol
// compatible with plain MySQL/Postgres, so the existing `postgres`/`mysql` executors already
// rotate them — see docs/integrations/rotation-providers.mdx for the ROTATION_ALLOWED_HOSTS
// pattern for their managed hostnames. Same story for Cloudflare Pages: it's rotated with the
// `cloudflare` executor's ordinary API token support, not a distinct provider.
const EXECUTORS: RotationExecutor[] = [
  postgresRotationExecutor,
  postgresDualRoleRotationExecutor,
  mysqlRotationExecutor,
  redisRotationExecutor,
  sqlServerRotationExecutor,
  awsIamRotationExecutor,
  gcpServiceAccountRotationExecutor,
  azureServicePrincipalRotationExecutor,
  genericWebhookRotationExecutor,
  cloudflareRotationExecutor,
  gitlabRotationExecutor,
  sendgridRotationExecutor,
  twilioRotationExecutor,
  mongodbAtlasRotationExecutor,
  npmRotationExecutor,
  dockerHubRotationExecutor,
  openAiProjectKeyRotationExecutor,
  githubAppInstallationTokenRotationExecutor,
  anthropicApiKeyRotationExecutor,
  openRouterApiKeyRotationExecutor,
  datadogApiKeyRotationExecutor,
  oktaClientSecretRotationExecutor,
];

function executorOrThrow(provider: string): RotationExecutor {
  const executor = EXECUTORS.find((e) => e.name === provider);
  if (!executor) {
    throw BadRequest(
      `Provider "${provider}" isn't executed server-side. Available: ${EXECUTORS.map((e) => e.name).join(", ")}.`
    );
  }
  return executor;
}

export async function executeRotation(
  provider: string,
  input: RotationExecutionInput
): Promise<RotationExecutionResult> {
  return executorOrThrow(provider).execute(input);
}

/**
 * Phase two — see types.ts. Invalidates the credential named by the pre-rotation value, after
 * consumers have had a grace window to pick up the new one.
 */
export async function retireRotation(
  provider: string,
  input: RotationRetirementInput
): Promise<RotationRetirementResult> {
  const executor = executorOrThrow(provider);
  if (!executor.retire) {
    throw BadRequest(
      `Provider "${provider}" rotates by cutover — the previous credential stopped working when ` +
        `the rotation ran, so there is nothing to retire. Providers supporting a retained ` +
        `previous credential: ${retainingProviders().join(", ")}.`
    );
  }
  return executor.retire(input);
}

/** Provider ids whose target system can hold two valid credentials at once. */
export function retainingProviders(): string[] {
  return EXECUTORS.filter((e) => e.retire).map((e) => e.name);
}

/** Whether `provider` can keep the pre-rotation credential valid past `execute()`. */
export function providerRetainsPreviousCredential(provider: string): boolean {
  return Boolean(executorOrThrow(provider).retire);
}

/** Every registered provider id, in catalog order. */
export function rotationProviderNames(): string[] {
  return ROTATION_PROVIDER_DESCRIPTORS.map((d) => d.name);
}

/** The rotation template catalog: one descriptor per registered executor. */
export function listRotationProviders(): RotationProviderDescriptor[] {
  return ROTATION_PROVIDER_DESCRIPTORS.filter((d) => EXECUTORS.some((e) => e.name === d.name));
}

export function getRotationProvider(provider: string): RotationProviderDescriptor | undefined {
  return ROTATION_PROVIDER_DESCRIPTORS.find((d) => d.name === provider);
}

/**
 * Rejects option names the provider does not declare, so callers cannot smuggle arbitrary
 * options into an executor (docs/feature/10-more-rotation-providers.md, section 6). `forConfig`
 * additionally rejects per-call overrides (newPassword, newValue) that a stored, scheduled
 * config must not keep, and checks required options.
 */
export function validateRotationOptions(
  provider: string,
  options: Record<string, string | undefined>,
  mode: { forConfig?: boolean; phase?: "execute" | "retire" } = {}
): void {
  const descriptor = getRotationProvider(provider);
  if (!descriptor) {
    throw BadRequest(`Unknown rotation provider "${provider}". Available: ${rotationProviderNames().join(", ")}.`);
  }
  const known = new Map(descriptor.options.map((o) => [o.name, o]));
  const unknown = Object.keys(options).filter((name) => options[name] !== undefined && !known.has(name));
  if (unknown.length) {
    throw BadRequest(
      `Provider "${provider}" doesn't take option(s) ${unknown.map((u) => `"${u}"`).join(", ")}. ` +
        (descriptor.options.length
          ? `Its options: ${descriptor.options.map((o) => o.name).join(", ")}.`
          : "It takes no options.")
    );
  }
  if (mode.forConfig) {
    const adHoc = descriptor.options.filter((o) => o.adHocOnly && options[o.name] !== undefined);
    if (adHoc.length) {
      throw BadRequest(
        `${adHoc.map((o) => `"${o.name}"`).join(", ")} can only be passed to a one-off rotation, ` +
          `not stored in a rotation config (every scheduled run would reuse it).`
      );
    }
    const missing = descriptor.options.filter((o) => o.required && !o.retireOnly && !options[o.name]);
    if (missing.length) {
      throw BadRequest(`Provider "${provider}" needs option(s) ${missing.map((o) => `"${o.name}"`).join(", ")}.`);
    }
  }
}

/** Names of the options a provider marks as credentials (write-only, stored encrypted). */
export function secretOptionNames(provider: string): Set<string> {
  return new Set((getRotationProvider(provider)?.options ?? []).filter((o) => o.secret).map((o) => o.name));
}
