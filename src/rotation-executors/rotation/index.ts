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
import type {
  RotationExecutionInput,
  RotationExecutionResult,
  RotationExecutor,
  RotationRetirementInput,
  RotationRetirementResult,
} from "./types.js";
import { BadRequest } from "../lib/errors.js";

export * from "./types.js";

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
