import {
  IAMClient,
  CreateAccessKeyCommand,
  DeleteAccessKeyCommand,
  GetUserCommand,
} from '@aws-sdk/client-iam';
import type {
  RotationExecutionInput,
  RotationExecutionResult,
  RotationExecutor,
  RotationRetirementInput,
  RotationRetirementResult,
} from './types.js';
import { BadRequest } from '../lib/errors.js';

const DEFAULT_REGION = 'us-east-1';

interface AwsIamCredentials {
  accessKeyId: string;
  secretAccessKey: string;
}

function parseAwsIamCredentials(value: string, key: string): AwsIamCredentials {
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    throw BadRequest(
      `Current value for "${key}" isn't valid JSON — expected ` +
        `{"accessKeyId":"...","secretAccessKey":"..."}.`
    );
  }
  const accessKeyId = (parsed as Record<string, unknown> | null)?.accessKeyId;
  const secretAccessKey = (parsed as Record<string, unknown> | null)?.secretAccessKey;
  if (typeof accessKeyId !== 'string' || typeof secretAccessKey !== 'string' || !accessKeyId || !secretAccessKey) {
    throw BadRequest(
      `Current value for "${key}" is missing "accessKeyId"/"secretAccessKey" — expected ` +
        `{"accessKeyId":"...","secretAccessKey":"..."}.`
    );
  }
  return { accessKeyId, secretAccessKey };
}

function awsErrorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

/**
 * AWS IAM access key rotation: the standard two-key dance, executed server-side using the
 * secret's *own* current credentials — no separate admin credentials, and the server never
 * holds ambient AWS credentials of its own. An IAM user can manage its own access keys given a
 * self-service policy (`iam:CreateAccessKey`/`iam:DeleteAccessKey` scoped to
 * `arn:aws:iam::*:user/${aws:username}`, or equivalent) — the same "any principal can rotate
 * its own credential" shape as the postgres/mysql providers.
 *
 * 1. Create a new access key (self — no UserName means "the calling user").
 * 2. Verify it authenticates (GetUser, again self) before trusting it.
 *
 * If step 2 fails, the newly-created key is deleted and the original key is left untouched —
 * this never leaves the account in a state with no working key.
 *
 * Deleting the old key is deliberately *not* part of `execute()`: IAM allows two simultaneously
 * active access keys per user, which is exactly the retained-previous-credential window that
 * makes a grace window meaningful (see types.ts). Doing both halves in one call would collapse
 * that window to milliseconds and break every consumer that had not re-read the secret yet.
 * `retire()` performs the deletion once the grace window has elapsed.
 *
 * The cost of that window is IAM's hard limit of two access keys per user: rotating twice
 * without retiring in between leaves no room to create a third, so `execute()` translates the
 * resulting LimitExceeded into an explicit instruction to retire the outstanding key first.
 */
export const awsIamRotationExecutor: RotationExecutor = {
  name: 'aws-iam',

  async execute(
    input: RotationExecutionInput
  ): Promise<RotationExecutionResult> {
    const oldCreds = parseAwsIamCredentials(input.currentValue, input.key);
    const region = input.options.region ?? DEFAULT_REGION;
    const oldClient = new IAMClient({ region, credentials: oldCreds });

    let created;
    try {
      const res = await oldClient.send(new CreateAccessKeyCommand({}));
      created = res.AccessKey;
    } catch (e) {
      const message = awsErrorMessage(e);
      // IAM caps a user at two access keys. Hitting that here almost always means a previous
      // rotation's old key was never retired, so say so rather than surfacing a bare AWS error.
      if (/LimitExceeded/i.test(message)) {
        throw BadRequest(
          `AWS IAM rotation for "${input.key}" cannot create a new access key: the user already ` +
            `has IAM's maximum of two. A previous rotation's old key is still outstanding — ` +
            `retire it (POST /secrets/${input.key}/rotate/retire) before rotating again.`
        );
      }
      throw BadRequest(
        `AWS IAM rotation for "${input.key}" failed creating a new access key: ${message}`
      );
    }
    if (!created?.AccessKeyId || !created.SecretAccessKey) {
      throw BadRequest(
        `AWS IAM rotation for "${input.key}" got an unexpected CreateAccessKey response.`
      );
    }

    const newCreds: AwsIamCredentials = {
      accessKeyId: created.AccessKeyId,
      secretAccessKey: created.SecretAccessKey,
    };
    const newClient = new IAMClient({ region, credentials: newCreds });
    try {
      await newClient.send(new GetUserCommand({}));
    } catch (e) {
      await oldClient
        .send(new DeleteAccessKeyCommand({ AccessKeyId: created.AccessKeyId }))
        .catch(() => undefined);
      throw BadRequest(
        `AWS IAM rotation for "${input.key}" created a new access key but it failed verification ` +
          `(GetUser): ${awsErrorMessage(e)}. The new key was deleted; the original key is untouched.`
      );
    }

    return {
      newValue: JSON.stringify(newCreds),
      summary:
        `Rotated AWS IAM access key: created ${created.AccessKeyId.slice(0, 4)}... and verified ` +
        `it works. The old key ${oldCreds.accessKeyId.slice(0, 4)}... is still active until it ` +
        `is retired.`,
      previousCredential: 'retained',
    };
  },

  async retire(
    input: RotationRetirementInput
  ): Promise<RotationRetirementResult> {
    const oldCreds = parseAwsIamCredentials(input.previousValue, input.key);
    const newCreds = parseAwsIamCredentials(input.currentValue, input.key);
    const region = input.options.region ?? DEFAULT_REGION;

    // Authenticate as the new key, not the one being deleted: the old key is the thing losing
    // trust here, and using it to authorize its own removal would be the one call that still
    // depended on it.
    const client = new IAMClient({ region, credentials: newCreds });
    try {
      await client.send(new DeleteAccessKeyCommand({ AccessKeyId: oldCreds.accessKeyId }));
    } catch (e) {
      throw BadRequest(
        `AWS IAM retirement for "${input.key}" failed deleting the old access key ` +
          `${oldCreds.accessKeyId.slice(0, 4)}...: ${awsErrorMessage(e)}`
      );
    }

    return {
      summary: `Deleted the previous AWS IAM access key ${oldCreds.accessKeyId.slice(0, 4)}....`,
    };
  },
};
