import { STSClient, AssumeRoleCommand } from '@aws-sdk/client-sts';
import { BadRequest } from '../lib/errors.js';
import {
  leaseExternalName,
  type DynamicSecretBaseInput,
  type DynamicSecretCreateInput,
  type DynamicSecretCreateResult,
  type DynamicSecretProvider,
  type DynamicSecretRevokeInput,
  type DynamicSecretSummary,
} from './types.js';

const DEFAULT_REGION = 'us-east-1';
const ROLE_ARN_REGEX = /^arn:aws[a-z-]*:iam::\d{12}:role\/[\w+=,.@\/-]{1,512}$/;
const POLICY_ARN_REGEX = /^arn:aws[a-z-]*:iam::(\d{12}|aws):policy\/[\w+=,.@\/-]{1,512}$/;
const STS_EXTERNAL_ID_REGEX = /^[\w+=,.@:\/-]{2,1224}$/;

export type AwsStsDynamicSettings = {
  roleArn: string;
  region: string;
  /** sts:ExternalId for cross-account trust policies — not a secret, not the lease's externalId */
  stsExternalId?: string;
  /** managed policies passed as session policies, narrowing (never widening) the role */
  policyArns: string[];
};

function settingsOf(input: DynamicSecretBaseInput): AwsStsDynamicSettings {
  return input.settings as unknown as AwsStsDynamicSettings;
}

function awsMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

async function assumeRole(
  input: DynamicSecretBaseInput,
  sessionName: string,
  durationSeconds: number
) {
  const s = settingsOf(input);
  const client = new STSClient({
    region: s.region,
    credentials: {
      accessKeyId: input.rootCredential.accessKeyId!,
      secretAccessKey: input.rootCredential.secretAccessKey!,
    },
  });
  try {
    const res = await client.send(
      new AssumeRoleCommand({
        RoleArn: s.roleArn,
        RoleSessionName: sessionName,
        DurationSeconds: durationSeconds,
        ExternalId: s.stsExternalId,
        PolicyArns: s.policyArns.length ? s.policyArns.map(arn => ({ arn })) : undefined,
      })
    );
    const c = res.Credentials;
    if (!c?.AccessKeyId || !c.SecretAccessKey || !c.SessionToken || !c.Expiration) {
      throw new Error('AssumeRole returned no credentials');
    }
    return c as { AccessKeyId: string; SecretAccessKey: string; SessionToken: string; Expiration: Date };
  } catch (e) {
    throw BadRequest(`sts:AssumeRole on ${s.roleArn} for "${input.key}" failed: ${awsMessage(e)}`);
  } finally {
    client.destroy();
  }
}

/**
 * AWS STS AssumeRole: each lease is a fresh role session with `DurationSeconds` = the lease TTL.
 * Expiry is native to AWS, so there is nothing to renew (STS can't extend a session) and nothing
 * to call on revoke — revocation only records the lease as revoked. The root credential is an
 * IAM user's access key allowed to `sts:AssumeRole` on `roleArn`; the server holds no ambient
 * AWS identity, same posture as the aws-iam rotation executor.
 */
export const awsStsAssumeRoleDynamicProvider: DynamicSecretProvider = {
  name: 'aws-sts-assume-role',
  minTtlSeconds: 900,
  maxTtlSeconds: 43_200,

  validateSettings(raw: unknown): AwsStsDynamicSettings {
    const r = (raw ?? {}) as Record<string, unknown>;
    if (typeof r.roleArn !== 'string' || !ROLE_ARN_REGEX.test(r.roleArn)) {
      throw BadRequest('settings.roleArn must be an IAM role ARN, e.g. arn:aws:iam::123456789012:role/app-readonly.');
    }
    const region = r.region === undefined ? DEFAULT_REGION : r.region;
    if (typeof region !== 'string' || !/^[a-z]{2}(-[a-z]+)+-\d$/.test(region)) {
      throw BadRequest('settings.region must be an AWS region, e.g. us-east-1.');
    }
    let stsExternalId: string | undefined;
    if (r.stsExternalId !== undefined && r.stsExternalId !== '') {
      if (typeof r.stsExternalId !== 'string' || !STS_EXTERNAL_ID_REGEX.test(r.stsExternalId)) {
        throw BadRequest('settings.stsExternalId has invalid characters or length.');
      }
      stsExternalId = r.stsExternalId;
    }
    const policyArns = r.policyArns === undefined ? [] : r.policyArns;
    if (!Array.isArray(policyArns) || policyArns.length > 10) {
      throw BadRequest('settings.policyArns must be a list of at most 10 managed policy ARNs.');
    }
    for (const arn of policyArns) {
      if (typeof arn !== 'string' || !POLICY_ARN_REGEX.test(arn)) {
        throw BadRequest(`settings.policyArns entry "${String(arn)}" is not a managed policy ARN.`);
      }
    }
    return { roleArn: r.roleArn, region, stsExternalId, policyArns: policyArns as string[] };
  },

  validateRootCredential(raw: unknown) {
    const r = (raw ?? {}) as Record<string, unknown>;
    if (
      typeof r.accessKeyId !== 'string' || !r.accessKeyId ||
      typeof r.secretAccessKey !== 'string' || !r.secretAccessKey
    ) {
      throw BadRequest('Root credential must be { "accessKeyId": "...", "secretAccessKey": "..." }.');
    }
    return { accessKeyId: r.accessKeyId, secretAccessKey: r.secretAccessKey };
  },

  /** Assumes the role once for the minimum 15 minutes — proves the key, the trust policy and the
   *  session policies together. The resulting credentials are discarded. */
  async validateRoot(input: DynamicSecretBaseInput): Promise<DynamicSecretSummary> {
    await assumeRole(input, 'vaultic-test-connection', 900);
    return { summary: `sts:AssumeRole on ${settingsOf(input).roleArn} succeeded` };
  },

  async create(input: DynamicSecretCreateInput): Promise<DynamicSecretCreateResult> {
    const sessionName = leaseExternalName(input.key, input.leaseId);
    const c = await assumeRole(input, sessionName, input.ttlSeconds);
    const s = settingsOf(input);
    return {
      externalId: sessionName,
      value: {
        accessKeyId: c.AccessKeyId,
        secretAccessKey: c.SecretAccessKey,
        sessionToken: c.SessionToken,
        expiration: c.Expiration.toISOString(),
        region: s.region,
      },
      expiresAt: c.Expiration.toISOString(),
    };
  },

  async revoke(input: DynamicSecretRevokeInput): Promise<DynamicSecretSummary> {
    return {
      summary: `STS session "${input.externalId}" recorded as revoked; it remains valid until its native expiry`,
    };
  },
};
