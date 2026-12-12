/**
 * Dynamic secrets: a fresh, short-lived credential minted per request and tracked by the server
 * as a *lease* (see docs/feature/01-dynamic-secrets.md). A sibling of `RotationExecutor` rather
 * than an extension of it: rotation mutates one shared credential, a dynamic provider creates and
 * destroys a credential per consumer, so the two lifecycles have nothing in common beyond the
 * safety helpers in ../rotation/shared.ts.
 *
 * Like rotation executors, providers are pure functions of their input — no Prisma, no Fastify —
 * so the exact same code runs in-process on the server or relayed through a Gateway.
 */

/** Non-secret, admin-authored provider settings (host/port/database, grants, role ARN, ...). */
export type DynamicSecretSettings = Record<string, unknown>;

/** The privileged credential the provider uses to create/destroy leased credentials. */
export type DynamicSecretRootCredential = Record<string, string>;

export interface DynamicSecretBaseInput {
  /** the dynamic secret's key (e.g. "PG_READONLY"), for error messages and generated names */
  key: string;
  settings: DynamicSecretSettings;
  rootCredential: DynamicSecretRootCredential;
}

export interface DynamicSecretCreateInput extends DynamicSecretBaseInput {
  /** server-assigned lease id; providers derive the external identity's name from it */
  leaseId: string;
  ttlSeconds: number;
  /** ISO-8601 — when the lease expires (issuedAt + ttlSeconds) */
  expiresAt: string;
}

export interface DynamicSecretCreateResult {
  /** external identity to revoke later: DB role name, STS session name, ... */
  externalId: string;
  /** the credential handed to the caller exactly once — never stored by the server */
  value: Record<string, string>;
  /** extra material the provider needs to revoke, if any (stored encrypted) */
  revocationData?: string;
  /** ISO-8601 — set when the provider's native expiry differs from the requested one (STS) */
  expiresAt?: string;
}

export interface DynamicSecretRenewInput extends DynamicSecretBaseInput {
  externalId: string;
  /** ISO-8601 */
  newExpiresAt: string;
}

export interface DynamicSecretRevokeInput extends DynamicSecretBaseInput {
  externalId: string;
  revocationData?: string;
}

export interface DynamicSecretSummary {
  summary: string;
}

export interface DynamicSecretProvider {
  /** provider id, e.g. "postgres" */
  name: string;
  /** TTL bounds the provider itself imposes (e.g. STS DurationSeconds 900..43200) */
  minTtlSeconds: number;
  maxTtlSeconds: number;
  /** Validates and normalizes settings — throws BadRequest on anything invalid. */
  validateSettings(settings: unknown): DynamicSecretSettings;
  /** Validates the root credential's shape — throws BadRequest on anything invalid. */
  validateRootCredential(rootCredential: unknown): DynamicSecretRootCredential;
  /** "Test connection": proves the root credential works against the target. */
  validateRoot(input: DynamicSecretBaseInput): Promise<DynamicSecretSummary>;
  create(input: DynamicSecretCreateInput): Promise<DynamicSecretCreateResult>;
  /** For providers whose renew support depends on the admin's settings (http-template). */
  supportsRenew?(settings: DynamicSecretSettings): boolean;
  /** Absent when the credential's lifetime can't be extended (STS). */
  renew?(input: DynamicSecretRenewInput): Promise<DynamicSecretSummary>;
  /** Must be idempotent: revoking an already-gone identity succeeds. */
  revoke(input: DynamicSecretRevokeInput): Promise<DynamicSecretSummary>;
}

/**
 * Fixed, injection-safe external name: `v_<keyslug>_<leaseShort>`. Only `[a-z0-9_]` survives,
 * so the result always matches ROLE_NAME_REGEX and fits Postgres's 63-byte identifier limit and
 * STS's 64-char RoleSessionName limit.
 */
export function leaseExternalName(key: string, leaseId: string): string {
  const leaseShort = leaseId.toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 10);
  const maxSlug = 63 - 'v__'.length - leaseShort.length;
  const keySlug =
    key
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '_')
      .replace(/^_+|_+$/g, '')
      .slice(0, maxSlug) || 'secret';
  return `v_${keySlug}_${leaseShort}`;
}
