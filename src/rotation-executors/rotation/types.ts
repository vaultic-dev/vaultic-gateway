/**
 * Provider-assisted rotation, executed server-side. The server is the only component with
 * (or that ever should have) direct network access and credentials to talk to a target
 * external system (a customer's Postgres, a payment provider, a cloud IAM service, ...) — the
 * CLI never connects to these systems itself. It reveals the secret's current value, POSTs it
 * to `/secrets/:key/rotate/execute` along with the provider name and options, and gets back
 * the new value to store via the ordinary `/secrets/:key/rotate` endpoint. Execution and
 * storage stay two separate, independently-testable concerns — just both living on the server
 * now instead of execution happening on the CLI's host.
 *
 * ## Why rotation is two phases, not one
 *
 * Vaultic's grace window (`rotationGraceUntil`, see lib/secrets-service.ts) keeps the
 * *pre-rotation value* fetchable for a while after a rotation. That only buys zero downtime if
 * the credential the old value names still authenticates against the target system. A provider
 * that hard-cuts — `ALTER ROLE ... WITH PASSWORD`, Cloudflare's roll-token endpoint — kills the
 * old credential the instant `execute()` commits, so the grace window preserves Vaultic's copy
 * of something the target already rejects. Consumers that have not yet re-read the secret fail
 * immediately, and no grace window can help them.
 *
 * Consumers re-read on independent timers (the Kubernetes operator's `refreshIntervalSeconds`
 * defaults to 60, per `VaulticSecret`), and nothing coordinates those timers. So the window
 * between "new value published" and "last consumer picked it up" is real, unavoidable, and
 * bounded only by the slowest consumer's refresh interval. Surviving it requires the *old*
 * credential to keep working for at least that long.
 *
 * Hence: providers that can leave both credentials valid simultaneously implement `retire()`,
 * and rotation runs
 *
 *     execute()  ->  [grace window >= slowest consumer's refresh interval]  ->  retire()
 *
 * Providers that cannot report `previousCredential: 'cutover'` so callers can see that a grace
 * window is cosmetic for them, rather than being told it works and finding out otherwise.
 */

/**
 * What happened to the pre-rotation credential when `execute()` returned.
 *
 * - `retained` — it still authenticates against the target system. The secret's grace window is
 *   real: consumers holding the old value keep working until `retire()` is called.
 * - `cutover`  — it stopped working as `execute()` committed. Any consumer that has not already
 *   re-read the secret is broken until it does, regardless of the grace window.
 *
 * Reported per call rather than per provider because it is not always a static property: the
 * MySQL executor retains when the server supports `RETAIN CURRENT PASSWORD` (8.0.14+) and falls
 * back to cutover when it does not, and `generic-webhook` depends on what the customer's own
 * endpoint does.
 */
export type PreviousCredentialState = 'retained' | 'cutover';

export interface RotationExecutionInput {
  /** the Vaultic secret key being rotated, for error messages */
  key: string;
  /** the secret's current (pre-rotation) resolved value, e.g. a connection string or API key */
  currentValue: string;
  /** provider-specific flags passed through from the CLI (e.g. role, adminConnString) */
  options: Record<string, string | undefined>;
}

export interface RotationExecutionResult {
  /** the new value to store as the secret's next version */
  newValue: string;
  /** one-line human-readable description of what was rotated, returned to the CLI to print */
  summary: string;
  /** whether the pre-rotation credential survived this call — see PreviousCredentialState */
  previousCredential: PreviousCredentialState;
}

/** Phase two: invalidating the credential the pre-rotation value names. */
export interface RotationRetirementInput {
  /** the Vaultic secret key being retired, for error messages */
  key: string;
  /** the pre-rotation value, naming the credential to invalidate now */
  previousValue: string;
  /**
   * the post-rotation value. Retirement authenticates as the *new* identity: the old credential
   * may already be unusable for privileged calls, and for aws-iam the new key is the only one
   * that should still be trusted by the time this runs.
   */
  currentValue: string;
  /** the same provider-specific flags passed to `execute()` */
  options: Record<string, string | undefined>;
}

export interface RotationRetirementResult {
  /** one-line human-readable description of what was retired, returned to the caller to print */
  summary: string;
}

/**
 * Machine-readable description of one provider — the rotation template catalog
 * (docs/feature/10-more-rotation-providers.md). Served by `GET /rotation/providers` and read by
 * the CLI, web, MCP and Terraform, so none of them carries its own copy of the help text or the
 * option list. Never contains a secret.
 */
export type RotationProviderCategory =
  | 'database'
  | 'cloud-iam'
  | 'saas-api-key'
  | 'source-control'
  | 'registry'
  | 'identity'
  | 'custom';

export interface RotationProviderOption {
  name: string;
  required: boolean;
  /** credential material (admin connection string, admin key...) — write-only everywhere */
  secret: boolean;
  description: string;
  /** set when the option is only read by retire() (e.g. azure's previousKeyId) */
  retireOnly?: boolean;
  /** a per-call override (newPassword, newValue) that a stored rotation config must not keep */
  adHocOnly?: boolean;
}

export interface RotationProviderDescriptor {
  name: string;
  displayName: string;
  category: RotationProviderCategory;
  /** one paragraph: what the provider does */
  description: string;
  valueFormat: {
    kind: 'raw' | 'json' | 'connection-string';
    /** JSON Schema of the value when kind is json */
    jsonSchema?: Record<string, unknown>;
    example: string;
  };
  options: RotationProviderOption[];
  /**
   * What happens to the old credential: `depends` when the executor decides per call (mysql,
   * generic-webhook), `none` for providers that never execute (anthropic-api-key).
   */
  previousCredential: 'retained' | 'cutover' | 'depends' | 'none';
  /** false for retire-only helpers whose vendor API cannot mint a credential */
  supportsExecute: boolean;
  supportsRetire: boolean;
  /** false when the provider must not be relayed through a Gateway */
  gatewayCapable: boolean;
  /** shortest schedule that makes sense, in minutes (issuance providers need < 60) */
  minIntervalMinutes: number;
  /** longest schedule allowed, in minutes — set when the credential expires by itself */
  maxIntervalMinutes?: number;
  /** the issued credential expires by itself after this many minutes (github installation tokens) */
  credentialLifetimeMinutes?: number;
  docsUrl?: string;
}

export interface RotationExecutor {
  /** provider id, matching the CLI's `--provider <name>` */
  name: string;
  /** performs the rotation against the external system and returns the new value */
  execute(input: RotationExecutionInput): Promise<RotationExecutionResult>;
  /**
   * Invalidates the pre-rotation credential, once consumers have had time to pick up the new
   * value. Implemented only by providers whose target system can hold two valid credentials at
   * once — its presence is what advertises that capability, and a provider without it can only
   * ever return `previousCredential: 'cutover'`.
   */
  retire?(input: RotationRetirementInput): Promise<RotationRetirementResult>;
}
