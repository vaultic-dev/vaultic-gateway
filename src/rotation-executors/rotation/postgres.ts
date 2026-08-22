import { Client } from 'pg';
import type {
  RotationExecutionInput,
  RotationExecutionResult,
  RotationExecutor,
} from './types.js';
import { BadRequest } from '../lib/errors.js';
import {
  ROLE_NAME_REGEX,
  assertRotationHostAllowed,
  generatePassword,
  rotationConnectionTimeoutMillis,
} from './shared.js';

/** Standard SQL string-literal escaping (doubling embedded quotes) — safe here because
 *  `ALTER ROLE ... WITH PASSWORD` takes a string literal, not a bind parameter, in Postgres's
 *  grammar. */
function sqlLiteral(value: string): string {
  return `'${value.replace(/'/g, "''")}'`;
}

function parsePostgresUrl(value: string, key: string, label: string): URL {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw BadRequest(
      `${label} for "${key}" isn't a valid URL — expected a postgres://user:password@host:port/db ` +
        `connection string.`
    );
  }
  if (url.protocol !== 'postgres:' && url.protocol !== 'postgresql:') {
    throw BadRequest(
      `${label} for "${key}" has scheme "${url.protocol}", expected postgres:// or postgresql://.`
    );
  }
  return url;
}

/**
 * Real, self-contained Postgres password rotation: connects with the *current* secret value
 * (assumed to be a `postgres://user:pass@host:port/db` connection string), runs
 * `ALTER ROLE ... WITH PASSWORD ...` to set a new password, and returns an updated connection
 * string. Any role can change its own password in Postgres without extra privileges, so no
 * separate admin connection is required in the common case — but `adminConnString` is
 * supported for rotating a role other than the one being connected as.
 *
 * This runs on the server (not the CLI) so that only the server ever needs network access and
 * credentials to reach the target database — see packages/server/src/rotation/types.ts.
 *
 * Always `previousCredential: 'cutover'`, and there is no `retire()`: Postgres stores exactly
 * one password per role, so `ALTER ROLE ... WITH PASSWORD` invalidates the old one the moment it
 * commits. Unlike MySQL (`RETAIN CURRENT PASSWORD`) or Redis (multiple ACL passwords) this is a
 * server limitation, not something Vaultic can work around — a grace window on a Postgres
 * password is cosmetic, and any consumer that has not re-read the secret fails on its next
 * connection attempt. Zero-downtime Postgres rotation needs two alternating roles
 * (`app_a`/`app_b`) rotated on alternate cycles, which is a different credential model than
 * this executor implements.
 */
export const postgresRotationExecutor: RotationExecutor = {
  name: 'postgres',

  async execute(
    input: RotationExecutionInput
  ): Promise<RotationExecutionResult> {
    const targetUrl = parsePostgresUrl(
      input.currentValue,
      input.key,
      'Current value'
    );

    const role = input.options.role ?? decodeURIComponent(targetUrl.username);
    if (!role)
      throw BadRequest(
        `Could not determine the role to rotate for "${input.key}"; pass --role explicitly.`
      );
    if (!ROLE_NAME_REGEX.test(role)) {
      throw BadRequest(
        `Refusing to rotate role "${role}": expected [A-Za-z_][A-Za-z0-9_]* (use --role to override).`
      );
    }

    const connectionString =
      input.options.adminConnString ?? input.currentValue;
    const connectionUrl = input.options.adminConnString
      ? parsePostgresUrl(
          input.options.adminConnString,
          input.key,
          'Admin connection string'
        )
      : targetUrl;
    await assertRotationHostAllowed(connectionUrl.hostname);
    const newPassword = input.options.newPassword ?? generatePassword();

    const client = new Client({
      connectionString,
      connectionTimeoutMillis: rotationConnectionTimeoutMillis(),
    });
    try {
      await client.connect();
      await client.query(
        `ALTER ROLE "${role}" WITH PASSWORD ${sqlLiteral(newPassword)}`
      );
    } catch {
      throw BadRequest(
        `Postgres rotation failed while connecting to or updating the target database. ` +
          `Check the connection string, role, and permissions.`
      );
    } finally {
      await client.end().catch(() => undefined);
    }

    const newUrl = new URL(targetUrl.toString());
    newUrl.password = newPassword;

    return {
      newValue: newUrl.toString(),
      summary: `Rotated PostgreSQL role "${role}"'s password (ALTER ROLE) on ${targetUrl.hostname}:${targetUrl.port || '5432'}/${targetUrl.pathname.replace(/^\//, '')}`,
      previousCredential: 'cutover',
    };
  },
};
