import mysql from 'mysql2/promise';
import type {
  PreviousCredentialState,
  RotationExecutionInput,
  RotationExecutionResult,
  RotationExecutor,
  RotationRetirementInput,
  RotationRetirementResult,
} from './types.js';
import { BadRequest } from '../lib/errors.js';
import {
  ROLE_NAME_REGEX,
  assertRotationHostAllowed,
  generatePassword,
  rotationConnectionTimeoutMillis,
} from './shared.js';

const DEFAULT_ACCOUNT_HOST = '%';
/** MySQL account hosts are usually `%`, an IP/CIDR-ish pattern, or a hostname — not an
 *  identifier, so this is deliberately looser than ROLE_NAME_REGEX. */
const HOST_PATTERN_REGEX = /^[A-Za-z0-9_.:%-]+$/;

/** Same escaping strategy as postgres's `sqlLiteral` — doubles embedded quotes. Safe here
 *  because `ALTER USER 'user'@'host' IDENTIFIED BY 'password'` takes string literals for all
 *  three positions in MySQL's grammar, not bind parameters. */
function mysqlLiteral(value: string): string {
  return `'${value.replace(/'/g, "''")}'`;
}

/** `RETAIN CURRENT PASSWORD` is 8.0.14+, so anything older — and MariaDB at any version —
 *  rejects the clause as a syntax error rather than a feature error. */
const ER_PARSE_ERROR = 1064;
/** Using the clause needs CREATE USER or APPLICATION_PASSWORD_ADMIN *even on your own account*,
 *  which a self-service app user typically lacks — see the executor's doc comment. */
const ER_SPECIFIC_ACCESS_DENIED = 1227;

/**
 * Can this server/account not do dual passwords at all? Both codes mean "retry without the
 * clause"; anything else is a real failure worth surfacing.
 *
 * Falling back is safe regardless of how precise this predicate is, because the plain
 * `ALTER USER` that follows is the actual arbiter — if the account genuinely lacks permission
 * to change its own password, that statement fails too and the caller sees the real error.
 */
function isDualPasswordUnsupported(e: unknown): boolean {
  const errno = (e as { errno?: number } | null)?.errno;
  return errno === ER_PARSE_ERROR || errno === ER_SPECIFIC_ACCESS_DENIED;
}

function parseMysqlUrl(value: string, key: string, label: string): URL {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw BadRequest(
      `${label} for "${key}" isn't a valid URL — expected a mysql://user:password@host:port/db ` +
        `connection string.`
    );
  }
  if (url.protocol !== 'mysql:') {
    throw BadRequest(
      `${label} for "${key}" has scheme "${url.protocol}", expected mysql://.`
    );
  }
  return url;
}

/**
 * Real, self-contained MySQL password rotation: connects with the *current* secret value
 * (assumed to be a `mysql://user:pass@host:port/db` connection string), runs
 * `ALTER USER 'user'@'host' IDENTIFIED BY '...'` to set a new password, and returns an updated
 * connection string. Single-user (ALTER-only) rotation, no blue/green key pair — matching the
 * postgres provider's model. `adminConnString` is supported for rotating an account other than
 * the one being connected as (e.g. with a superuser).
 *
 * MySQL accounts are `'user'@'host'` pairs, not just a username — the host part defaults to
 * `%` (the common "app user connecting from anywhere" pattern) and can be overridden via
 * `--option host=<pattern>`.
 *
 * ## Dual passwords
 *
 * MySQL 8.0.14+ can hold two valid passwords for an account at once: `IDENTIFIED BY ... RETAIN
 * CURRENT PASSWORD` keeps the outgoing password working alongside the new one, and `DISCARD OLD
 * PASSWORD` drops it later. That is precisely the window a grace window needs in order to mean
 * anything (see types.ts), so this executor asks for it and reports `previousCredential:
 * 'retained'` when it lands.
 *
 * Two things commonly make that unavailable, and both fall back to a plain `ALTER USER` that
 * reports `'cutover'` rather than failing the rotation — the rotation still happens, and the
 * caller is told the truth about the grace window instead of being left to infer it:
 *
 * 1. Older MySQL and every MariaDB version reject the clause as a syntax error (1064).
 * 2. MySQL requires `CREATE USER` or `APPLICATION_PASSWORD_ADMIN` to use the clause *even on
 *    your own account* (1227). The self-service model this executor is built around — an app
 *    user rotating its own password with no admin credentials — does not have that by default.
 *    Zero-downtime MySQL rotation therefore needs either
 *      GRANT APPLICATION_PASSWORD_ADMIN ON *.* TO 'app'@'%';
 *    or an `adminConnString` belonging to an account that holds it.
 *
 * A connectivity or genuine permissions failure still surfaces as itself: the fallback statement
 * is the arbiter, so if the account cannot change its own password at all, that error is what
 * the caller sees.
 */
export const mysqlRotationExecutor: RotationExecutor = {
  name: 'mysql',

  async execute(
    input: RotationExecutionInput
  ): Promise<RotationExecutionResult> {
    const targetUrl = parseMysqlUrl(input.currentValue, input.key, 'Current value');

    const role = input.options.role ?? decodeURIComponent(targetUrl.username);
    if (!role)
      throw BadRequest(
        `Could not determine the user to rotate for "${input.key}"; pass --role explicitly.`
      );
    if (!ROLE_NAME_REGEX.test(role)) {
      throw BadRequest(
        `Refusing to rotate user "${role}": expected [A-Za-z_][A-Za-z0-9_]* (use --role to override).`
      );
    }

    const host = input.options.host ?? DEFAULT_ACCOUNT_HOST;
    if (!HOST_PATTERN_REGEX.test(host)) {
      throw BadRequest(
        `Refusing to rotate account "${role}"@"${host}": host pattern has unexpected characters ` +
          `(use --option host=<pattern> to override).`
      );
    }

    const connectionString =
      input.options.adminConnString ?? input.currentValue;
    const connectionUrl = input.options.adminConnString
      ? parseMysqlUrl(input.options.adminConnString, input.key, 'Admin connection string')
      : targetUrl;
    await assertRotationHostAllowed(connectionUrl.hostname);
    const newPassword = input.options.newPassword ?? generatePassword();

    const connection = await mysql.createConnection({
      uri: connectionString,
      connectTimeout: rotationConnectionTimeoutMillis(),
    });
    const account = `${mysqlLiteral(role)}@${mysqlLiteral(host)}`;
    const setPassword = `ALTER USER ${account} IDENTIFIED BY ${mysqlLiteral(newPassword)}`;
    let previousCredential: PreviousCredentialState = 'retained';
    try {
      try {
        await connection.query(`${setPassword} RETAIN CURRENT PASSWORD`);
      } catch (e) {
        if (!isDualPasswordUnsupported(e)) throw e;
        await connection.query(setPassword);
        previousCredential = 'cutover';
      }
    } catch {
      throw BadRequest(
        `MySQL rotation failed while connecting to or updating the target account. ` +
          `Check the connection string, user, host pattern, and permissions.`
      );
    } finally {
      await connection.end().catch(() => undefined);
    }

    const newUrl = new URL(targetUrl.toString());
    newUrl.password = newPassword;

    const where = `${targetUrl.hostname}:${targetUrl.port || '3306'}/${targetUrl.pathname.replace(/^\//, '')}`;
    return {
      newValue: newUrl.toString(),
      summary:
        previousCredential === 'retained'
          ? `Rotated MySQL account "${role}"@"${host}"'s password (ALTER USER ... RETAIN CURRENT ` +
            `PASSWORD) on ${where} — the old password stays valid until it is retired.`
          : `Rotated MySQL account "${role}"@"${host}"'s password (ALTER USER) on ${where} — this ` +
            `server has no RETAIN CURRENT PASSWORD support, so the old password stopped working ` +
            `immediately.`,
      previousCredential,
    };
  },

  async retire(
    input: RotationRetirementInput
  ): Promise<RotationRetirementResult> {
    // Authenticate with the post-rotation value: the retained old password would also work
    // right now, but using it to authorize its own removal is the one call that should not
    // depend on it.
    const targetUrl = parseMysqlUrl(input.currentValue, input.key, 'Current value');

    const role = input.options.role ?? decodeURIComponent(targetUrl.username);
    if (!role || !ROLE_NAME_REGEX.test(role)) {
      throw BadRequest(
        `Refusing to retire the previous password for "${role || input.key}": expected ` +
          `[A-Za-z_][A-Za-z0-9_]* (use --role to override).`
      );
    }
    const host = input.options.host ?? DEFAULT_ACCOUNT_HOST;
    if (!HOST_PATTERN_REGEX.test(host)) {
      throw BadRequest(
        `Refusing to retire account "${role}"@"${host}": host pattern has unexpected characters ` +
          `(use --option host=<pattern> to override).`
      );
    }

    const connectionString = input.options.adminConnString ?? input.currentValue;
    const connectionUrl = input.options.adminConnString
      ? parseMysqlUrl(input.options.adminConnString, input.key, 'Admin connection string')
      : targetUrl;
    await assertRotationHostAllowed(connectionUrl.hostname);

    const connection = await mysql.createConnection({
      uri: connectionString,
      connectTimeout: rotationConnectionTimeoutMillis(),
    });
    try {
      await connection.query(
        `ALTER USER ${mysqlLiteral(role)}@${mysqlLiteral(host)} DISCARD OLD PASSWORD`
      );
    } catch {
      throw BadRequest(
        `MySQL retirement failed while discarding the old password for "${role}"@"${host}". ` +
          `Check the connection string, user, host pattern, and permissions.`
      );
    } finally {
      await connection.end().catch(() => undefined);
    }

    return {
      summary: `Discarded the previous password for MySQL account "${role}"@"${host}" (DISCARD OLD PASSWORD).`,
    };
  },
};
