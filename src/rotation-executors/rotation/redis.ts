import { createClient } from 'redis';
import type {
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

const DEFAULT_ACL_USERNAME = 'default';

/** Runs one command on a short-lived connection. Shared by both rotation phases so retirement
 *  gets the same one-shot connect semantics and error handling as rotation. */
async function runRedisCommand(
  connectionString: string,
  args: string[],
  failureMessage: string
): Promise<void> {
  const client = createClient({
    url: connectionString,
    // This is a one-shot operation (like the pg/mysql2 executors' single-attempt connect) —
    // without this, node-redis's default reconnect strategy retries a failed initial connect
    // (e.g. a bad password) indefinitely instead of rejecting connect(), hanging the request.
    socket: { connectTimeout: rotationConnectionTimeoutMillis(), reconnectStrategy: false },
  });
  // The client emits 'error' on connection issues in addition to rejecting connect()/the
  // command promise — without a listener that crashes the process (Node's default behavior
  // for unhandled 'error' events), so this just routes it into the same try/catch below.
  client.on('error', () => undefined);
  try {
    await client.connect();
    await client.sendCommand(args);
  } catch {
    throw BadRequest(failureMessage);
  } finally {
    await client.quit().catch(() => undefined);
  }
}

function parseRedisUrl(value: string, key: string, label: string): URL {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw BadRequest(
      `${label} for "${key}" isn't a valid URL — expected a redis://[user:]password@host:port ` +
        `connection string (rediss:// for TLS).`
    );
  }
  if (url.protocol !== 'redis:' && url.protocol !== 'rediss:') {
    throw BadRequest(
      `${label} for "${key}" has scheme "${url.protocol}", expected redis:// or rediss://.`
    );
  }
  return url;
}

/**
 * Real, self-contained Redis ACL password rotation (Redis 6+): connects with the *current*
 * secret value (assumed to be a `redis://[user:]password@host:port` connection string), runs
 * `ACL SETUSER <user> >newpass` to add a new password to the user, and returns an updated
 * connection string. Single-user rotation — the account's other ACL rules, key/command
 * permissions, etc. are left untouched, and no separate new "green" user is created.
 *
 * A connection string with no explicit username (`redis://:password@host`, the pre-ACL /
 * legacy `requirepass` form) rotates Redis's built-in `default` user. `adminConnString` is
 * supported for rotating a user other than the one being connected as.
 *
 * ## Why not `resetpass`
 *
 * A Redis ACL user can carry any number of valid passwords: `>pass` adds one, `<pass` removes
 * one, and `resetpass` clears them all. This executor used to run `resetpass >newpass`, which
 * made every previously-issued password stop working the instant the command returned — the
 * hard cutover described in types.ts, and one that a grace window cannot compensate for.
 * Adding the new password without `resetpass` keeps the outgoing one valid until `retire()`
 * removes exactly it, which is what makes the grace window real.
 *
 * The tradeoff is that passwords now accumulate if rotations run without retirement in
 * between: each leaves one extra live password on the account. Redis imposes no limit that
 * would turn this into an error (contrast aws-iam's two-key cap, which fails loudly), so it
 * degrades silently into a widening set of valid credentials — which is exactly what retiring
 * on schedule prevents.
 */
export const redisRotationExecutor: RotationExecutor = {
  name: 'redis',

  async execute(
    input: RotationExecutionInput
  ): Promise<RotationExecutionResult> {
    const targetUrl = parseRedisUrl(input.currentValue, input.key, 'Current value');

    const username =
      input.options.role ?? (decodeURIComponent(targetUrl.username) || DEFAULT_ACL_USERNAME);
    if (!ROLE_NAME_REGEX.test(username)) {
      throw BadRequest(
        `Refusing to rotate ACL user "${username}": expected [A-Za-z_][A-Za-z0-9_]* (use --role to override).`
      );
    }

    const connectionString =
      input.options.adminConnString ?? input.currentValue;
    const connectionUrl = input.options.adminConnString
      ? parseRedisUrl(input.options.adminConnString, input.key, 'Admin connection string')
      : targetUrl;
    await assertRotationHostAllowed(connectionUrl.hostname);
    const newPassword = input.options.newPassword ?? generatePassword();

    await runRedisCommand(
      connectionString,
      ['ACL', 'SETUSER', username, `>${newPassword}`],
      `Redis rotation failed while connecting to or updating the target ACL user. ` +
        `Check the connection string, username, and permissions (requires ACL SETUSER on this user).`
    );

    const newUrl = new URL(targetUrl.toString());
    newUrl.password = newPassword;
    if (!newUrl.username) newUrl.username = username;

    return {
      newValue: newUrl.toString(),
      summary:
        `Rotated Redis ACL user "${username}"'s password (ACL SETUSER ... >newpass) on ` +
        `${targetUrl.hostname}:${targetUrl.port || '6379'} — the old password stays valid until ` +
        `it is retired.`,
      previousCredential: 'retained',
    };
  },

  async retire(
    input: RotationRetirementInput
  ): Promise<RotationRetirementResult> {
    // Authenticate with the post-rotation value: the retained old password would also work
    // right now, but using it to authorize its own removal is the one call that should not
    // depend on it.
    const targetUrl = parseRedisUrl(input.currentValue, input.key, 'Current value');
    const previousUrl = parseRedisUrl(input.previousValue, input.key, 'Previous value');
    const oldPassword = decodeURIComponent(previousUrl.password);
    if (!oldPassword) {
      throw BadRequest(
        `Previous value for "${input.key}" has no password to retire — expected a ` +
          `redis://[user:]password@host:port connection string.`
      );
    }

    const username =
      input.options.role ?? (decodeURIComponent(targetUrl.username) || DEFAULT_ACL_USERNAME);
    if (!ROLE_NAME_REGEX.test(username)) {
      throw BadRequest(
        `Refusing to retire a password for ACL user "${username}": expected ` +
          `[A-Za-z_][A-Za-z0-9_]* (use --role to override).`
      );
    }

    const connectionString = input.options.adminConnString ?? input.currentValue;
    const connectionUrl = input.options.adminConnString
      ? parseRedisUrl(input.options.adminConnString, input.key, 'Admin connection string')
      : targetUrl;
    await assertRotationHostAllowed(connectionUrl.hostname);

    // `<pass` removes exactly that password, leaving the account's other ACL rules and any
    // other live passwords alone — unlike `resetpass`, which would clear the new one too.
    await runRedisCommand(
      connectionString,
      ['ACL', 'SETUSER', username, `<${oldPassword}`],
      `Redis retirement failed while removing the previous password for ACL user "${username}". ` +
        `Check the connection string, username, and permissions (requires ACL SETUSER on this user).`
    );

    return {
      summary:
        `Removed the previous password from Redis ACL user "${username}" ` +
        `(ACL SETUSER ... <oldpass) on ${targetUrl.hostname}:${targetUrl.port || '6379'}.`,
    };
  },
};
