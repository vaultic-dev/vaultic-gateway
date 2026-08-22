import { Client } from 'pg';
import type {
  RotationExecutionInput,
  RotationExecutionResult,
  RotationExecutor,
  RotationRetirementInput,
  RotationRetirementResult,
} from './types.js';
import { BadRequest, HttpError } from '../lib/errors.js';
import {
  ROLE_NAME_REGEX,
  assertRotationHostAllowed,
  generatePassword,
  rotationConnectionTimeoutMillis,
} from './shared.js';

/** Standard SQL string-literal escaping (doubling embedded quotes) — same approach as
 *  `postgres.ts`, and safe for the same reason: `ALTER ROLE ... WITH PASSWORD` takes a string
 *  literal, not a bind parameter, in Postgres's grammar. */
function sqlLiteral(value: string): string {
  return `'${value.replace(/'/g, "''")}'`;
}

/** Double-quoted identifier. Only ever called with a name that has already passed
 *  `ROLE_NAME_REGEX` (which excludes `"` entirely), so this cannot break out of the quotes. */
function ident(role: string): string {
  return `"${role}"`;
}

/** Deliberately duplicated from `postgres.ts` rather than exported from it: the single-role
 *  provider is a finished, separately-owned implementation and this one should be able to evolve
 *  (or be deleted) without touching it. It is eighteen lines of URL validation. */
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

function assertRoleName(role: string, what: string, key: string): void {
  if (!role) {
    throw BadRequest(
      `Could not determine the ${what} for "${key}" — expected a ` +
        `postgres://user:password@host:port/db connection string, or pass --role explicitly.`
    );
  }
  if (!ROLE_NAME_REGEX.test(role)) {
    throw BadRequest(
      `Refusing to use "${role}" as the ${what} for "${key}": expected ` +
        `[A-Za-z_][A-Za-z0-9_]* (use --role / --option roleA=,roleB= to override).`
    );
  }
}

/** `app_a` <-> `app_b`, preserving the case of the suffix so `APP_A` pairs with `APP_B`. */
const ROLE_SUFFIX_REGEX = /^(.+)_([abAB])$/;
const COUNTERPART_SUFFIX: Record<string, string> = { a: 'b', b: 'a', A: 'B', B: 'A' };

/**
 * Which role is live, and which one this rotation moves to.
 *
 * There is no extra state anywhere: the live role is whatever the *current secret value*
 * authenticates as, which is the only thing that is definitionally in sync with what consumers
 * are actually using. Storing "it's A's turn" alongside the secret would be a second source of
 * truth that can drift from the value itself (a manual `secrets set`, a restore, a rotation
 * whose storage step failed after `execute()` succeeded), and drift here means rotating the role
 * consumers are currently connected as — the exact outage this provider exists to prevent.
 *
 * The pair is derived from the `_a`/`_b` suffix by default, and can be named explicitly with
 * `--option roleA=` / `--option roleB=` for installations whose two roles aren't named that way.
 */
function resolveRolePair(
  live: string,
  options: Record<string, string | undefined>,
  key: string
): { next: string } {
  const roleA = options.roleA;
  const roleB = options.roleB;
  if (roleA || roleB) {
    if (!roleA || !roleB) {
      throw BadRequest(
        `postgres-dual-role for "${key}" needs both --option roleA= and --option roleB= when ` +
          `either is given — naming only one leaves the other side of the pair undefined.`
      );
    }
    assertRoleName(roleA, 'roleA', key);
    assertRoleName(roleB, 'roleB', key);
    if (roleA === roleB) {
      throw BadRequest(
        `postgres-dual-role for "${key}" was given the same role twice (roleA and roleB are both ` +
          `"${roleA}") — alternating rotation needs two distinct roles.`
      );
    }
    if (live !== roleA && live !== roleB) {
      throw BadRequest(
        `The current value for "${key}" authenticates as "${live}", which is neither roleA ` +
          `("${roleA}") nor roleB ("${roleB}"). Vaultic derives which role is live from the ` +
          `current value, so it cannot tell which one to rotate to.`
      );
    }
    return { next: live === roleA ? roleB : roleA };
  }

  const match = ROLE_SUFFIX_REGEX.exec(live);
  if (!match) {
    throw BadRequest(
      `postgres-dual-role for "${key}" cannot tell which role to rotate to: the current value ` +
        `authenticates as "${live}", which doesn't end in "_a" or "_b". Either name the pair ` +
        `explicitly (--option roleA=<name> --option roleB=<name>) or use the ` +
        `<base>_a/<base>_b convention. If you want in-place single-role rotation instead, that ` +
        `is the "postgres" provider.`
    );
  }
  const [, base, suffix] = match;
  return { next: `${base}_${COUNTERPART_SUFFIX[suffix]}` };
}

function isTrue(value: string | undefined): boolean {
  return value === 'true' || value === '1' || value === 'yes';
}

/**
 * Everything that has to be identical between the two roles for alternating rotation to be
 * invisible to the application, as a set of comparable strings.
 *
 * Comparing *sets of privilege facts* rather than eyeballing "they look similar" is what makes a
 * mismatch loud: the symmetric difference is a precise, printable list of what one role has and
 * the other doesn't. Included:
 *
 * - `member:` — group-role memberships. The recommended setup puts every grant on a shared group
 *   role and makes both `app_a` and `app_b` members, in which case this row is the whole story.
 * - `owns:` — object ownership. An owner has implicit full privileges that never appear in an
 *   ACL, so a table owned by `app_a` is a parity break that a pure-ACL comparison would miss.
 * - `table:`/`schema:`/`database:`/`default:` — privileges granted *directly* to the role, for
 *   setups that don't use a group role.
 * - `attr:` — role attributes that change what a session can do (`SUPERUSER`, `BYPASSRLS`,
 *   `INHERIT`, connection limit, ...).
 *
 * `rolcanlogin` is deliberately **not** compared: the outgoing role is `NOLOGIN` for most of its
 * life by design (that is what `retire()` does), so requiring it to match would fail every
 * rotation after the first.
 */
const GRANT_FACTS_SQL = `
WITH r AS (SELECT oid FROM pg_roles WHERE rolname = $1)
SELECT 'member:' || g.rolname AS fact
  FROM pg_auth_members m
  JOIN r ON m.member = r.oid
  JOIN pg_roles g ON g.oid = m.roleid
UNION
SELECT 'owns:' || n.nspname || '.' || c.relname
  FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
  JOIN r ON c.relowner = r.oid
 WHERE c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')
   AND n.nspname NOT IN ('pg_catalog', 'information_schema')
UNION
SELECT 'table:' || n.nspname || '.' || c.relname || ':' || a.privilege_type
  FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
  CROSS JOIN LATERAL aclexplode(c.relacl) a
  JOIN r ON a.grantee = r.oid
 WHERE c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')
   AND n.nspname NOT IN ('pg_catalog', 'information_schema')
UNION
SELECT 'schema:' || n.nspname || ':' || a.privilege_type
  FROM pg_namespace n
  CROSS JOIN LATERAL aclexplode(n.nspacl) a
  JOIN r ON a.grantee = r.oid
UNION
SELECT 'database:' || d.datname || ':' || a.privilege_type
  FROM pg_database d
  CROSS JOIN LATERAL aclexplode(d.datacl) a
  JOIN r ON a.grantee = r.oid
UNION
SELECT 'default:' || COALESCE(n.nspname, '-') || ':' || da.defaclobjtype::text || ':' || a.privilege_type
  FROM pg_default_acl da
  LEFT JOIN pg_namespace n ON n.oid = da.defaclnamespace
  CROSS JOIN LATERAL aclexplode(da.defaclacl) a
  JOIN r ON a.grantee = r.oid
UNION
SELECT 'attr:' || v.fact
  FROM pg_roles ro
  JOIN r ON ro.oid = r.oid
  CROSS JOIN LATERAL (VALUES
    ('super=' || ro.rolsuper::text),
    ('inherit=' || ro.rolinherit::text),
    ('createrole=' || ro.rolcreaterole::text),
    ('createdb=' || ro.rolcreatedb::text),
    ('replication=' || ro.rolreplication::text),
    ('bypassrls=' || ro.rolbypassrls::text),
    ('connlimit=' || ro.rolconnlimit::text)
  ) AS v(fact)
`;

async function grantFacts(client: Client, role: string): Promise<Set<string>> {
  const res = await client.query<{ fact: string }>(GRANT_FACTS_SQL, [role]);
  return new Set(res.rows.map(row => row.fact));
}

async function roleExists(client: Client, role: string): Promise<boolean> {
  const res = await client.query('SELECT 1 FROM pg_roles WHERE rolname = $1', [role]);
  return res.rowCount === 1;
}

async function canLogin(client: Client, role: string): Promise<boolean> {
  const res = await client.query<{ rolcanlogin: boolean }>(
    'SELECT rolcanlogin FROM pg_roles WHERE rolname = $1',
    [role]
  );
  return res.rows[0]?.rolcanlogin === true;
}

async function memberships(client: Client, role: string): Promise<string[]> {
  const res = await client.query<{ rolname: string }>(
    `SELECT g.rolname
       FROM pg_auth_members m
       JOIN pg_roles member ON member.oid = m.member
       JOIN pg_roles g ON g.oid = m.roleid
      WHERE member.rolname = $1`,
    [role]
  );
  return res.rows.map(row => row.rolname);
}

/** A stable, truncated rendering of a parity mismatch, for the error message. */
function describeDifference(live: string, next: string, liveOnly: string[], nextOnly: string[]): string {
  const parts: string[] = [];
  if (liveOnly.length) parts.push(`only "${live}" has: ${liveOnly.slice(0, 8).join(', ')}`);
  if (nextOnly.length) parts.push(`only "${next}" has: ${nextOnly.slice(0, 8).join(', ')}`);
  const extra = Math.max(0, liveOnly.length - 8) + Math.max(0, nextOnly.length - 8);
  return parts.join('; ') + (extra > 0 ? ` (+${extra} more)` : '');
}

/** Best-effort revert of a role we just enabled, on a fresh connection (the rotation connection
 *  is already closed by the time verification runs). Failure here is swallowed deliberately:
 *  the caller is already throwing a more useful error, and this is a cleanup nicety. */
async function tryDisableLogin(connectionString: string, role: string): Promise<void> {
  const client = new Client({
    connectionString,
    connectionTimeoutMillis: rotationConnectionTimeoutMillis(),
  });
  try {
    await client.connect();
    await client.query(`ALTER ROLE ${ident(role)} WITH NOLOGIN`);
  } catch {
    /* nothing useful to do — see above */
  } finally {
    await client.end().catch(() => undefined);
  }
}

const CREATEROLE_HINT =
  `Both phases alter a role other than the one they connect as, which needs CREATEROLE (and, on ` +
  `PostgreSQL 16+, ADMIN OPTION on that role) or superuser — pass --admin-conn-string if the app ` +
  `role doesn't have it.`;

/**
 * Zero-downtime PostgreSQL rotation using **two alternating roles**.
 *
 * `postgres.ts` rotates one role in place with `ALTER ROLE ... WITH PASSWORD`. Postgres stores
 * exactly one password per role, so that is a hard cutover: the moment it commits, every consumer
 * still holding the old value is broken, and the secret's grace window is preserving a credential
 * the database already rejects (see types.ts). No clause, privilege, or setting changes that.
 *
 * The way out isn't a better statement, it's a different credential model. Two roles with
 * identical privileges — `app_a` and `app_b` — take turns being the live login:
 *
 *     value points at app_a  --execute-->  value points at app_b, app_a still logs in
 *                            --retire -->  app_a set NOLOGIN
 *                            --execute-->  value points at app_a again, app_b still logs in
 *
 * Consumers move *off* a role that stays a valid login for the whole grace window, which is
 * exactly the property `previousCredential: 'retained'` promises. The cost is a second role to
 * keep in sync, which is what the parity check below is for.
 *
 * ## Which role is live
 *
 * Derived from the current secret value's username, never stored — see `resolveRolePair`.
 *
 * ## Grants parity
 *
 * The two roles must be interchangeable, or rotation silently half-breaks the app: queries start
 * failing on whichever tables the incoming role wasn't granted, at whatever moment the last
 * consumer picks up the new value. That failure mode — delayed, partial, and detached from the
 * rotation that caused it — is why parity is verified up front and a mismatch aborts the
 * rotation with the specific差 listed, rather than being left for production to discover.
 *
 * Roles are expected to **pre-exist**; Vaultic does not manufacture privileges. The one
 * concession is `--option createMissingRole=true` for the very first rotation, where only one
 * role exists yet: it creates the counterpart `NOLOGIN` and mirrors the live role's group
 * memberships (`GRANT <group> TO <new>`). Memberships are the only thing that can be copied
 * *correctly* — a direct grant of `SELECT` on 40 tables cannot be replayed without guessing at
 * intent, and object ownership cannot be shared at all. So creation still runs the same parity
 * check afterwards and still fails if the live role holds anything that couldn't be mirrored,
 * inside a transaction that rolls the creation back. The fix in that case is the setup this
 * pattern wants anyway: put the grants on a group role and make both members of it.
 */
export const postgresDualRoleRotationExecutor: RotationExecutor = {
  name: 'postgres-dual-role',

  async execute(input: RotationExecutionInput): Promise<RotationExecutionResult> {
    const targetUrl = parsePostgresUrl(input.currentValue, input.key, 'Current value');

    const live = input.options.role ?? decodeURIComponent(targetUrl.username);
    assertRoleName(live, 'live role', input.key);
    const { next } = resolveRolePair(live, input.options, input.key);

    const connectionString = input.options.adminConnString ?? input.currentValue;
    const connectionUrl = input.options.adminConnString
      ? parsePostgresUrl(input.options.adminConnString, input.key, 'Admin connection string')
      : targetUrl;
    // Both hosts, not just the admin one: unlike the single-role provider this opens a *second*
    // connection (to targetUrl) to verify the new role authenticates, so targetUrl is an
    // outbound destination in its own right and gets the same SSRF gate.
    await assertRotationHostAllowed(connectionUrl.hostname);
    if (connectionUrl.hostname !== targetUrl.hostname) {
      await assertRotationHostAllowed(targetUrl.hostname);
    }
    const newPassword = input.options.newPassword ?? generatePassword();

    const client = new Client({
      connectionString,
      connectionTimeoutMillis: rotationConnectionTimeoutMillis(),
    });
    let created = false;
    let wasDisabled = false;
    try {
      await client.connect();
      // DDL is transactional in Postgres, so a parity failure after CREATE ROLE leaves no trace.
      await client.query('BEGIN');

      if (!(await roleExists(client, live))) {
        throw BadRequest(
          `PostgreSQL role "${live}" (the role the current value for "${input.key}" ` +
            `authenticates as) doesn't exist on this server.`
        );
      }

      if (await roleExists(client, next)) {
        wasDisabled = !(await canLogin(client, next));
      } else {
        if (!isTrue(input.options.createMissingRole)) {
          throw BadRequest(
            `PostgreSQL role "${next}" doesn't exist, so there is nothing to rotate onto. ` +
              `Alternating rotation needs both "${live}" and "${next}" to exist with identical ` +
              `privileges — create it with the same grants (ideally by making both members of a ` +
              `shared group role), or pass --option createMissingRole=true to have Vaultic ` +
              `create it and mirror "${live}"'s group memberships.`
          );
        }
        await client.query(`CREATE ROLE ${ident(next)} NOLOGIN`);
        for (const group of await memberships(client, live)) {
          assertRoleName(group, `group role granted to "${live}"`, input.key);
          await client.query(`GRANT ${ident(group)} TO ${ident(next)}`);
        }
        created = true;
        wasDisabled = true;
      }

      const [liveFacts, nextFacts] = await Promise.all([
        grantFacts(client, live),
        grantFacts(client, next),
      ]);
      const liveOnly = [...liveFacts].filter(f => !nextFacts.has(f)).sort();
      const nextOnly = [...nextFacts].filter(f => !liveFacts.has(f)).sort();
      if (liveOnly.length || nextOnly.length) {
        throw BadRequest(
          `Refusing to rotate "${input.key}" onto PostgreSQL role "${next}": its privileges ` +
            `differ from "${live}", so consumers would silently lose access after switching. ` +
            `${describeDifference(live, next, liveOnly, nextOnly)}. Give both roles identical ` +
            `privileges — the maintainable way is to grant everything to a shared group role and ` +
            `make both roles members of it.` +
            (created ? ` (The role Vaultic just created was rolled back.)` : '')
        );
      }

      await client.query(
        `ALTER ROLE ${ident(next)} WITH LOGIN PASSWORD ${sqlLiteral(newPassword)}`
      );
      await client.query('COMMIT');
    } catch (e) {
      await client.query('ROLLBACK').catch(() => undefined);
      if (e instanceof HttpError) throw e;
      throw BadRequest(
        `PostgreSQL dual-role rotation for "${input.key}" failed while connecting to the ` +
          `database or updating role "${next}". Check the connection string and permissions. ` +
          CREATEROLE_HINT
      );
    } finally {
      await client.end().catch(() => undefined);
    }

    const newUrl = new URL(targetUrl.toString());
    newUrl.username = next;
    newUrl.password = newPassword;

    // Verify before publishing: the new value is about to become what every consumer uses, and
    // an unusable one is worse than no rotation. Mirrors aws-iam's GetUser check.
    const verify = new Client({
      connectionString: newUrl.toString(),
      connectionTimeoutMillis: rotationConnectionTimeoutMillis(),
    });
    try {
      await verify.connect();
      await verify.query('SELECT 1');
    } catch {
      // Only revert if we were the ones who enabled it. If `next` could already log in before
      // this call, something else is relying on it (most likely an earlier rotation that was
      // never retired) and disabling it would break that consumer on our way out.
      if (wasDisabled) await tryDisableLogin(connectionString, next);
      throw BadRequest(
        `PostgreSQL dual-role rotation for "${input.key}" set a new password on role "${next}" ` +
          `but could not then authenticate as it against ` +
          `${targetUrl.hostname}:${targetUrl.port || '5432'}. The current value still ` +
          `authenticates as "${live}" and was not changed. Check pg_hba.conf allows "${next}" to ` +
          `connect the same way "${live}" does.`
      );
    } finally {
      await verify.end().catch(() => undefined);
    }

    const where = `${targetUrl.hostname}:${targetUrl.port || '5432'}/${targetUrl.pathname.replace(/^\//, '')}`;
    return {
      newValue: newUrl.toString(),
      summary:
        `Rotated PostgreSQL login from role "${live}" to "${next}" on ${where}` +
        (created ? ` (created "${next}" and mirrored "${live}"'s group memberships)` : '') +
        ` — "${live}" stays a valid login until it is retired.`,
      previousCredential: 'retained',
    };
  },

  async retire(input: RotationRetirementInput): Promise<RotationRetirementResult> {
    // Authenticate with the post-rotation value: the outgoing role can still log in right now,
    // but using it to authorize its own disabling is the one call that should not depend on it.
    const targetUrl = parsePostgresUrl(input.currentValue, input.key, 'Current value');
    const previousUrl = parsePostgresUrl(input.previousValue, input.key, 'Previous value');

    const live = input.options.role ?? decodeURIComponent(targetUrl.username);
    assertRoleName(live, 'live role', input.key);
    const outgoing = decodeURIComponent(previousUrl.username);
    assertRoleName(outgoing, 'outgoing role', input.key);

    if (outgoing === live) {
      throw BadRequest(
        `Refusing to retire PostgreSQL role "${outgoing}" for "${input.key}": the previous and ` +
          `current values authenticate as the same role, so disabling it would lock out the ` +
          `credential consumers are using right now. Was this rotated with the "postgres" ` +
          `provider (in-place, single role) rather than "postgres-dual-role"?`
      );
    }
    // The pair derivation is the same in both phases, so this catches a previous value that
    // belongs to some unrelated role before it becomes an outage.
    const { next } = resolveRolePair(live, input.options, input.key);
    if (next !== outgoing) {
      throw BadRequest(
        `Refusing to retire PostgreSQL role "${outgoing}" for "${input.key}": the counterpart of ` +
          `the live role "${live}" is "${next}", not "${outgoing}".`
      );
    }

    const connectionString = input.options.adminConnString ?? input.currentValue;
    const connectionUrl = input.options.adminConnString
      ? parsePostgresUrl(input.options.adminConnString, input.key, 'Admin connection string')
      : targetUrl;
    await assertRotationHostAllowed(connectionUrl.hostname);

    const client = new Client({
      connectionString,
      connectionTimeoutMillis: rotationConnectionTimeoutMillis(),
    });
    try {
      await client.connect();
      // NOLOGIN, not DROP ROLE: dropping fails outright if the role owns anything or holds any
      // grant, and this role is needed again next cycle. `PASSWORD NULL` alongside it means the
      // retired password's hash is gone too, so re-enabling login later can't silently
      // resurrect a credential that Vaultic has already stopped serving.
      await client.query(`ALTER ROLE ${ident(outgoing)} WITH NOLOGIN PASSWORD NULL`);
    } catch (e) {
      if (e instanceof HttpError) throw e;
      throw BadRequest(
        `PostgreSQL dual-role retirement for "${input.key}" failed while disabling role ` +
          `"${outgoing}". Check the connection string and permissions. ` + CREATEROLE_HINT
      );
    } finally {
      await client.end().catch(() => undefined);
    }

    return {
      summary:
        `Disabled login for PostgreSQL role "${outgoing}" (ALTER ROLE ... NOLOGIN, password ` +
        `cleared) on ${targetUrl.hostname}:${targetUrl.port || '5432'} — "${live}" is now the ` +
        `only role of the pair that can connect. Sessions already open as "${outgoing}" are not ` +
        `terminated.`,
    };
  },
};
