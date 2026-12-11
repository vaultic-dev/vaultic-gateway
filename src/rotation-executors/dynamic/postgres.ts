import { Client } from 'pg';
import { BadRequest, HttpError } from '../lib/errors.js';
import {
  ROLE_NAME_REGEX,
  assertRotationHostAllowed,
  generatePassword,
  rotationConnectionTimeoutMillis,
} from '../rotation/shared.js';
import {
  leaseExternalName,
  type DynamicSecretBaseInput,
  type DynamicSecretCreateInput,
  type DynamicSecretCreateResult,
  type DynamicSecretProvider,
  type DynamicSecretRenewInput,
  type DynamicSecretRevokeInput,
  type DynamicSecretSummary,
} from './types.js';

type SslMode = 'disable' | 'require' | 'verify-full';
const SSL_MODES: readonly SslMode[] = ['disable', 'require', 'verify-full'];

export type PostgresDynamicSettings = {
  host: string;
  port: number;
  database: string;
  sslmode: SslMode;
  /** existing group roles each leased role is made a member of — the only grant shape allowed */
  grants: { role: string }[];
};

/** Double-quoted identifier — only ever called with a name that passed ROLE_NAME_REGEX
 *  (which excludes `"`), so it cannot break out of the quotes. */
function ident(name: string): string {
  return `"${name}"`;
}

/** Standard SQL string-literal escaping — CREATE/ALTER ROLE take literals, not bind params. */
function sqlLiteral(value: string): string {
  return `'${value.replace(/'/g, "''")}'`;
}

function assertIdentifier(name: string, label: string): void {
  if (!ROLE_NAME_REGEX.test(name)) {
    throw BadRequest(`${label} "${name}" is not allowed: expected [A-Za-z_][A-Za-z0-9_]*.`);
  }
}

function settingsOf(input: DynamicSecretBaseInput): PostgresDynamicSettings {
  return input.settings as unknown as PostgresDynamicSettings;
}

function sslOption(mode: SslMode): false | { rejectUnauthorized: boolean } {
  if (mode === 'disable') return false;
  return { rejectUnauthorized: mode === 'verify-full' };
}

async function connect(input: DynamicSecretBaseInput): Promise<Client> {
  const s = settingsOf(input);
  await assertRotationHostAllowed(s.host);
  const client = new Client({
    host: s.host,
    port: s.port,
    database: s.database,
    user: input.rootCredential.username,
    password: input.rootCredential.password,
    ssl: sslOption(s.sslmode),
    connectionTimeoutMillis: rotationConnectionTimeoutMillis(),
  });
  try {
    await client.connect();
  } catch (e) {
    await client.end().catch(() => undefined);
    throw BadRequest(
      `Could not connect to PostgreSQL at ${s.host}:${s.port}/${s.database} for "${input.key}": ` +
        `${pgMessage(e)}`
    );
  }
  return client;
}

function pgMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function pgCode(e: unknown): string | undefined {
  return (e as { code?: string } | null)?.code;
}

async function roleExists(client: Client, role: string): Promise<boolean> {
  const res = await client.query('SELECT 1 FROM pg_roles WHERE rolname = $1', [role]);
  return (res.rowCount ?? 0) > 0;
}

/** CREATE ROLE + group memberships, inside the caller's transaction. */
async function createRole(
  client: Client,
  s: PostgresDynamicSettings,
  role: string,
  password: string,
  validUntil: string
): Promise<void> {
  await client.query(
    `CREATE ROLE ${ident(role)} LOGIN PASSWORD ${sqlLiteral(password)} VALID UNTIL ${sqlLiteral(validUntil)}`
  );
  for (const grant of s.grants) {
    await client.query(`GRANT ${ident(grant.role)} TO ${ident(role)}`);
  }
}

const CREATEROLE_HINT =
  'The root role needs CREATEROLE (and, on PostgreSQL 16+, ADMIN OPTION on each granted group ' +
  'role) or superuser.';

/**
 * Per-lease PostgreSQL roles: `CREATE ROLE ... LOGIN PASSWORD ... VALID UNTIL <expiresAt>` plus
 * membership in admin-chosen group roles. `VALID UNTIL` is the database-side backstop — if
 * Vaultic's expiry sweep is down, the password still stops working at the lease's expiry.
 *
 * Revocation disables login, terminates the role's sessions and drops it. If the role owns
 * objects (it created a table through a group's CREATE privilege) `DROP ROLE` fails, so those
 * objects are reassigned to the root role first — never dropped — and the role is dropped after.
 */
export const postgresDynamicProvider: DynamicSecretProvider = {
  name: 'postgres',
  minTtlSeconds: 60,
  maxTtlSeconds: 31 * 24 * 3600,

  validateSettings(raw: unknown): PostgresDynamicSettings {
    const r = (raw ?? {}) as Record<string, unknown>;
    if (typeof r.host !== 'string' || !r.host.trim()) throw BadRequest('settings.host is required.');
    if (typeof r.database !== 'string' || !r.database.trim()) {
      throw BadRequest('settings.database is required.');
    }
    const port = r.port === undefined ? 5432 : Number(r.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw BadRequest('settings.port must be an integer between 1 and 65535.');
    }
    const sslmode = (r.sslmode ?? 'require') as SslMode;
    if (!SSL_MODES.includes(sslmode)) {
      throw BadRequest(`settings.sslmode must be one of ${SSL_MODES.join(', ')}.`);
    }
    if (!Array.isArray(r.grants) || r.grants.length === 0) {
      throw BadRequest('settings.grants must list at least one group role, e.g. [{ "role": "app_readonly" }].');
    }
    const grants = r.grants.map((g, i) => {
      const role = (g as { role?: unknown } | null)?.role;
      if (typeof role !== 'string') throw BadRequest(`settings.grants[${i}].role must be a string.`);
      assertIdentifier(role, `settings.grants[${i}].role`);
      return { role };
    });
    return { host: r.host.trim(), port, database: r.database.trim(), sslmode, grants };
  },

  validateRootCredential(raw: unknown) {
    const r = (raw ?? {}) as Record<string, unknown>;
    if (typeof r.username !== 'string' || !r.username || typeof r.password !== 'string' || !r.password) {
      throw BadRequest('Root credential must be { "username": "...", "password": "..." }.');
    }
    return { username: r.username, password: r.password };
  },

  /** Dry run: creates a throwaway role with the configured grants inside a rolled-back
   *  transaction — proves connectivity, CREATEROLE and every GRANT in one go. */
  async validateRoot(input: DynamicSecretBaseInput): Promise<DynamicSecretSummary> {
    const s = settingsOf(input);
    const client = await connect(input);
    try {
      await client.query('BEGIN');
      const probe = leaseExternalName('probe', generatePassword(8).replace(/[^a-z0-9]/gi, 'x'));
      await createRole(client, s, probe, generatePassword(), new Date(Date.now() + 60_000).toISOString());
    } catch (e) {
      throw BadRequest(`PostgreSQL test for "${input.key}" failed: ${pgMessage(e)}. ${CREATEROLE_HINT}`);
    } finally {
      await client.query('ROLLBACK').catch(() => undefined);
      await client.end().catch(() => undefined);
    }
    return { summary: `Connected to ${s.host}:${s.port}/${s.database}; role creation and grants verified` };
  },

  async create(input: DynamicSecretCreateInput): Promise<DynamicSecretCreateResult> {
    const s = settingsOf(input);
    const role = leaseExternalName(input.key, input.leaseId);
    const password = generatePassword();
    const client = await connect(input);
    try {
      await client.query('BEGIN');
      await createRole(client, s, role, password, input.expiresAt);
      await client.query('COMMIT');
    } catch (e) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw BadRequest(`Creating PostgreSQL role for "${input.key}" failed: ${pgMessage(e)}. ${CREATEROLE_HINT}`);
    } finally {
      await client.end().catch(() => undefined);
    }

    const url = new URL('postgresql://placeholder');
    url.hostname = s.host;
    url.port = String(s.port);
    url.pathname = `/${encodeURIComponent(s.database)}`;
    url.username = role;
    url.password = password;
    url.searchParams.set('sslmode', s.sslmode);

    return {
      externalId: role,
      value: {
        username: role,
        password,
        host: s.host,
        port: String(s.port),
        database: s.database,
        connectionString: url.toString(),
      },
    };
  },

  async renew(input: DynamicSecretRenewInput): Promise<DynamicSecretSummary> {
    assertIdentifier(input.externalId, 'Lease role');
    const client = await connect(input);
    try {
      if (!(await roleExists(client, input.externalId))) {
        throw BadRequest(`PostgreSQL role "${input.externalId}" no longer exists; it cannot be renewed.`);
      }
      await client.query(`ALTER ROLE ${ident(input.externalId)} VALID UNTIL ${sqlLiteral(input.newExpiresAt)}`);
    } catch (e) {
      if (e instanceof HttpError) throw e;
      throw BadRequest(`Renewing PostgreSQL role "${input.externalId}" failed: ${pgMessage(e)}`);
    } finally {
      await client.end().catch(() => undefined);
    }
    return { summary: `Extended "${input.externalId}" VALID UNTIL ${input.newExpiresAt}` };
  },

  async revoke(input: DynamicSecretRevokeInput): Promise<DynamicSecretSummary> {
    const role = input.externalId;
    assertIdentifier(role, 'Lease role');
    const client = await connect(input);
    try {
      if (!(await roleExists(client, role))) {
        return { summary: `PostgreSQL role "${role}" was already gone` };
      }
      // Stop new logins first, then kick existing sessions, so nothing reconnects in between.
      await client.query(`ALTER ROLE ${ident(role)} NOLOGIN`);
      // pg_terminate_backend and REASSIGN/DROP OWNED all need the privileges of the lease role.
      // A non-superuser root on PostgreSQL 16+ only holds ADMIN OPTION on roles it created, so
      // it takes membership first (a no-op error for superusers/older versions is ignored). The
      // membership disappears with the role.
      await client.query(`GRANT ${ident(role)} TO CURRENT_USER`).catch(() => undefined);
      await client.query(
        'SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = $1 AND pid <> pg_backend_pid()',
        [role]
      );
      try {
        await client.query(`DROP ROLE ${ident(role)}`);
      } catch (e) {
        // 2BP01 dependent_objects_still_exist: the role owns objects or holds direct grants.
        if (pgCode(e) !== '2BP01') throw e;
        await client.query('BEGIN');
        await client.query(`REASSIGN OWNED BY ${ident(role)} TO CURRENT_USER`);
        await client.query(`DROP OWNED BY ${ident(role)}`);
        await client.query(`DROP ROLE ${ident(role)}`);
        await client.query('COMMIT');
      }
    } catch (e) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw BadRequest(`Revoking PostgreSQL role "${role}" failed: ${pgMessage(e)}`);
    } finally {
      await client.end().catch(() => undefined);
    }
    return { summary: `Dropped PostgreSQL role "${role}"` };
  },
};
