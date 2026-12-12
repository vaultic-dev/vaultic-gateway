import mysql from 'mysql2/promise';
import { BadRequest, HttpError } from '../lib/errors.js';
import {
  ROLE_NAME_REGEX,
  assertRotationHostAllowed,
  generatePassword,
  rotationConnectionTimeoutMillis,
} from '../rotation/shared.js';
import type {
  DynamicSecretBaseInput,
  DynamicSecretCreateInput,
  DynamicSecretCreateResult,
  DynamicSecretProvider,
  DynamicSecretRenewInput,
  DynamicSecretRevokeInput,
  DynamicSecretSummary,
} from './types.js';

type SslMode = 'disable' | 'require' | 'verify-full';
const SSL_MODES: readonly SslMode[] = ['disable', 'require', 'verify-full'];
const HOST_PATTERN_REGEX = /^[A-Za-z0-9_.:%-]+$/;
/** Only privileges that make sense on a `db`.* scope — no GRANT OPTION, FILE, SUPER, ... */
const ALLOWED_PRIVILEGES = new Set([
  'SELECT', 'INSERT', 'UPDATE', 'DELETE', 'CREATE', 'ALTER', 'DROP', 'INDEX',
  'REFERENCES', 'EXECUTE', 'SHOW VIEW', 'CREATE VIEW', 'TRIGGER', 'EVENT',
  'LOCK TABLES', 'CREATE TEMPORARY TABLES', 'CREATE ROUTINE', 'ALTER ROUTINE',
]);
/** MySQL 8 user names are capped at 32 chars (5.7: 16 — not supported). */
const MAX_USER_LEN = 32;

export type MysqlDynamicSettings = {
  host: string;
  port: number;
  database: string;
  sslmode: SslMode;
  /** host part of the leased account, `'user'@'<accountHost>'` */
  accountHost: string;
  privileges: string[];
};

function settingsOf(input: DynamicSecretBaseInput): MysqlDynamicSettings {
  return input.settings as unknown as MysqlDynamicSettings;
}

function literal(value: string): string {
  return `'${value.replace(/'/g, "''")}'`;
}

/** Backtick-quoted identifier — database names are validated to exclude backticks first. */
function ident(name: string): string {
  return `\`${name}\``;
}

function msg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function userName(key: string, leaseId: string): string {
  const leaseShort = leaseId.toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 10);
  const maxSlug = MAX_USER_LEN - 'v__'.length - leaseShort.length;
  const slug =
    key.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '').slice(0, maxSlug) || 'secret';
  return `v_${slug}_${leaseShort}`;
}

function assertUser(name: string): void {
  if (!ROLE_NAME_REGEX.test(name) || name.length > MAX_USER_LEN) {
    throw BadRequest(`Lease user "${name}" is not allowed.`);
  }
}

async function connect(input: DynamicSecretBaseInput): Promise<mysql.Connection> {
  const s = settingsOf(input);
  await assertRotationHostAllowed(s.host);
  try {
    return await mysql.createConnection({
      host: s.host,
      port: s.port,
      database: s.database,
      user: input.rootCredential.username,
      password: input.rootCredential.password,
      ssl:
        s.sslmode === 'disable' ? undefined : { rejectUnauthorized: s.sslmode === 'verify-full' },
      connectTimeout: rotationConnectionTimeoutMillis(),
    });
  } catch (e) {
    throw BadRequest(
      `Could not connect to MySQL at ${s.host}:${s.port}/${s.database} for "${input.key}": ${msg(e)}`
    );
  }
}

async function createUser(
  conn: mysql.Connection,
  s: MysqlDynamicSettings,
  user: string,
  password: string
): Promise<void> {
  const account = `${literal(user)}@${literal(s.accountHost)}`;
  await conn.query(`CREATE USER ${account} IDENTIFIED BY ${literal(password)}`);
  try {
    await conn.query(`GRANT ${s.privileges.join(', ')} ON ${ident(s.database)}.* TO ${account}`);
  } catch (e) {
    await conn.query(`DROP USER IF EXISTS ${account}`).catch(() => undefined);
    throw e;
  }
}

async function dropUser(conn: mysql.Connection, s: MysqlDynamicSettings, user: string): Promise<void> {
  // DROP USER does not end open sessions in MySQL, so kill them first.
  try {
    const [rows] = await conn.query('SELECT id FROM information_schema.processlist WHERE user = ?', [user]);
    for (const row of rows as { id?: number; ID?: number }[]) {
      const id = Number(row.id ?? row.ID);
      if (Number.isInteger(id)) await conn.query(`KILL CONNECTION ${id}`).catch(() => undefined);
    }
  } catch {
    // PROCESS privilege missing: still drop the account; existing sessions end at disconnect.
  }
  await conn.query(`DROP USER IF EXISTS ${literal(user)}@${literal(s.accountHost)}`);
}

async function userExists(conn: mysql.Connection, s: MysqlDynamicSettings, user: string): Promise<boolean> {
  const [rows] = await conn.query('SELECT 1 FROM mysql.user WHERE User = ? AND Host = ?', [user, s.accountHost]);
  return (rows as unknown[]).length > 0;
}

const PRIVILEGE_HINT = 'The root account needs CREATE USER and the privileges it grants (WITH GRANT OPTION).';

/**
 * Per-lease MySQL accounts: `CREATE USER 'v_...'@'<host>'` plus `GRANT <privileges> ON db.*`.
 * MySQL has no per-account expiry, so Vaultic's expiry sweep is the only enforcement; revoke
 * kills the account's open sessions and drops it.
 */
export const mysqlDynamicProvider: DynamicSecretProvider = {
  name: 'mysql',
  minTtlSeconds: 60,
  maxTtlSeconds: 31 * 24 * 3600,

  validateSettings(raw: unknown): MysqlDynamicSettings {
    const r = (raw ?? {}) as Record<string, unknown>;
    if (typeof r.host !== 'string' || !r.host.trim()) throw BadRequest('settings.host is required.');
    if (typeof r.database !== 'string' || !ROLE_NAME_REGEX.test(r.database.trim())) {
      throw BadRequest('settings.database is required: expected [A-Za-z_][A-Za-z0-9_]*.');
    }
    const port = r.port === undefined ? 3306 : Number(r.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw BadRequest('settings.port must be an integer between 1 and 65535.');
    }
    const sslmode = (r.sslmode ?? 'require') as SslMode;
    if (!SSL_MODES.includes(sslmode)) throw BadRequest(`settings.sslmode must be one of ${SSL_MODES.join(', ')}.`);
    const accountHost = r.accountHost === undefined ? '%' : r.accountHost;
    if (typeof accountHost !== 'string' || !HOST_PATTERN_REGEX.test(accountHost)) {
      throw BadRequest('settings.accountHost has unexpected characters, e.g. "%" or "10.0.%".');
    }
    if (!Array.isArray(r.privileges) || r.privileges.length === 0) {
      throw BadRequest('settings.privileges must list at least one privilege, e.g. ["SELECT"].');
    }
    const privileges = r.privileges.map((p, i) => {
      const name = typeof p === 'string' ? p.trim().toUpperCase().replace(/\s+/g, ' ') : '';
      if (!ALLOWED_PRIVILEGES.has(name)) {
        throw BadRequest(`settings.privileges[${i}] "${String(p)}" is not an allowed privilege.`);
      }
      return name;
    });
    return {
      host: r.host.trim(),
      port,
      database: r.database.trim(),
      sslmode,
      accountHost,
      privileges: [...new Set(privileges)],
    };
  },

  validateRootCredential(raw: unknown) {
    const r = (raw ?? {}) as Record<string, unknown>;
    if (typeof r.username !== 'string' || !r.username || typeof r.password !== 'string' || !r.password) {
      throw BadRequest('Root credential must be { "username": "...", "password": "..." }.');
    }
    return { username: r.username, password: r.password };
  },

  /** Creates and drops a throwaway account — proves connectivity, CREATE USER and every GRANT. */
  async validateRoot(input: DynamicSecretBaseInput): Promise<DynamicSecretSummary> {
    const s = settingsOf(input);
    const conn = await connect(input);
    const probe = userName('probe', generatePassword(8).replace(/[^a-z0-9]/gi, 'x'));
    try {
      await createUser(conn, s, probe, generatePassword());
    } catch (e) {
      throw BadRequest(`MySQL test for "${input.key}" failed: ${msg(e)}. ${PRIVILEGE_HINT}`);
    } finally {
      await dropUser(conn, s, probe).catch(() => undefined);
      await conn.end().catch(() => undefined);
    }
    return { summary: `Connected to ${s.host}:${s.port}/${s.database}; account creation and grants verified` };
  },

  async create(input: DynamicSecretCreateInput): Promise<DynamicSecretCreateResult> {
    const s = settingsOf(input);
    const user = userName(input.key, input.leaseId);
    const password = generatePassword();
    const conn = await connect(input);
    try {
      await createUser(conn, s, user, password);
    } catch (e) {
      throw BadRequest(`Creating MySQL account for "${input.key}" failed: ${msg(e)}. ${PRIVILEGE_HINT}`);
    } finally {
      await conn.end().catch(() => undefined);
    }
    const url = new URL('mysql://placeholder');
    url.hostname = s.host;
    url.port = String(s.port);
    url.pathname = `/${encodeURIComponent(s.database)}`;
    url.username = user;
    url.password = password;
    return {
      externalId: user,
      value: {
        username: user,
        password,
        host: s.host,
        port: String(s.port),
        database: s.database,
        connectionString: url.toString(),
      },
    };
  },

  /** MySQL accounts don't expire on their own, so extending a lease only needs the account
   *  to still exist; Vaultic's own expiry is what moves. */
  async renew(input: DynamicSecretRenewInput): Promise<DynamicSecretSummary> {
    assertUser(input.externalId);
    const conn = await connect(input);
    try {
      if (!(await userExists(conn, settingsOf(input), input.externalId))) {
        throw BadRequest(`MySQL account "${input.externalId}" no longer exists; it cannot be renewed.`);
      }
    } catch (e) {
      if (e instanceof HttpError) throw e;
      throw BadRequest(`Renewing MySQL account "${input.externalId}" failed: ${msg(e)}`);
    } finally {
      await conn.end().catch(() => undefined);
    }
    return { summary: `Extended "${input.externalId}" until ${input.newExpiresAt}` };
  },

  async revoke(input: DynamicSecretRevokeInput): Promise<DynamicSecretSummary> {
    assertUser(input.externalId);
    const conn = await connect(input);
    try {
      await dropUser(conn, settingsOf(input), input.externalId);
    } catch (e) {
      throw BadRequest(`Revoking MySQL account "${input.externalId}" failed: ${msg(e)}`);
    } finally {
      await conn.end().catch(() => undefined);
    }
    return { summary: `Dropped MySQL account "${input.externalId}"` };
  },
};
