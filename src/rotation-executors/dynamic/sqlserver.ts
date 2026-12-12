import sql from 'mssql';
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

export type SqlServerDynamicSettings = {
  host: string;
  port: number;
  database: string;
  encrypt: boolean;
  trustServerCertificate: boolean;
  /** existing database roles each leased user joins, e.g. db_datareader */
  roles: string[];
};

function settingsOf(input: DynamicSecretBaseInput): SqlServerDynamicSettings {
  return input.settings as unknown as SqlServerDynamicSettings;
}

/** T-SQL Unicode string literal. */
function literal(value: string): string {
  return `N'${value.replace(/'/g, "''")}'`;
}

/** Bracketed identifier — only called with names that passed ROLE_NAME_REGEX. */
function ident(name: string): string {
  return `[${name}]`;
}

function msg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function assertName(name: string, label: string): void {
  if (!ROLE_NAME_REGEX.test(name)) throw BadRequest(`${label} "${name}" is not allowed.`);
}

async function withPool<T>(input: DynamicSecretBaseInput, fn: (pool: sql.ConnectionPool) => Promise<T>): Promise<T> {
  const s = settingsOf(input);
  await assertRotationHostAllowed(s.host);
  const pool = new sql.ConnectionPool({
    server: s.host,
    port: s.port,
    database: s.database,
    user: input.rootCredential.username,
    password: input.rootCredential.password,
    connectionTimeout: rotationConnectionTimeoutMillis(),
    options: { encrypt: s.encrypt, trustServerCertificate: s.trustServerCertificate },
  });
  try {
    await pool.connect();
  } catch (e) {
    await pool.close().catch(() => undefined);
    throw BadRequest(`Could not connect to SQL Server at ${s.host}:${s.port}/${s.database} for "${input.key}": ${msg(e)}`);
  }
  try {
    return await fn(pool);
  } finally {
    await pool.close().catch(() => undefined);
  }
}

async function createLogin(pool: sql.ConnectionPool, s: SqlServerDynamicSettings, name: string, password: string) {
  await pool.request().query(`CREATE LOGIN ${ident(name)} WITH PASSWORD = ${literal(password)}, CHECK_POLICY = OFF`);
  try {
    await pool.request().query(`CREATE USER ${ident(name)} FOR LOGIN ${ident(name)}`);
    for (const role of s.roles) {
      await pool.request().query(`ALTER ROLE ${ident(role)} ADD MEMBER ${ident(name)}`);
    }
  } catch (e) {
    await dropLogin(pool, name).catch(() => undefined);
    throw e;
  }
}

async function dropLogin(pool: sql.ConnectionPool, name: string): Promise<void> {
  // Disable first so nothing reconnects while the sessions are killed.
  await pool.request().query(
    `IF EXISTS (SELECT 1 FROM sys.server_principals WHERE name = ${literal(name)}) ALTER LOGIN ${ident(name)} DISABLE`
  );
  const sessions = await pool
    .request()
    .query(`SELECT session_id FROM sys.dm_exec_sessions WHERE login_name = ${literal(name)}`);
  for (const row of sessions.recordset as { session_id: number }[]) {
    if (Number.isInteger(row.session_id)) {
      await pool.request().query(`KILL ${row.session_id}`).catch(() => undefined);
    }
  }
  await pool.request().query(
    `IF EXISTS (SELECT 1 FROM sys.database_principals WHERE name = ${literal(name)}) DROP USER ${ident(name)}`
  );
  await pool.request().query(
    `IF EXISTS (SELECT 1 FROM sys.server_principals WHERE name = ${literal(name)}) DROP LOGIN ${ident(name)}`
  );
}

async function loginExists(pool: sql.ConnectionPool, name: string): Promise<boolean> {
  const res = await pool.request().query(`SELECT 1 AS x FROM sys.server_principals WHERE name = ${literal(name)}`);
  return res.recordset.length > 0;
}

const PERMISSION_HINT = 'The root login needs ALTER ANY LOGIN and, in the database, ALTER ANY USER and ALTER ANY ROLE.';

/**
 * Per-lease SQL Server logins: `CREATE LOGIN` + `CREATE USER` in the target database + membership
 * in admin-chosen database roles. SQL Server logins have no expiry, so Vaultic's sweep is the
 * enforcement; revoke disables the login, kills its sessions and drops the user and login.
 */
export const sqlServerDynamicProvider: DynamicSecretProvider = {
  name: 'sqlserver',
  minTtlSeconds: 60,
  maxTtlSeconds: 31 * 24 * 3600,

  validateSettings(raw: unknown): SqlServerDynamicSettings {
    const r = (raw ?? {}) as Record<string, unknown>;
    if (typeof r.host !== 'string' || !r.host.trim()) throw BadRequest('settings.host is required.');
    if (typeof r.database !== 'string' || !r.database.trim()) throw BadRequest('settings.database is required.');
    const port = r.port === undefined ? 1433 : Number(r.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw BadRequest('settings.port must be an integer between 1 and 65535.');
    }
    for (const k of ['encrypt', 'trustServerCertificate'] as const) {
      if (r[k] !== undefined && typeof r[k] !== 'boolean') throw BadRequest(`settings.${k} must be true or false.`);
    }
    if (!Array.isArray(r.roles) || r.roles.length === 0) {
      throw BadRequest('settings.roles must list at least one database role, e.g. ["db_datareader"].');
    }
    const roles = r.roles.map((role, i) => {
      if (typeof role !== 'string') throw BadRequest(`settings.roles[${i}] must be a string.`);
      assertName(role, `settings.roles[${i}]`);
      return role;
    });
    return {
      host: r.host.trim(),
      port,
      database: r.database.trim(),
      encrypt: r.encrypt !== false,
      trustServerCertificate: r.trustServerCertificate === true,
      roles,
    };
  },

  validateRootCredential(raw: unknown) {
    const r = (raw ?? {}) as Record<string, unknown>;
    if (typeof r.username !== 'string' || !r.username || typeof r.password !== 'string' || !r.password) {
      throw BadRequest('Root credential must be { "username": "...", "password": "..." }.');
    }
    return { username: r.username, password: r.password };
  },

  /** Creates and drops a throwaway login — proves connectivity, ALTER ANY LOGIN and every role. */
  async validateRoot(input: DynamicSecretBaseInput): Promise<DynamicSecretSummary> {
    const s = settingsOf(input);
    const probe = leaseExternalName('probe', generatePassword(8).replace(/[^a-z0-9]/gi, 'x'));
    try {
      await withPool(input, async pool => {
        try {
          await createLogin(pool, s, probe, generatePassword());
        } finally {
          await dropLogin(pool, probe).catch(() => undefined);
        }
      });
    } catch (e) {
      if (e instanceof HttpError) throw e;
      throw BadRequest(`SQL Server test for "${input.key}" failed: ${msg(e)}. ${PERMISSION_HINT}`);
    }
    return { summary: `Connected to ${s.host}:${s.port}/${s.database}; login creation and roles verified` };
  },

  async create(input: DynamicSecretCreateInput): Promise<DynamicSecretCreateResult> {
    const s = settingsOf(input);
    const login = leaseExternalName(input.key, input.leaseId);
    const password = generatePassword();
    try {
      await withPool(input, pool => createLogin(pool, s, login, password));
    } catch (e) {
      if (e instanceof HttpError) throw e;
      throw BadRequest(`Creating SQL Server login for "${input.key}" failed: ${msg(e)}. ${PERMISSION_HINT}`);
    }
    const url = new URL('mssql://placeholder');
    url.hostname = s.host;
    url.port = String(s.port);
    url.pathname = `/${encodeURIComponent(s.database)}`;
    url.username = login;
    url.password = password;
    return {
      externalId: login,
      value: {
        username: login,
        password,
        host: s.host,
        port: String(s.port),
        database: s.database,
        connectionString: url.toString(),
      },
    };
  },

  async renew(input: DynamicSecretRenewInput): Promise<DynamicSecretSummary> {
    assertName(input.externalId, 'Lease login');
    try {
      await withPool(input, async pool => {
        if (!(await loginExists(pool, input.externalId))) {
          throw BadRequest(`SQL Server login "${input.externalId}" no longer exists; it cannot be renewed.`);
        }
      });
    } catch (e) {
      if (e instanceof HttpError) throw e;
      throw BadRequest(`Renewing SQL Server login "${input.externalId}" failed: ${msg(e)}`);
    }
    return { summary: `Extended "${input.externalId}" until ${input.newExpiresAt}` };
  },

  async revoke(input: DynamicSecretRevokeInput): Promise<DynamicSecretSummary> {
    assertName(input.externalId, 'Lease login');
    try {
      await withPool(input, pool => dropLogin(pool, input.externalId));
    } catch (e) {
      if (e instanceof HttpError) throw e;
      throw BadRequest(`Revoking SQL Server login "${input.externalId}" failed: ${msg(e)}`);
    }
    return { summary: `Dropped SQL Server login "${input.externalId}"` };
  },
};
