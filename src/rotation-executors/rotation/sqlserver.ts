import sql from 'mssql';
import type { RotationExecutionInput, RotationExecutionResult, RotationExecutor } from './types.js';
import { BadRequest } from '../lib/errors.js';
import {
  ROLE_NAME_REGEX,
  assertRotationHostAllowed,
  generatePassword,
  rotationConnectionTimeoutMillis,
} from './shared.js';

const DEFAULT_PORT = 1433;

/** Same escaping strategy as postgres's `sqlLiteral` — doubling embedded quotes. Safe here
 *  because `ALTER LOGIN ... WITH PASSWORD = N'...'` takes a string literal, not a bind
 *  parameter, in T-SQL's grammar. `N` prefixes the literal as Unicode (nvarchar), matching how
 *  SQL Server stores login passwords internally. */
function sqlServerLiteral(value: string): string {
  return `N'${value.replace(/'/g, "''")}'`;
}

function parseSqlServerUrl(value: string, key: string, label: string): URL {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw BadRequest(
      `${label} for "${key}" isn't a valid URL — expected a mssql://user:password@host:port/database connection string.`
    );
  }
  if (url.protocol !== 'mssql:') {
    throw BadRequest(`${label} for "${key}" has scheme "${url.protocol}", expected mssql://.`);
  }
  return url;
}

function poolConfig(url: URL, options: Record<string, string | undefined>): sql.config {
  return {
    server: url.hostname,
    port: url.port ? Number(url.port) : DEFAULT_PORT,
    database: url.pathname.replace(/^\//, ''),
    user: decodeURIComponent(url.username),
    password: decodeURIComponent(url.password),
    connectionTimeout: rotationConnectionTimeoutMillis(),
    options: {
      // Secure by default (matches Azure SQL's requirements); a local/self-hosted target with a
      // self-signed certificate needs both overridden via --option.
      encrypt: options.encrypt !== 'false',
      trustServerCertificate: options.trustServerCertificate === 'true',
    },
  };
}

/**
 * Real, self-contained SQL Server password rotation: connects with the *current* secret value
 * (assumed to be a `mssql://user:pass@host:port/database` connection string), runs
 * `ALTER LOGIN [login] WITH PASSWORD = N'...'` to set a new password, and returns an updated
 * connection string — the direct-SQL model shared with postgres.ts/mysql.ts, using `mssql`
 * (node-mssql/tedious) as the driver. `adminConnString` is supported for rotating a login other
 * than the one being connected as (e.g. with `sa` or another sysadmin login), matching the
 * postgres/mysql convention.
 *
 * Unlike Postgres and MySQL, a SQL Server login cannot change its own password via a bare
 * `ALTER LOGIN ... WITH PASSWORD` unless it holds the `ALTER ANY LOGIN` server permission
 * (normally only `sysadmin`/`securityadmin`) — self-service rotation instead needs T-SQL's
 * `OLD_PASSWORD` clause, which lets a login change its own password given only that it *is* that
 * login and can supply the current one. This executor adds that clause automatically whenever
 * it's connecting as the login being rotated (no `adminConnString`); an `adminConnString`
 * belonging to a privileged login skips it, since that principal doesn't need — and doesn't have
 * — the outgoing password.
 *
 * Always `previousCredential: 'cutover'`, and there is no `retire()`: like Postgres (and unlike
 * MySQL's `RETAIN CURRENT PASSWORD`), SQL Server holds exactly one password per login —
 * `ALTER LOGIN ... WITH PASSWORD` invalidates the old one the instant it commits. A grace window
 * on a SQL Server password is therefore cosmetic, same caveat as postgres.ts.
 */
export const sqlServerRotationExecutor: RotationExecutor = {
  name: 'sqlserver',

  async execute(input: RotationExecutionInput): Promise<RotationExecutionResult> {
    const targetUrl = parseSqlServerUrl(input.currentValue, input.key, 'Current value');

    const login = input.options.role ?? decodeURIComponent(targetUrl.username);
    if (!login) {
      throw BadRequest(
        `Could not determine the login to rotate for "${input.key}"; pass --role explicitly.`
      );
    }
    if (!ROLE_NAME_REGEX.test(login)) {
      throw BadRequest(
        `Refusing to rotate login "${login}": expected [A-Za-z_][A-Za-z0-9_]* (use --role to override).`
      );
    }

    const connectionUrl = input.options.adminConnString
      ? parseSqlServerUrl(input.options.adminConnString, input.key, 'Admin connection string')
      : targetUrl;
    await assertRotationHostAllowed(connectionUrl.hostname);
    const newPassword = input.options.newPassword ?? generatePassword();

    const pool = new sql.ConnectionPool(poolConfig(connectionUrl, input.options));
    try {
      await pool.connect();
      let setPassword = `ALTER LOGIN [${login}] WITH PASSWORD = ${sqlServerLiteral(newPassword)}`;
      if (!input.options.adminConnString) {
        // Self-service: connecting as the login being rotated, so it must prove it already
        // knows the outgoing password rather than relying on ALTER ANY LOGIN — see the executor's
        // doc comment above.
        setPassword += ` OLD_PASSWORD = ${sqlServerLiteral(decodeURIComponent(targetUrl.password))}`;
      }
      await pool.request().query(setPassword);
    } catch {
      throw BadRequest(
        `SQL Server rotation failed while connecting to or updating the target login. ` +
          `Check the connection string, login, and permissions.`
      );
    } finally {
      await pool.close().catch(() => undefined);
    }

    const newUrl = new URL(targetUrl.toString());
    newUrl.password = newPassword;

    return {
      newValue: newUrl.toString(),
      summary:
        `Rotated SQL Server login "${login}"'s password (ALTER LOGIN) on ` +
        `${targetUrl.hostname}:${targetUrl.port || DEFAULT_PORT}/${targetUrl.pathname.replace(/^\//, '')}`,
      previousCredential: 'cutover',
    };
  },
};
