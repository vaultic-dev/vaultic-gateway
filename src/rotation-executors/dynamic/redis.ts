import { createClient } from 'redis';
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

const KEY_PATTERN_REGEX = /^[A-Za-z0-9:_\-.*?\[\]{}]{1,200}$/;
/** `+@read`, `-@dangerous`, `+get`, `+config|get` — never `>pw`, `on`, `nopass`, `reset`. */
const COMMAND_RULE_REGEX = /^[+-](@[a-z0-9]+|[a-z0-9_]+(\|[a-z0-9_-]+)?)$/i;

export type RedisDynamicSettings = {
  host: string;
  port: number;
  tls: boolean;
  /** key patterns the leased user may touch, each emitted as `~pattern` */
  keyPatterns: string[];
  /** ACL command rules, e.g. "+@read", "-@dangerous" */
  commands: string[];
};

function settingsOf(input: DynamicSecretBaseInput): RedisDynamicSettings {
  return input.settings as unknown as RedisDynamicSettings;
}

function msg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function assertUser(name: string): void {
  if (!ROLE_NAME_REGEX.test(name)) throw BadRequest(`Lease user "${name}" is not allowed.`);
}

/** Runs the commands on one short-lived root connection. */
async function withRoot<T>(
  input: DynamicSecretBaseInput,
  fn: (send: (args: string[]) => Promise<unknown>) => Promise<T>
): Promise<T> {
  const s = settingsOf(input);
  await assertRotationHostAllowed(s.host);
  const client = createClient({
    socket: {
      host: s.host,
      port: s.port,
      tls: s.tls,
      connectTimeout: rotationConnectionTimeoutMillis(),
      reconnectStrategy: false,
    } as never,
    username: input.rootCredential.username || undefined,
    password: input.rootCredential.password,
  });
  client.on('error', () => undefined);
  try {
    await client.connect();
  } catch (e) {
    await client.quit().catch(() => undefined);
    throw BadRequest(`Could not connect to Redis at ${s.host}:${s.port} for "${input.key}": ${msg(e)}`);
  }
  try {
    return await fn(args => client.sendCommand(args as string[]));
  } finally {
    await client.quit().catch(() => undefined);
  }
}

function aclRules(s: RedisDynamicSettings, password: string): string[] {
  return ['reset', 'on', `>${password}`, ...s.keyPatterns.map(k => `~${k}`), ...s.commands];
}

const ACL_HINT = 'The root user needs the +@admin ACL category (ACL SETUSER / DELUSER) on Redis 6+.';

/**
 * Per-lease Redis ACL users (Redis 6+): `ACL SETUSER <user> reset on >pw ~keys +commands`.
 * Redis users have no expiry, so Vaultic's sweep is the enforcement; revoke is `ACL DELUSER`,
 * which also closes the user's open connections.
 */
export const redisDynamicProvider: DynamicSecretProvider = {
  name: 'redis',
  minTtlSeconds: 60,
  maxTtlSeconds: 31 * 24 * 3600,

  validateSettings(raw: unknown): RedisDynamicSettings {
    const r = (raw ?? {}) as Record<string, unknown>;
    if (typeof r.host !== 'string' || !r.host.trim()) throw BadRequest('settings.host is required.');
    const port = r.port === undefined ? 6379 : Number(r.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw BadRequest('settings.port must be an integer between 1 and 65535.');
    }
    if (r.tls !== undefined && typeof r.tls !== 'boolean') throw BadRequest('settings.tls must be true or false.');
    const keyPatterns = r.keyPatterns === undefined ? ['*'] : r.keyPatterns;
    if (!Array.isArray(keyPatterns) || keyPatterns.length === 0) {
      throw BadRequest('settings.keyPatterns must be a non-empty list, e.g. ["app:*"].');
    }
    for (const k of keyPatterns) {
      if (typeof k !== 'string' || !KEY_PATTERN_REGEX.test(k)) {
        throw BadRequest(`settings.keyPatterns entry "${String(k)}" has unexpected characters.`);
      }
    }
    const commands = r.commands === undefined ? ['+@read'] : r.commands;
    if (!Array.isArray(commands) || commands.length === 0) {
      throw BadRequest('settings.commands must be a non-empty list of ACL command rules, e.g. ["+@read"].');
    }
    for (const c of commands) {
      if (typeof c !== 'string' || !COMMAND_RULE_REGEX.test(c)) {
        throw BadRequest(`settings.commands entry "${String(c)}" is not a command rule like "+@read" or "-@dangerous".`);
      }
    }
    return {
      host: r.host.trim(),
      port,
      tls: r.tls === true,
      keyPatterns: keyPatterns as string[],
      commands: commands as string[],
    };
  },

  validateRootCredential(raw: unknown) {
    const r = (raw ?? {}) as Record<string, unknown>;
    if (typeof r.password !== 'string' || !r.password) {
      throw BadRequest('Root credential must be { "password": "..." } with an optional "username".');
    }
    if (r.username !== undefined && (typeof r.username !== 'string')) {
      throw BadRequest('Root credential username must be a string.');
    }
    return { username: (r.username as string | undefined) ?? '', password: r.password };
  },

  async validateRoot(input: DynamicSecretBaseInput): Promise<DynamicSecretSummary> {
    const s = settingsOf(input);
    const probe = leaseExternalName('probe', generatePassword(8).replace(/[^a-z0-9]/gi, 'x'));
    try {
      await withRoot(input, async send => {
        try {
          await send(['ACL', 'SETUSER', probe, ...aclRules(s, generatePassword())]);
        } finally {
          await send(['ACL', 'DELUSER', probe]).catch(() => undefined);
        }
      });
    } catch (e) {
      if (e instanceof HttpError) throw e;
      throw BadRequest(`Redis test for "${input.key}" failed: ${msg(e)}. ${ACL_HINT}`);
    }
    return { summary: `Connected to ${s.host}:${s.port}; ACL user creation verified` };
  },

  async create(input: DynamicSecretCreateInput): Promise<DynamicSecretCreateResult> {
    const s = settingsOf(input);
    const user = leaseExternalName(input.key, input.leaseId);
    const password = generatePassword();
    try {
      await withRoot(input, send => send(['ACL', 'SETUSER', user, ...aclRules(s, password)]));
    } catch (e) {
      if (e instanceof HttpError) throw e;
      throw BadRequest(`Creating Redis ACL user for "${input.key}" failed: ${msg(e)}. ${ACL_HINT}`);
    }
    const url = new URL(`${s.tls ? 'rediss' : 'redis'}://placeholder`);
    url.hostname = s.host;
    url.port = String(s.port);
    url.username = user;
    url.password = password;
    return {
      externalId: user,
      value: {
        username: user,
        password,
        host: s.host,
        port: String(s.port),
        connectionString: url.toString(),
      },
    };
  },

  async renew(input: DynamicSecretRenewInput): Promise<DynamicSecretSummary> {
    assertUser(input.externalId);
    try {
      await withRoot(input, async send => {
        const res = await send(['ACL', 'GETUSER', input.externalId]);
        if (res === null || res === undefined) {
          throw BadRequest(`Redis ACL user "${input.externalId}" no longer exists; it cannot be renewed.`);
        }
      });
    } catch (e) {
      if (e instanceof HttpError) throw e;
      throw BadRequest(`Renewing Redis ACL user "${input.externalId}" failed: ${msg(e)}`);
    }
    return { summary: `Extended "${input.externalId}" until ${input.newExpiresAt}` };
  },

  async revoke(input: DynamicSecretRevokeInput): Promise<DynamicSecretSummary> {
    assertUser(input.externalId);
    try {
      const removed = await withRoot(input, send => send(['ACL', 'DELUSER', input.externalId]));
      return {
        summary:
          Number(removed) > 0
            ? `Deleted Redis ACL user "${input.externalId}"`
            : `Redis ACL user "${input.externalId}" was already gone`,
      };
    } catch (e) {
      if (e instanceof HttpError) throw e;
      throw BadRequest(`Revoking Redis ACL user "${input.externalId}" failed: ${msg(e)}`);
    }
  },
};
