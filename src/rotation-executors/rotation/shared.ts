import { randomBytes } from 'node:crypto';
import { BadRequest } from '../lib/errors.js';
import { assertPublicHostname, SsrfBlockedError } from '../lib/ssrf-guard.js';

/**
 * Helpers shared by every rotation executor that opens its own network connection to a
 * customer-supplied host (postgres, mysql, redis) — the SSRF gate, connection timeout, and
 * password generation are identical across them. `generic-webhook` doesn't use this: it goes
 * through the ordinary outbound-webhook SSRF path (`assertSafeWebhookUrl`, which also validates
 * redirects) since it's an HTTP POST rather than a database driver connection.
 */

const DEFAULT_ROTATION_CONNECTION_TIMEOUT_MS = 5_000;

/** Identifier whitelist for roles/users being rotated. Deliberately conservative — every
 *  executor that uses this interpolates the role into a SQL/ACL statement, so this (plus,
 *  where applicable, literal-escaping of the surrounding quotes) is what keeps that safe. */
export const ROLE_NAME_REGEX = /^[A-Za-z_][A-Za-z0-9_]*$/;

export function generatePassword(bytes = 24): string {
  return randomBytes(bytes).toString('base64url');
}

export function normalizeHostname(hostname: string): string {
  return hostname.replace(/\.$/, '').toLowerCase();
}

function rotationAllowedHosts(): Set<string> {
  return new Set(
    (process.env.ROTATION_ALLOWED_HOSTS ?? '')
      .split(',')
      .map(host => normalizeHostname(host.trim()))
      .filter(Boolean)
  );
}

export function rotationConnectionTimeoutMillis(): number {
  const raw = process.env.ROTATION_CONNECTION_TIMEOUT_MS;
  if (!raw) return DEFAULT_ROTATION_CONNECTION_TIMEOUT_MS;
  const parsed = Number(raw);
  return Number.isFinite(parsed) && parsed > 0
    ? parsed
    : DEFAULT_ROTATION_CONNECTION_TIMEOUT_MS;
}

/** Throws unless `hostname` is either explicitly allowed via ROTATION_ALLOWED_HOSTS (for
 *  scratch/dev/self-hosted targets that only resolve internally) or a genuinely public address —
 *  shared across postgres/mysql/redis so a rotation secret's connection string can't be pointed
 *  at internal infrastructure or the cloud metadata endpoint. */
export async function assertRotationHostAllowed(hostname: string): Promise<void> {
  const normalized = normalizeHostname(hostname);
  if (rotationAllowedHosts().has(normalized)) return;

  try {
    await assertPublicHostname(normalized);
  } catch (error) {
    if (error instanceof SsrfBlockedError) {
      throw BadRequest(
        `Refusing to connect to non-public rotation host "${normalized}". ` +
          `Set ROTATION_ALLOWED_HOSTS to explicitly allow this target.`
      );
    }
    throw error;
  }
}
