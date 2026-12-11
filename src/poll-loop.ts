import {
  executeRotation,
  retireRotation,
  validateDynamicRoot,
  createDynamicLease,
  renewDynamicLease,
  revokeDynamicLease,
} from './rotation-executors/index.js';
import type { GatewayConfig } from './config.js';

/** Rotation commands carry the secret's values; dynamic-secret (`lease_*`) commands carry the
 *  provider input itself — settings, the root credential, and the per-kind fields (leaseId/
 *  ttlSeconds/expiresAt, externalId/newExpiresAt, revocationData). */
export type CommandKind = 'execute' | 'retire' | 'lease_validate' | 'lease_create' | 'lease_renew' | 'lease_revoke';

export interface ClaimedCommand {
  id: string;
  kind: CommandKind;
  provider: string;
  secretKey: string;
  options: Record<string, string | undefined>;
  payload: {
    key: string;
    currentValue?: string;
    previousValue?: string;
    options?: Record<string, string | undefined>;
    settings?: Record<string, unknown>;
    rootCredential?: Record<string, string>;
    [field: string]: unknown;
  };
}

function sleep(ms: number): Promise<void> {
  return new Promise(resolve => setTimeout(resolve, ms));
}

async function claimNext(config: GatewayConfig, token: string): Promise<ClaimedCommand | null> {
  const res = await fetch(`${config.serverUrl}/gateways/commands/claim`, {
    method: 'POST',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
  });
  if (!res.ok) {
    throw new Error(`Claim request failed: HTTP ${res.status}`);
  }
  const body = (await res.json()) as { command: ClaimedCommand | null };
  return body.command;
}

async function complete(
  config: GatewayConfig,
  token: string,
  commandId: string,
  body: { result?: Record<string, unknown>; errorMessage?: string }
): Promise<void> {
  const res = await fetch(`${config.serverUrl}/gateways/commands/${commandId}/complete`, {
    method: 'POST',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    throw new Error(`Complete request failed: HTTP ${res.status}`);
  }
}

/** Executes one claimed command locally, using the exact same RotationExecutor code the server
 *  runs in-process for a non-Gateway-routed rotation — a vendored copy of
 *  vaultic-dev/vaultic's packages/rotation-executors, bundled in at build time (see
 *  src/rotation-executors/index.ts's own doc comment). */
async function runCommand(command: ClaimedCommand): Promise<Record<string, unknown>> {
  const p = command.payload;
  switch (command.kind) {
    case 'execute':
      return executeRotation(command.provider, {
        key: p.key,
        currentValue: p.currentValue!,
        options: p.options ?? {},
      }) as unknown as Promise<Record<string, unknown>>;
    case 'retire':
      return retireRotation(command.provider, {
        key: p.key,
        previousValue: p.previousValue!,
        currentValue: p.currentValue!,
        options: p.options ?? {},
      }) as unknown as Promise<Record<string, unknown>>;
    // Dynamic secrets: the payload *is* the provider input (see the main repo's
    // packages/server/src/lib/dynamic-secrets.ts), so it's passed straight through.
    case 'lease_validate':
      return validateDynamicRoot(command.provider, p as never) as unknown as Promise<Record<string, unknown>>;
    case 'lease_create':
      return createDynamicLease(command.provider, p as never) as unknown as Promise<Record<string, unknown>>;
    case 'lease_renew':
      return renewDynamicLease(command.provider, p as never) as unknown as Promise<Record<string, unknown>>;
    case 'lease_revoke':
      return revokeDynamicLease(command.provider, p as never) as unknown as Promise<Record<string, unknown>>;
    default:
      throw new Error(`Unsupported command kind "${String(command.kind)}" — upgrade this Gateway.`);
  }
}

/** Claims and runs at most one pending command, end to end (claim -> execute -> report result).
 *  Shared by both transports (poll-loop.ts's interval loop and ws-loop.ts's push-triggered
 *  drain), so "how a command actually gets executed" only lives in one place regardless of how
 *  the Gateway found out about it. Returns whether it claimed something, so a caller can decide
 *  whether to immediately check again (something was pending -- there could be more) or back off
 *  (nothing was pending). Never throws; a single command's failure is logged and reported back
 *  as that command's result, not a Gateway-process-level error. */
export async function claimAndRunOnce(
  config: GatewayConfig,
  token: string,
  log: (message: string) => void = console.log,
  logError: (message: string, err: unknown) => void = console.error
): Promise<boolean> {
  const command = await claimNext(config, token);
  if (!command) return false;

  log(`Claimed command ${command.id} (${command.kind} ${command.provider} for "${command.secretKey}")`);
  try {
    const result = await runCommand(command);
    await complete(config, token, command.id, { result });
    log(`Completed command ${command.id}`);
  } catch (e) {
    const message = e instanceof Error ? e.message : String(e);
    logError(`Command ${command.id} failed`, e);
    await complete(config, token, command.id, { errorMessage: message }).catch(() => undefined);
  }
  return true;
}

/** The Gateway's polling transport: check for a pending command, run it locally, sleep, repeat
 *  — forever. Never throws; a single poll's failure is logged and the loop continues, since one
 *  transient network blip talking to the server shouldn't take the whole Gateway process down. */
export async function runPollLoop(
  config: GatewayConfig,
  token: string,
  log: (message: string) => void = console.log,
  logError: (message: string, err: unknown) => void = console.error,
  shouldContinue: () => boolean = () => true
): Promise<void> {
  log(`Polling ${config.serverUrl} every ${config.pollIntervalMs}ms...`);
  while (shouldContinue()) {
    try {
      const claimed = await claimAndRunOnce(config, token, log, logError);
      if (claimed) continue; // check for another pending command immediately rather than sleeping
    } catch (e) {
      logError('Poll failed', e);
    }
    await sleep(config.pollIntervalMs);
  }
}
