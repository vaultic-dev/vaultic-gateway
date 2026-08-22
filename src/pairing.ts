import type { GatewayConfig } from './config.js';

interface PairInit {
  pairingCode: string;
  userCode: string;
  expiresIn: number;
  interval: number;
}

type PairPollResult =
  | { status: 'pending' }
  | { status: 'expired' }
  | { status: 'approved'; token: string; gatewayId: string; name: string };

function sleep(ms: number): Promise<void> {
  return new Promise(resolve => setTimeout(resolve, ms));
}

/**
 * Pairs this Gateway process with a Vaultic server — mirrors `vaultic login`'s device-code flow
 * exactly (see packages/server/src/lib/gateway-pairing.ts), just with a workspace admin approving
 * from the web app instead of a browser session. Blocks until approved, expired, or the process
 * is interrupted; on success, returns the bearer token to use for every subsequent call.
 */
export async function pairGateway(
  config: GatewayConfig,
  log: (message: string) => void = console.log
): Promise<{ token: string; gatewayId: string; name: string }> {
  const initRes = await fetch(`${config.serverUrl}/gateways/pair`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({}),
  });
  if (!initRes.ok) {
    throw new Error(`Failed to start pairing: HTTP ${initRes.status}`);
  }
  const init = (await initRes.json()) as PairInit;

  log('');
  log('This Gateway is not yet paired with a Vaultic workspace.');
  log(`Enter this code in the Vaultic web app (Settings -> Gateways -> Register new Gateway):`);
  log('');
  log(`    ${init.userCode}`);
  log('');
  log(`Waiting for approval (expires in ${Math.round(init.expiresIn / 60)} min)...`);

  const deadline = Date.now() + init.expiresIn * 1000;
  while (Date.now() < deadline) {
    await sleep(init.interval * 1000);
    const pollRes = await fetch(`${config.serverUrl}/gateways/pair/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ pairingCode: init.pairingCode }),
    });
    if (!pollRes.ok) continue;
    const result = (await pollRes.json()) as PairPollResult;
    if (result.status === 'approved') {
      log(`Paired as Gateway "${result.name}".`);
      return { token: result.token, gatewayId: result.gatewayId, name: result.name };
    }
    if (result.status === 'expired') {
      throw new Error('Pairing code expired before it was approved. Restart to get a new one.');
    }
  }
  throw new Error('Pairing code expired before it was approved. Restart to get a new one.');
}
