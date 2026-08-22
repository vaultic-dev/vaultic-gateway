import type { GatewayConfig } from './config.js';
import { runPollLoop } from './poll-loop.js';
import { connectWebSocket } from './ws-loop.js';

const RECONNECT_DELAY_MS = 5000;

function sleep(ms: number): Promise<void> {
  return new Promise(resolve => setTimeout(resolve, ms));
}

/** Picks a transport per `config.transport` (GATEWAY_TRANSPORT) and runs it for the life of the
 *  process:
 *  - 'polling': the interval poll loop, unchanged, no WebSocket attempted at all.
 *  - 'websocket': pinned — reconnects the socket forever on disconnect, never falls back to
 *    polling. A network that can't sustain a WS connection at all isn't a fit for this setting.
 *  - 'auto' (default): tries WebSocket first; the first time that connection fails or drops,
 *    falls back to polling for the rest of the process's life rather than flapping between the
 *    two, since a network that killed the connection once (an idle-timeout proxy, an
 *    upgrade-blocking egress firewall) will keep doing so. */
export async function runGateway(
  config: GatewayConfig,
  token: string,
  log: (message: string) => void = console.log,
  logError: (message: string, err: unknown) => void = console.error,
  shouldContinue: () => boolean = () => true
): Promise<void> {
  if (config.transport === 'polling') {
    return runPollLoop(config, token, log, logError, shouldContinue);
  }

  if (config.transport === 'websocket') {
    while (shouldContinue()) {
      await connectWebSocket(config, token, log, logError);
      if (!shouldContinue()) return;
      log(`Reconnecting in ${RECONNECT_DELAY_MS}ms...`);
      await sleep(RECONNECT_DELAY_MS);
    }
    return;
  }

  // 'auto'
  await connectWebSocket(config, token, log, logError);
  if (!shouldContinue()) return;
  log('Falling back to polling.');
  return runPollLoop(config, token, log, logError, shouldContinue);
}
