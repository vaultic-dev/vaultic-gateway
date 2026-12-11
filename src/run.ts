import type { GatewayConfig } from './config.js';
import { runPollLoop } from './poll-loop.js';
import { connectWebSocket } from './ws-loop.js';

const RECONNECT_DELAY_MS = 5000;
/** A connection that drops sooner than this counts as a failed one (e.g. a proxy that accepts the
 *  upgrade and then kills it), so 'auto' doesn't loop reconnecting every few seconds. */
const MIN_HEALTHY_CONNECTION_MS = 30_000;
/** In 'auto', how long to long-poll after a failed WebSocket attempt before trying WebSocket again. */
const WS_RETRY_AFTER_MS = 5 * 60_000;

function sleep(ms: number): Promise<void> {
  return new Promise(resolve => setTimeout(resolve, ms));
}

/** Picks a transport per `config.transport` (GATEWAY_TRANSPORT) and runs it for the life of the
 *  process:
 *  - 'polling': the long-poll loop only, no WebSocket attempted at all.
 *  - 'websocket': pinned — reconnects the socket forever on disconnect, never falls back to
 *    polling. A network that can't sustain a WS connection at all isn't a fit for this setting.
 *  - 'auto' (default): WebSocket first, reconnecting whenever a healthy connection drops. If the
 *    WebSocket can't be opened (or keeps dying right after opening), it long-polls for
 *    WS_RETRY_AFTER_MS and then tries WebSocket again, so a transient outage doesn't leave the
 *    Gateway on polling forever. Commands created while reconnecting are picked up by the drain
 *    that runs as soon as the socket is back. */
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
  while (shouldContinue()) {
    const session = await connectWebSocket(config, token, log, logError);
    if (!shouldContinue()) return;

    if (session.opened && session.connectedMs >= MIN_HEALTHY_CONNECTION_MS) {
      log(`Reconnecting in ${RECONNECT_DELAY_MS}ms...`);
      await sleep(RECONNECT_DELAY_MS);
      continue;
    }

    log(`WebSocket unavailable; long-polling, will retry WebSocket in ${WS_RETRY_AFTER_MS / 60_000} min.`);
    const retryAt = Date.now() + WS_RETRY_AFTER_MS;
    await runPollLoop(config, token, log, logError, () => shouldContinue() && Date.now() < retryAt);
  }
}
