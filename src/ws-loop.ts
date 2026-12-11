import { GATEWAY_VERSION, VERSION_HEADER } from './version.js';
import { WebSocket } from 'ws';
import type { GatewayConfig } from './config.js';
import { claimAndRunOnce } from './poll-loop.js';

/** How often the Gateway pings the server. Also keeps the connection from looking idle to
 *  proxies/NATs that drop quiet connections. */
const HEARTBEAT_INTERVAL_MS = 25_000;
/** Give up on a connection attempt whose upgrade hasn't completed by then. */
const HANDSHAKE_TIMEOUT_MS = 10_000;

export interface WebSocketSessionResult {
  /** Whether the upgrade succeeded at all (false = the network/server refused the WebSocket). */
  opened: boolean;
  /** How long the connection stayed open, 0 if it never opened. */
  connectedMs: number;
}

function streamUrl(serverUrl: string): string {
  return `${serverUrl.replace(/^http/, 'ws')}/gateways/commands/stream`;
}

/** Drains every currently-pending command, one at a time, until none are left — the push
 *  equivalent of poll-loop.ts's "claimed -> continue immediately" behavior, just triggered by a
 *  server ping instead of a timer tick. */
async function drain(
  config: GatewayConfig,
  token: string,
  log: (message: string) => void,
  logError: (message: string, err: unknown) => void
): Promise<void> {
  while (await claimAndRunOnce(config, token, log, logError)) {
    // keep going while there's more
  }
}

/** Connects to the server's push channel (routes/gateway-commands.ts's `/gateways/commands/stream`
 *  on the server) and stays connected, draining pending commands on every wake-up ping — plus
 *  once immediately after connecting, in case a command was created in the gap before this
 *  connection existed. A heartbeat ping goes out every HEARTBEAT_INTERVAL_MS; if the previous one
 *  wasn't answered, the connection is treated as dead and terminated. Resolves once the socket
 *  closes or errors; never rejects. What happens next (reconnect, or long-poll for a while) is the
 *  caller's call — see run.ts. */
export function connectWebSocket(
  config: GatewayConfig,
  token: string,
  log: (message: string) => void = console.log,
  logError: (message: string, err: unknown) => void = console.error
): Promise<WebSocketSessionResult> {
  return new Promise(resolve => {
    const socket = new WebSocket(streamUrl(config.serverUrl), {
      headers: { authorization: `Bearer ${token}`, [VERSION_HEADER]: GATEWAY_VERSION },
      handshakeTimeout: HANDSHAKE_TIMEOUT_MS,
    });

    let openedAt: number | undefined;
    let heartbeat: ReturnType<typeof setInterval> | undefined;
    let awaitingPong = false;

    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      if (heartbeat) clearInterval(heartbeat);
      resolve({
        opened: openedAt !== undefined,
        connectedMs: openedAt !== undefined ? Date.now() - openedAt : 0,
      });
    };

    socket.on('open', () => {
      openedAt = Date.now();
      log(`Connected to ${config.serverUrl} (WebSocket)`);
      heartbeat = setInterval(() => {
        if (awaitingPong) {
          log('WebSocket heartbeat timed out');
          socket.terminate();
          return;
        }
        awaitingPong = true;
        socket.ping();
      }, HEARTBEAT_INTERVAL_MS);
      drain(config, token, log, logError).catch(e => logError('Initial drain failed', e));
    });

    socket.on('pong', () => {
      awaitingPong = false;
    });

    socket.on('message', () => {
      awaitingPong = false;
      drain(config, token, log, logError).catch(e => logError('Drain failed', e));
    });

    socket.on('close', () => {
      log('WebSocket disconnected');
      finish();
    });

    // 'error' is normally followed by 'close' for the same socket, but explicitly close here (and
    // guard `finish` against a double-call) rather than assume that -- the caller needs this
    // promise to resolve exactly once regardless of which event(s) actually fire.
    socket.on('error', e => {
      logError('WebSocket error', e);
      socket.terminate();
      finish();
    });
  });
}
