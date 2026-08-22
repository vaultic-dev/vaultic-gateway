import { WebSocket } from 'ws';
import type { GatewayConfig } from './config.js';
import { claimAndRunOnce } from './poll-loop.js';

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
 *  connection existed. Resolves once the socket closes or errors; never rejects. What happens
 *  next (reconnect, or fall back to polling) is the caller's call — see run.ts. */
export function connectWebSocket(
  config: GatewayConfig,
  token: string,
  log: (message: string) => void = console.log,
  logError: (message: string, err: unknown) => void = console.error
): Promise<void> {
  return new Promise(resolve => {
    const socket = new WebSocket(streamUrl(config.serverUrl), {
      headers: { authorization: `Bearer ${token}` },
    });

    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      resolve();
    };

    socket.on('open', () => {
      log(`Connected to ${config.serverUrl} (WebSocket)`);
      drain(config, token, log, logError).catch(e => logError('Initial drain failed', e));
    });

    socket.on('message', () => {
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
      socket.close();
      finish();
    });
  });
}
