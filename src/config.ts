import { readFileSync, writeFileSync } from 'node:fs';

export type GatewayTransport = 'auto' | 'websocket' | 'polling';

export interface GatewayConfig {
  serverUrl: string;
  /** Where to read/persist the paired bearer token when `VAULTIC_GATEWAY_TOKEN` isn't set
   *  directly — lets a restart skip re-pairing. Optional: with neither set, the process pairs
   *  fresh every boot and never persists the token anywhere. */
  tokenFile?: string;
  /** Back-off before the next long-poll after an error, or when the server answers an empty
   *  long-poll immediately (an older server without long-poll support). */
  pollIntervalMs: number;
  /** 'websocket'/'polling' pin the Gateway to that transport, no fallback either way -- a pinned
   *  'websocket' Gateway that can't connect keeps retrying the socket rather than silently
   *  degrading to polling. 'auto' (the default) uses WebSocket and reconnects when it drops; if
   *  the WebSocket can't be opened (or keeps dying right after opening) it long-polls for a few
   *  minutes, then tries WebSocket again -- see run.ts. */
  transport: GatewayTransport;
}

const VALID_TRANSPORTS: GatewayTransport[] = ['auto', 'websocket', 'polling'];

export function loadConfig(): GatewayConfig {
  const serverUrl = process.env.VAULTIC_SERVER_URL;
  if (!serverUrl) {
    throw new Error('VAULTIC_SERVER_URL is required (e.g. https://vaultic.example.com)');
  }
  const transport = process.env.GATEWAY_TRANSPORT ?? 'auto';
  if (!VALID_TRANSPORTS.includes(transport as GatewayTransport)) {
    throw new Error(`GATEWAY_TRANSPORT must be one of ${VALID_TRANSPORTS.join(', ')} (got "${transport}")`);
  }
  return {
    serverUrl: serverUrl.replace(/\/$/, ''),
    tokenFile: process.env.VAULTIC_GATEWAY_TOKEN_FILE,
    pollIntervalMs: Number(process.env.GATEWAY_POLL_INTERVAL_MS ?? 3000),
    transport: transport as GatewayTransport,
  };
}

export function loadStoredToken(config: GatewayConfig): string | undefined {
  if (process.env.VAULTIC_GATEWAY_TOKEN) return process.env.VAULTIC_GATEWAY_TOKEN;
  if (!config.tokenFile) return undefined;
  try {
    const token = readFileSync(config.tokenFile, 'utf8').trim();
    return token || undefined;
  } catch {
    return undefined;
  }
}

export function persistToken(config: GatewayConfig, token: string): void {
  if (!config.tokenFile) return;
  writeFileSync(config.tokenFile, `${token}\n`, { mode: 0o600 });
}
