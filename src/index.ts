/**
 * @vaultic-dev/gateway — a small, standalone, outbound-only process a customer runs inside their
 * own private network (e.g. a VPC with no inbound route from wherever the Vaultic server is
 * hosted). It pairs with a workspace (see pairing.ts, mirroring the CLI's device-code login),
 * then finds out about rotation commands scoped to it — by WebSocket push where the network
 * allows it, falling back to interval polling where it doesn't (see run.ts, config.ts's
 * `transport`/GATEWAY_TRANSPORT) — and runs them locally using the exact same rotation-executor
 * code the server runs in-process for a non-Gateway-routed rotation — the same ALTER ROLE/ACL/
 * cloud-API logic either way, just executed from wherever it can actually reach the target. See
 * src/rotation-executors/index.ts and https://vaultic.dev/docs/integrations/gateway.
 *
 * No Fastify, no Prisma, no KMS key material — this process never decrypts anything itself (the
 * server decrypts server-side and hands it over already in the clear in the claim response, over
 * HTTPS) and never listens on any port. Fully outbound, so it works behind a customer's
 * egress-only firewall/NAT with zero inbound port requirements.
 */
export { loadConfig, loadStoredToken, persistToken, type GatewayConfig, type GatewayTransport } from './config.js';
export { pairGateway } from './pairing.js';
export { runPollLoop, claimAndRunOnce } from './poll-loop.js';
export { connectWebSocket } from './ws-loop.js';
export { runGateway } from './run.js';
