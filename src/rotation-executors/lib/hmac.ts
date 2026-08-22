import { createHmac } from "node:crypto";

/**
 * Split out of packages/server/src/lib/webhooks.ts (which re-exports this) — the generic-webhook
 * rotation provider signs its rotate-hook payload the same way outbound webhook deliveries do,
 * `sha256=<hex>`, so a customer's endpoint can share one verification code path for both.
 */
export function signPayload(secret: string, body: string): string {
  return `sha256=${createHmac("sha256", secret).update(body).digest("hex")}`;
}
