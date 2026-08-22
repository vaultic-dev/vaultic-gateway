import { assertSafeWebhookUrl } from "./ssrf-guard.js";

const MAX_WEBHOOK_REDIRECTS = 5;
const DEFAULT_WEBHOOK_TIMEOUT_MS = 5_000;
const DEFAULT_WEBHOOK_TOTAL_TIMEOUT_MS = 15_000;
const REDIRECT_STATUS_CODES = new Set([301, 302, 303, 307, 308]);

function positiveIntEnv(name: string, fallback: number): number {
  const raw = process.env[name];
  if (!raw) return fallback;
  const parsed = Number(raw);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

function webhookTimeoutMs(): number {
  return positiveIntEnv("WEBHOOK_TIMEOUT_MS", DEFAULT_WEBHOOK_TIMEOUT_MS);
}

function webhookTotalTimeoutMs(): number {
  return positiveIntEnv("WEBHOOK_TOTAL_TIMEOUT_MS", DEFAULT_WEBHOOK_TOTAL_TIMEOUT_MS);
}

/**
 * SSRF-guarded fetch: re-resolves and re-validates the hostname of every hop, including
 * redirects, so a call can't be pointed (directly, or via a redirect a receiving server
 * controls) at an internal address or the cloud metadata endpoint.
 *
 * Split out of packages/server/src/lib/webhooks.ts (which re-exports this) so rotation providers
 * with a customer-supplied host (gitlab.ts, generic-webhook.ts) can use it without pulling in
 * webhooks.ts's Prisma-backed delivery/dispatch functions — this package has no database access
 * at all, since it's also imported directly by the Gateway process (packages/gateway).
 */
export async function fetchWithSsrfGuard(urlString: string, init: RequestInit): Promise<Response> {
  let currentUrl = urlString;
  const perHopTimeoutMs = webhookTimeoutMs();
  const deadline = Date.now() + webhookTotalTimeoutMs();
  for (let hop = 0; hop <= MAX_WEBHOOK_REDIRECTS; hop++) {
    const remainingMs = deadline - Date.now();
    if (remainingMs <= 0) throw new Error("Webhook delivery timed out");
    await assertSafeWebhookUrl(currentUrl);
    const res = await fetch(currentUrl, {
      ...init,
      redirect: "manual",
      signal: AbortSignal.timeout(Math.min(perHopTimeoutMs, remainingMs)),
    });
    if (!REDIRECT_STATUS_CODES.has(res.status)) return res;
    const location = res.headers.get("location");
    if (!location) return res;
    currentUrl = new URL(location, currentUrl).toString();
  }
  throw new Error("Too many redirects");
}
