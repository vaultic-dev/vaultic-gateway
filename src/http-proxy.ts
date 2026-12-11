/**
 * Executes a `proxy_request` command (agent proxy, docs/feature/02-secretless-agent-proxy.md in
 * the main repo). The Vaultic server has already validated the destination against the service's
 * allowlists and injected the credential into `headers`/`url`; the Gateway only performs the call
 * from inside the customer's network and hands the raw response back. It deliberately does no
 * SSRF filtering — reaching private targets is the whole point — and does no scrubbing — the
 * server does that, where the secret value is known.
 */

export interface ProxyRequestPayload {
  method: string;
  url: string;
  headers: Record<string, string>;
  body?: string;
  maxBytes: number;
  timeoutMs: number;
}

export interface ProxyRequestResult {
  status: number;
  headers: Record<string, string>;
  bodyBase64: string;
  overflow: boolean;
}

const HARD_MAX_BYTES = 8 * 1024 * 1024;
const HARD_MAX_TIMEOUT_MS = 60_000;

export async function runProxyRequest(
  p: ProxyRequestPayload,
  fetchImpl: typeof fetch = fetch
): Promise<ProxyRequestResult> {
  const url = new URL(p.url);
  if (url.protocol !== 'https:') throw new Error('Only https:// targets are supported');
  const limit = Math.min(Math.max(p.maxBytes, 1), HARD_MAX_BYTES);
  const timeoutMs = Math.min(Math.max(p.timeoutMs, 1_000), HARD_MAX_TIMEOUT_MS);

  const res = await fetchImpl(url, {
    method: p.method,
    headers: p.headers,
    body: p.body !== undefined && p.method !== 'GET' && p.method !== 'HEAD' ? p.body : undefined,
    // A redirect could carry the injected credential to another host — never follow.
    redirect: 'manual',
    signal: AbortSignal.timeout(timeoutMs),
  });

  const chunks: Buffer[] = [];
  let total = 0;
  let overflow = false;
  if (res.body) {
    const reader = res.body.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > limit) {
        chunks.push(Buffer.from(value.subarray(0, Math.max(0, value.length - (total - limit)))));
        overflow = true;
        await reader.cancel().catch(() => undefined);
        break;
      }
      chunks.push(Buffer.from(value));
    }
  }

  const headers: Record<string, string> = {};
  res.headers.forEach((v, k) => {
    if (k.toLowerCase() !== 'set-cookie') headers[k.toLowerCase()] = v;
  });
  return { status: res.status, headers, bodyBase64: Buffer.concat(chunks).toString('base64'), overflow };
}
