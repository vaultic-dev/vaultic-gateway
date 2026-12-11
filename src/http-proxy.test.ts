import { describe, it, expect } from 'vitest';
import { runProxyRequest } from './http-proxy.js';

function fakeFetch(res: Response, seen: { init?: RequestInit; url?: string } = {}): typeof fetch {
  return (async (url: string | URL, init?: RequestInit) => {
    seen.url = String(url);
    seen.init = init;
    return res;
  }) as typeof fetch;
}

const base = { method: 'POST', url: 'https://api.corp.internal/v1/x', headers: { authorization: 'Bearer s' }, maxBytes: 1000, timeoutMs: 5000 };

describe('runProxyRequest', () => {
  it('forwards the request without following redirects and returns the raw body', async () => {
    const seen: { init?: RequestInit; url?: string } = {};
    const res = new Response('hello', { status: 201, headers: { 'x-a': '1', 'set-cookie': 'sid=1' } });
    const out = await runProxyRequest({ ...base, body: '{}' }, fakeFetch(res, seen));
    expect(seen.init?.redirect).toBe('manual');
    expect(seen.init?.body).toBe('{}');
    expect((seen.init?.headers as Record<string, string>).authorization).toBe('Bearer s');
    expect(out.status).toBe(201);
    expect(Buffer.from(out.bodyBase64, 'base64').toString()).toBe('hello');
    expect(out.headers['x-a']).toBe('1');
    expect(out.headers['set-cookie']).toBeUndefined();
    expect(out.overflow).toBe(false);
  });

  it('caps the body and flags overflow', async () => {
    const out = await runProxyRequest({ ...base, maxBytes: 4 }, fakeFetch(new Response('abcdefghij')));
    expect(Buffer.from(out.bodyBase64, 'base64').toString()).toBe('abcd');
    expect(out.overflow).toBe(true);
  });

  it('rejects non-https targets and omits the body for GET', async () => {
    await expect(runProxyRequest({ ...base, url: 'http://x.internal/' }, fakeFetch(new Response('')))).rejects.toThrow(/https/);
    const seen: { init?: RequestInit } = {};
    await runProxyRequest({ ...base, method: 'GET', body: 'ignored' }, fakeFetch(new Response(''), seen));
    expect(seen.init?.body).toBeUndefined();
  });
});
