import { promises as dns } from "node:dns";
import ipaddr from "ipaddr.js";

export class SsrfBlockedError extends Error {}

function isPublicAddress(address: string): boolean {
  try {
    // ipaddr.js classifies every special-use block (RFC1918 private, loopback, link-local —
    // which covers the 169.254.169.254 cloud metadata address, carrier-grade NAT, etc.) under
    // its own named range and falls back to "unicast" for everything else.
    return ipaddr.process(address).range() === "unicast";
  } catch {
    return false;
  }
}

/**
 * Resolves `hostname` and throws if any resolved address is private/loopback/link-local/
 * reserved. IP-literal hostnames resolve to themselves with no network call. Used to gate
 * outbound webhook requests against SSRF (including DNS entries that point at internal
 * infrastructure).
 */
export async function assertPublicHostname(hostname: string): Promise<void> {
  let records;
  try {
    records = await dns.lookup(hostname, { all: true, verbatim: true });
  } catch {
    throw new SsrfBlockedError(`Could not resolve ${hostname}`);
  }
  for (const { address } of records) {
    if (!isPublicAddress(address)) {
      throw new SsrfBlockedError(`Refusing to contact non-public address ${address} resolved from ${hostname}`);
    }
  }
}

/** Validates that `urlString` is http(s) and resolves only to public IP addresses. */
export async function assertSafeWebhookUrl(urlString: string): Promise<void> {
  let url: URL;
  try {
    url = new URL(urlString);
  } catch {
    throw new SsrfBlockedError(`Invalid URL: ${urlString}`);
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new SsrfBlockedError(`Unsupported protocol: ${url.protocol}`);
  }
  await assertPublicHostname(url.hostname);
}
