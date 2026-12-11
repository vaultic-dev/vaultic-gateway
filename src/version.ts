import { readFileSync } from 'node:fs';

/** This package's version, sent to the server on every request so an admin (and the server's own
 *  capability checks, e.g. agent-proxy's `proxy_request` support) can tell which Gateway builds are
 *  in the field. Resolved relative to both `src/` and the bundled `dist/`. */
export const GATEWAY_VERSION: string = (() => {
  try {
    const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version?: string };
    return pkg.version ?? 'unknown';
  } catch {
    return 'unknown';
  }
})();

export const VERSION_HEADER = 'x-vaultic-gateway-version';
