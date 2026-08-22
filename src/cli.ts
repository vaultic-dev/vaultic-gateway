#!/usr/bin/env node
import { loadConfig, loadStoredToken, persistToken } from './config.js';
import { pairGateway } from './pairing.js';
import { runGateway } from './run.js';

async function main() {
  const config = loadConfig();
  let token = loadStoredToken(config);

  if (!token) {
    const paired = await pairGateway(config);
    token = paired.token;
    persistToken(config, token);
  }

  await runGateway(config, token);
}

main().catch(err => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
