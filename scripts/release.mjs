#!/usr/bin/env node
// Bumps package.json's version, commits + tags it, and pushes -- triggers the "Publish" step of
// .github/workflows/ci.yml (which runs on any push to main, but only publishes if this version
// isn't on npm yet).
//
// package.json lives at the repo root here, so plain `npm version` handles the commit + tag
// itself (see https://github.com/npm/cli/issues/2010 for why that's not true in a monorepo
// subdirectory layout).
//
// Usage: node scripts/release.mjs [patch|minor|major] (defaults to patch if omitted)
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const pkgPath = path.join(repoRoot, "package.json");

const bump = process.argv[2] ?? "patch";
if (!["patch", "minor", "major"].includes(bump)) {
  console.error(`Usage: release.mjs [patch|minor|major] (got "${bump}")`);
  process.exit(1);
}

function git(args) {
  return execFileSync("git", args, { cwd: repoRoot, encoding: "utf8" });
}

const status = git(["status", "--porcelain"]).trim();
if (status) {
  console.error("Working tree isn't clean -- commit or stash your changes first:\n" + status);
  process.exit(1);
}

// The vendored rotation executors must match the server's (docs/feature/10-more-rotation-providers.md).
execFileSync("node", ["scripts/sync-executors.mjs", "--check"], { cwd: repoRoot, stdio: "inherit" });

const branch = git(["rev-parse", "--abbrev-ref", "HEAD"]).trim();
if (branch !== "main") {
  console.error(`On branch "${branch}", not "main" -- ci.yml only publishes on pushes to main.`);
  process.exit(1);
}

execFileSync("npm", ["version", bump, "-m", "gateway: v%s"], { cwd: repoRoot, stdio: "inherit" });

const { version } = JSON.parse(readFileSync(pkgPath, "utf8"));

git(["push", "--follow-tags"]);

console.log(`\nPushed v${version} to main -- ci.yml will build, test, and publish to npm.`);
console.log("Watch it at: https://github.com/vaultic-dev/vaultic-gateway/actions/workflows/ci.yml");
