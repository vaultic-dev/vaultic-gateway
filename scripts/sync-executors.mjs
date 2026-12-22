#!/usr/bin/env node
// The Gateway vendors vaultic-dev/vaultic's packages/rotation-executors/src as
// src/rotation-executors/ so it builds and publishes standalone. This keeps the copy in step.
//
//   node scripts/sync-executors.mjs          copy from the sibling Vaultic checkout
//   node scripts/sync-executors.mjs --check  exit 1 if anything differs (used by `npm run release`)
//
// The only intended difference is index.ts's leading doc comment (the "vendored copy" header),
// which is kept on copy and ignored by the check. Override the checkout location with
// VAULTIC_SERVER_REPO.
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const source = path.resolve(root, process.env.VAULTIC_SERVER_REPO ?? "../Vaultic", "packages/rotation-executors/src");
const target = path.join(root, "src/rotation-executors");
const check = process.argv.includes("--check");

if (!existsSync(source)) {
  if (check) {
    console.warn(`sync-executors: ${source} not found — skipping drift check.`);
    process.exit(0);
  }
  console.error(`sync-executors: ${source} not found (set VAULTIC_SERVER_REPO).`);
  process.exit(1);
}

function list(dir, base = dir) {
  if (!existsSync(dir)) return [];
  return readdirSync(dir).flatMap(name => {
    const full = path.join(dir, name);
    return statSync(full).isDirectory() ? list(full, base) : [path.relative(base, full)];
  });
}

/** index.ts minus its leading block comment — the vendored header differs on purpose. */
function body(file, text) {
  return file === "index.ts" ? text.replace(/^\/\*\*[\s\S]*?\*\/\n/, "") : text;
}

const sourceFiles = list(source).sort();
const targetFiles = list(target).sort();
const drifted = [];

for (const file of sourceFiles) {
  const from = path.join(source, file);
  const to = path.join(target, file);
  const fromText = readFileSync(from, "utf8");
  const toText = existsSync(to) ? readFileSync(to, "utf8") : null;
  if (toText !== null && body(file, fromText) === body(file, toText)) continue;
  drifted.push(file);
  if (check) continue;
  mkdirSync(path.dirname(to), { recursive: true });
  if (file === "index.ts" && toText !== null) {
    const header = toText.match(/^\/\*\*[\s\S]*?\*\/\n/)?.[0] ?? "";
    writeFileSync(to, header + body(file, fromText));
  } else {
    copyFileSync(from, to);
  }
}
for (const file of targetFiles) {
  if (sourceFiles.includes(file)) continue;
  drifted.push(`${file} (removed upstream)`);
  if (!check) rmSync(path.join(target, file));
}

if (check && drifted.length) {
  console.error(`src/rotation-executors is out of date with the server: ${drifted.join(", ")}\nRun: npm run sync-executors`);
  process.exit(1);
}
console.log(drifted.length ? `${check ? "Drifted" : "Synced"}: ${drifted.join(", ")}` : "src/rotation-executors is in sync.");
