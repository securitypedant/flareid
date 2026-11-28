#!/usr/bin/env node
// `npm run deploy`: migrate, then deploy - non-interactive, for the Deploy to
// Cloudflare button's Workers Builds, CI, and quick redeploys.
//
// wrangler.jsonc carries no resource ids, so on a brand-new account wrangler
// creates the D1 database and KV namespace during the deploy (automatic
// provisioning) - which means the database does not exist yet when migrations
// would normally run. So: if it exists, migrate first (new code never meets an
// old schema); if not, deploy first to provision it, then migrate.
//
// When the interactive installer has run on this machine (scripts/deploy.mjs)
// its wrangler.local.jsonc, with this deployment's ids, is used instead.

import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { ROOT, WRANGLER_CONFIG } from "./lib/paths.mjs";
import { capture, runOrExit } from "./lib/run.mjs";
import { parseJsonc } from "./lib/jsonc.mjs";

const local = join(ROOT, "wrangler.local.jsonc");
const config = existsSync(local) ? local : WRANGLER_CONFIG;
const cfg = ["--config", config];
const db = parseJsonc(readFileSync(config, "utf8")).d1_databases?.find((d) => d.binding === "DB");

async function databaseExists() {
  if (db?.database_id) return true;
  const listed = await capture("wrangler", ["d1", "list", "--json"], { cwd: ROOT });
  const text = listed.stdout;
  try {
    const rows = JSON.parse(text.slice(text.indexOf("["), text.lastIndexOf("]") + 1));
    return rows.some((r) => r.name === db?.database_name);
  } catch {
    return false;
  }
}

const migrate = () => runOrExit("wrangler", ["d1", "migrations", "apply", "DB", "--remote", ...cfg], { cwd: ROOT }, "D1 migrations");
const deploy = () => runOrExit("wrangler", ["deploy", ...cfg], { cwd: ROOT }, "wrangler deploy");

console.log(`Deploying with ${config === local ? "wrangler.local.jsonc (installer)" : "wrangler.jsonc"}`);
if (await databaseExists()) {
  await migrate();
  await deploy();
} else {
  console.log(`D1 database "${db?.database_name}" does not exist yet: deploying first so wrangler provisions it, then migrating.`);
  await deploy();
  await migrate();
}
