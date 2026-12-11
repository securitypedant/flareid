#!/usr/bin/env node
// Installs (or upgrades) FlareID in a Cloudflare account from a terminal - the
// alternative to the Deploy to Cloudflare button (README).
//
//   npm install
//   npm run deploy:cli              # asks everything it needs, then deploys
//   npm run deploy:cli -- --yes     # re-run with the saved answers (upgrades)
//
// What it does, in order: checks Node and the installed wrangler; signs you in
// (browser or API token) and picks the account; asks for the Worker name, app
// name, hostname and optional extras; creates the D1 database and KV
// namespace; writes a per-deployment wrangler.local.jsonc; applies the
// migrations; deploys with the secrets (BOOTSTRAP_TOKEN, KEY_ENCRYPTION_KEY,
// SAML signing key and certificate, optional analytics token) uploaded in the
// same step; then checks the issuer answers and prints where to finish setup.
//
// NOTHING ACCOUNT-SPECIFIC IS WRITTEN TO TRACKED FILES
//
// wrangler.jsonc stays the account-neutral template the button needs. The ids
// this creates go into wrangler.local.jsonc and the answers (never secrets)
// into .flareid/install.json - both gitignored - so `git pull` stays clean and
// re-running this after a pull is the upgrade path.
//
// Non-interactive use (CI, or --yes): answers come from .flareid/install.json,
// overridden by the environment:
//   CLOUDFLARE_ACCOUNT_ID   the account (required if the login sees several)
//   CLOUDFLARE_API_TOKEN    instead of `wrangler login`
//   FLAREID_WORKER_NAME     default "flareid-idp"
//   FLAREID_HOSTNAME        a custom domain, e.g. idp.example.com (it becomes the issuer)
//   FLAREID_APP_NAME        default "FlareID"
//   FLAREID_BOOTSTRAP_TOKEN use this bootstrap token (first install only) instead of generating one
//   CF_TEAM_DOMAIN          Access team domain whose session sign-out also clears (myteam.cloudflareaccess.com)
//
// API token permissions, if you use one:
//   Account > Workers Scripts > Edit, Account > D1 > Edit, Account > Workers KV Storage > Edit
//   Zone > Workers Routes > Edit and Zone > Zone > Read    (custom domain only)
//   Account > Workers R2 Storage > Edit                    (backups only)

import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { randomBytes } from "node:crypto";
import { spawn } from "node:child_process";
import { join } from "node:path";
import { ROOT, WRANGLER_CONFIG } from "./lib/paths.mjs";
import { blank, detail, error, lines, log, warn } from "./lib/log.mjs";
import { capture, run, runOrExit } from "./lib/run.mjs";
import { parseJsonc } from "./lib/jsonc.mjs";
import { ask, askSecret, choose, confirm, interactive } from "./lib/prompt.mjs";
import { applyMigrations, deployWorker, ensureD1, ensureKv, hasSecret, setWranglerTarget } from "./lib/wrangler.mjs";

const args = new Set(process.argv.slice(2));
const YES = args.has("--yes") || args.has("-y") || !interactive;
const SKIP_TYPECHECK = args.has("--skip-typecheck");
if (args.has("--help") || args.has("-h")) {
  console.log(readFileSync(new URL(import.meta.url), "utf8").split("\n").filter((l) => l.startsWith("//")).map((l) => l.slice(3)).join("\n"));
  process.exit(0);
}

const STATE_DIR = join(ROOT, ".flareid");
const STATE_FILE = join(STATE_DIR, "install.json");
const LOCAL_CONFIG = join(ROOT, "wrangler.local.jsonc");
const WORKER_NAME = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const HOSTNAME = /^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

const loadState = () => (existsSync(STATE_FILE) ? JSON.parse(readFileSync(STATE_FILE, "utf8")) : {});
function saveState(state) {
  mkdirSync(STATE_DIR, { recursive: true });
  writeFileSync(STATE_FILE, `${JSON.stringify({ ...state, savedAt: new Date().toISOString() }, null, 2)}\n`);
}

/** Runs a command attached to this terminal (for `wrangler login`, which opens a browser and waits). */
function runAttached(command, argv) {
  return new Promise((resolve) => {
    const bin = join(ROOT, "node_modules", ".bin", process.platform === "win32" ? `${command}.cmd` : command);
    const child = spawn(existsSync(bin) ? bin : command, argv, { cwd: ROOT, stdio: "inherit" });
    child.on("close", (code) => resolve(code ?? 1));
    child.on("error", () => resolve(127));
  });
}

async function whoami() {
  const out = await capture("wrangler", ["whoami", "--json"], { cwd: ROOT });
  try {
    const text = out.stdout;
    return JSON.parse(text.slice(text.indexOf("{"), text.lastIndexOf("}") + 1));
  } catch {
    return { loggedIn: false };
  }
}

// ---------------------------------------------------------------------------

async function preflight() {
  log("Checking this machine");
  const [major] = process.versions.node.split(".").map(Number);
  if (major < 20) {
    error(`Node ${process.versions.node} is too old: FlareID's tooling needs Node 20 or newer.`);
    process.exit(1);
  }
  detail(`Node ${process.versions.node}`);
  if (!existsSync(join(ROOT, "node_modules", ".bin", process.platform === "win32" ? "wrangler.cmd" : "wrangler"))) {
    detail("Dependencies are not installed - running npm ci...");
    await runOrExit(process.platform === "win32" ? "npm.cmd" : "npm", ["ci", "--no-audit", "--no-fund"], { cwd: ROOT }, "npm ci");
  }
  const version = await capture("wrangler", ["--version"], { cwd: ROOT });
  detail(`wrangler ${version.stdout.split("\n").pop()}`);
  if (!SKIP_TYPECHECK) {
    // The Worker's own sources only: the test project is a contributor check,
    // and has no say in whether the Worker deploys.
    detail("Typechecking the Worker...");
    await runOrExit("tsc", ["--noEmit"], { cwd: ROOT }, "typecheck (re-run with --skip-typecheck to deploy anyway)");
  }
}

async function signIn() {
  log("Cloudflare sign-in");
  let me = await whoami();
  if (!me.loggedIn) {
    if (YES) {
      error("Not signed in to Cloudflare. Run `npx wrangler login`, or set CLOUDFLARE_API_TOKEN, and re-run.");
      process.exit(1);
    }
    const how = await choose("You are not signed in. How do you want to sign in?", [
      { label: "In the browser", value: "browser", hint: "wrangler login" },
      { label: "Paste an API token", value: "token", hint: "see the permissions at the top of scripts/deploy.mjs" },
    ]);
    if (how === "browser") {
      if ((await runAttached("wrangler", ["login"])) !== 0) {
        error("wrangler login did not complete.");
        process.exit(1);
      }
    } else {
      const token = await askSecret("API token");
      if (!token) process.exit(1);
      process.env.CLOUDFLARE_API_TOKEN = token;
    }
    me = await whoami();
    if (!me.loggedIn) {
      error("Still not signed in - check the token or try the browser sign-in.");
      process.exit(1);
    }
  }
  detail(`Signed in${me.email ? ` as ${me.email}` : ""} (${me.authType ?? "unknown method"})`);
  return me.accounts ?? [];
}

async function pickAccount(accounts, saved) {
  const wanted = process.env.CLOUDFLARE_ACCOUNT_ID || saved.accountId;
  let account = accounts.find((a) => a.id === wanted);
  if (!account && accounts.length === 1) account = accounts[0];
  if (!account) {
    if (YES || !accounts.length) {
      error(accounts.length ? "This login sees several accounts: set CLOUDFLARE_ACCOUNT_ID." : "This login cannot see any account.");
      process.exit(1);
    }
    const id = await choose(
      "Which account should FlareID go in?",
      accounts.map((a) => ({ label: a.name, value: a.id, hint: a.id }))
    );
    account = accounts.find((a) => a.id === id);
  }
  process.env.CLOUDFLARE_ACCOUNT_ID = account.id;
  detail(`Account: ${account.name} (${account.id})`);
  return account;
}

async function askWorkerName(def) {
  if (YES) return def;
  log("A few questions (Enter accepts the default in brackets)");
  return ask("Worker name", {
    def,
    help: "Lowercase letters, digits and dashes. Also names the database and KV namespace.",
    validate: (v) => (WORKER_NAME.test(v) ? "" : "Use lowercase letters, digits and dashes (max 63)."),
  });
}

async function questions(saved, isNew, workerName) {
  const env = process.env;
  const a = {
    workerName,
    appName: env.FLAREID_APP_NAME || saved.appName || "FlareID",
    hostname: env.FLAREID_HOSTNAME ?? saved.hostname ?? "",
    saml: saved.saml ?? true,
    analytics: saved.analytics ?? false,
    backups: saved.backups ?? false,
    cfTeamDomain: env.CF_TEAM_DOMAIN ?? saved.cfTeamDomain ?? "",
  };
  if (YES) return { ...a, bootstrapToken: "", analyticsToken: "" };

  a.appName = await ask("Product name on sign-in pages", { def: a.appName, help: "Changeable later in Admin -> Branding." });

  blank();
  const where = await choose(
    "Where will people reach it?",
    [
      { label: "A custom domain on a zone in this account", value: "custom", hint: "recommended - e.g. idp.example.com" },
      { label: "The free workers.dev address", value: "workersdev", hint: "fine for trying it out" },
    ],
    a.hostname ? 0 : 1
  );
  if (where === "custom") {
    a.hostname = (
      await ask("Hostname", {
        def: a.hostname,
        help: "The zone must be on Cloudflare in this account; the record is created for you. This becomes the OIDC/SAML issuer.",
        validate: (v) => (HOSTNAME.test(v.toLowerCase()) ? "" : "Enter a hostname like idp.example.com."),
      })
    ).toLowerCase();
  } else {
    a.hostname = "";
    warn("The issuer will be the workers.dev address you complete /setup on. Moving to a custom domain later means re-registering every app.");
  }

  let bootstrapToken = "";
  if (isNew.bootstrap) {
    blank();
    bootstrapToken = await askSecret("Bootstrap token (Enter to generate one)", {
      help: "Used once, on /setup, to create the first administrator. Stops working after setup.",
    });
    if (bootstrapToken && bootstrapToken.length < 24) {
      warn("That is short for a setup credential - generating a strong one instead.");
      bootstrapToken = "";
    }
  }
  if (isNew.saml) {
    blank();
    a.saml = await confirm("Generate a SAML signing certificate? (needed for SAML apps)", true);
  }

  blank();
  let analyticsToken = "";
  if (await confirm("Show request performance on the admin overview? (needs an Account Analytics: Read API token)", a.analytics)) {
    analyticsToken = isNew.analytics || !a.analytics ? await askSecret("Analytics API token (Enter to skip)") : "";
    a.analytics = Boolean(analyticsToken) || (a.analytics && !isNew.analytics);
  } else {
    a.analytics = false;
  }
  a.backups = await confirm("Keep daily backups in an R2 bucket? (needs R2 enabled on the account)", a.backups);
  blank();
  a.cfTeamDomain = (
    await ask("Cloudflare Access team domain to sign out of too (Enter to skip)", {
      def: a.cfTeamDomain,
      help: "e.g. myteam.cloudflareaccess.com. Access ignores OIDC logout, so without this signing out of FlareID leaves the Access session alive.",
      validate: (v) => (!v || /^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(v.toLowerCase()) ? "" : "A hostname like myteam.cloudflareaccess.com, or nothing."),
    })
  ).toLowerCase();
  return { ...a, bootstrapToken, analyticsToken };
}

/** wrangler.jsonc with this deployment's names and ids filled in, written to wrangler.local.jsonc. */
function writeLocalConfig(a, ids) {
  const config = parseJsonc(readFileSync(WRANGLER_CONFIG, "utf8"));
  config.name = a.workerName;
  config.vars = { ...config.vars, APP_NAME: a.appName, ISSUER_URL: a.hostname ? `https://${a.hostname}` : "", CF_ACCOUNT_ID: a.analytics ? ids.accountId : "", CF_TEAM_DOMAIN: a.cfTeamDomain || "" };
  config.d1_databases = config.d1_databases.map((d) => (d.binding === "DB" ? { ...d, database_name: ids.d1Name, database_id: ids.d1Id } : d));
  config.kv_namespaces = config.kv_namespaces.map((k) => (k.binding === "SESSIONS_KV" ? { ...k, id: ids.kvId } : k));
  if (a.hostname) config.routes = [{ pattern: a.hostname, custom_domain: true }];
  else delete config.routes;
  if (a.backups) config.r2_buckets = [{ binding: "BACKUPS", bucket_name: ids.r2Name }];
  else delete config.r2_buckets;
  writeFileSync(
    LOCAL_CONFIG,
    `// Generated by scripts/deploy.mjs for the "${a.workerName}" deployment in account ${ids.accountId}.\n// Gitignored and rewritten on every run - change wrangler.jsonc or re-run the installer instead.\n${JSON.stringify(config, null, 2)}\n`
  );
}

async function ensureR2(name) {
  const created = await capture("wrangler", ["r2", "bucket", "create", name], { cwd: ROOT });
  if (created.code === 0 || /already exists|you already own/i.test(created.stdout + created.stderr)) return true;
  warn(`Could not create the R2 bucket ${name} - continuing without backups:`);
  warn((created.stdout + created.stderr).split("\n").filter(Boolean).slice(-3).join(" "));
  return false;
}

async function waitForIssuer(issuer) {
  const url = `${issuer}/.well-known/openid-configuration`;
  for (let i = 0; i < 20; i++) {
    try {
      const res = await fetch(url, { redirect: "manual" });
      const text = await res.text();
      if (res.ok && text.includes('"issuer"')) return "ok";
      // Access in front of the hostname: plain "error code: 1050" for curl-like
      // clients, an HTML block page (which also names 1050) for others.
      if (res.status === 403 && /\b1050\b|Default-Deny|Access Application policy/.test(text)) return "access";
    } catch {
      /* DNS or certificate not ready yet */
    }
    await new Promise((r) => setTimeout(r, 6000));
  }
  return "timeout";
}

// ---------------------------------------------------------------------------

async function main() {
  if (!existsSync(join(ROOT, "package.json")) || !existsSync(WRANGLER_CONFIG)) {
    error("Run this from the FlareID repository.");
    process.exit(1);
  }
  console.log("\nFlareID installer - deploys this repository into your Cloudflare account.");
  if (YES) detail("Non-interactive: using saved answers and the environment.");

  await preflight();
  const saved = loadState();
  const account = await pickAccount(await signIn(), saved);
  const sameDeployment = saved.accountId === account.id;
  const workerName = await askWorkerName(process.env.FLAREID_WORKER_NAME || (sameDeployment && saved.workerName) || "flareid-idp");

  // What is already set on this Worker decides which secrets get created: an
  // existing KEY_ENCRYPTION_KEY or SAML key must never be replaced.
  setWranglerTarget({ name: workerName });
  const has = async (n) => hasSecret(ROOT, n);
  const isNew = {
    bootstrap: !(await has("BOOTSTRAP_TOKEN")),
    kek: !(await has("KEY_ENCRYPTION_KEY")) && !(await has("SIGNING_KEY_PKCS8")),
    saml: !(await has("SAML_SIGNING_KEY_PKCS8")),
    analytics: !(await has("CF_ANALYTICS_TOKEN")),
  };
  if (!isNew.kek) detail(`${workerName} already exists here: its secrets are kept, only what is missing is added.`);

  const a = await questions(sameDeployment ? saved : { ...saved, accountId: account.id }, isNew, workerName);
  const d1Name = (sameDeployment && a.workerName === saved.workerName && saved.d1Name) || (a.workerName === "flareid-idp" ? "flareid-db" : `${a.workerName}-db`);
  const kvName = (sameDeployment && a.workerName === saved.workerName && saved.kvName) || `${a.workerName}-sessions`;
  const r2Name = `${a.workerName}-backups`;
  const issuer = a.hostname ? `https://${a.hostname}` : "";

  log("Plan");
  lines(`Account        ${account.name}
Worker         ${a.workerName}
Address        ${a.hostname || "workers.dev (issuer fixed at /setup)"}
Database       D1 ${d1Name}, KV ${kvName}${a.backups ? `, R2 ${r2Name}` : ""}
Secrets        ${[isNew.bootstrap && "BOOTSTRAP_TOKEN", isNew.kek && "KEY_ENCRYPTION_KEY", isNew.saml && a.saml && "SAML signing key + certificate", a.analyticsToken && "CF_ANALYTICS_TOKEN"].filter(Boolean).join(", ") || "none new (existing ones are kept)"}`);
  if (!YES && !(await confirm("Go ahead?", true))) process.exit(0);

  log("Database and KV");
  const d1Id = await ensureD1(ROOT, d1Name);
  detail(`D1 ${d1Name} = ${d1Id}`);
  const kvId = await ensureKv(ROOT, kvName);
  detail(`KV ${kvName} = ${kvId}`);
  if (a.backups) a.backups = await ensureR2(r2Name);

  writeLocalConfig(a, { accountId: account.id, d1Name, d1Id, kvId, r2Name });
  setWranglerTarget({ config: LOCAL_CONFIG });
  detail("wrote wrangler.local.jsonc");

  log("Migrations");
  await applyMigrations(ROOT, "DB");

  // Secrets go up with the deploy (--secrets-file), so the Worker never runs a
  // moment without them. The file lives in a private temp dir, removed on
  // every exit path. Only new secrets are in it: upload is additive, and an
  // existing KEY_ENCRYPTION_KEY or SAML key must never change.
  const secrets = {};
  // FLAREID_BOOTSTRAP_TOKEN: automation that generated the token itself (the
  // Terraform example, Horizon Inc) hands it in, so nothing has to be read back.
  const bootstrapToken = isNew.bootstrap ? a.bootstrapToken || process.env.FLAREID_BOOTSTRAP_TOKEN || randomBytes(32).toString("hex") : "";
  if (bootstrapToken) secrets.BOOTSTRAP_TOKEN = bootstrapToken;
  if (isNew.kek) secrets.KEY_ENCRYPTION_KEY = randomBytes(48).toString("base64");
  if (a.analyticsToken) secrets.CF_ANALYTICS_TOKEN = a.analyticsToken;
  const keyDir = mkdtempSync(join(tmpdir(), "flareid-install-"));
  process.on("exit", () => rmSync(keyDir, { recursive: true, force: true }));
  if (isNew.saml && a.saml) {
    detail("generating a SAML signing certificate (RSA-3072, 10 years)...");
    await runOrExit("node", ["scripts/generate-saml-cert.mjs", "--out-dir", keyDir], { cwd: ROOT }, "SAML certificate generation");
    secrets.SAML_SIGNING_CERT = readFileSync(join(keyDir, ".saml-cert.pem"), "utf8").trim();
    secrets.SAML_SIGNING_KEY_PKCS8 = readFileSync(join(keyDir, ".saml-key.pem"), "utf8");
  }
  let secretsFile = "";
  if (Object.keys(secrets).length) {
    secretsFile = join(keyDir, "secrets.json");
    writeFileSync(secretsFile, JSON.stringify(secrets), { mode: 0o600 });
  }

  log("Deploy");
  const workersDev = await deployWorker(ROOT, { secretsFile });
  rmSync(keyDir, { recursive: true, force: true });
  saveState({ accountId: account.id, accountName: account.name, workerName: a.workerName, appName: a.appName, hostname: a.hostname, d1Name, d1Id, kvName, kvId, saml: a.saml, analytics: a.analytics, backups: a.backups, cfTeamDomain: a.cfTeamDomain || "" });

  const url = issuer || workersDev;
  let reach = "skipped";
  if (url) {
    log(`Checking ${url} answers`);
    reach = await waitForIssuer(url);
    detail(reach === "ok" ? "discovery document served" : reach === "access" ? "blocked by Cloudflare Access (error 1050)" : "no answer yet");
  }
  const prepared = bootstrapToken && reach === "ok" ? await prepareTerraform(url, bootstrapToken, account.id) : null;
  summary(url || "https://<worker>.<subdomain>.workers.dev", prepared ? "" : bootstrapToken, reach, Boolean(a.hostname));
  if (prepared) {
    blank();
    lines(`----------------------------------------------------------------------
Setup is complete. Sign in at ${url}/login as ${prepared.upn}
with this password (shown once; you enrol a second factor first):

  ${prepared.password}

examples/terraform-access/terraform.tfvars is written (gitignored). Next:

  cd examples/terraform-access && terraform init && terraform apply
----------------------------------------------------------------------`);
  }
}

/**
 * Optional last step, for the Terraform example (examples/terraform-access,
 * step 2): completes first-run setup with the fresh bootstrap token, mints an
 * API key for Terraform - the bootstrap token stops working once setup is
 * done - and writes the example's terraform.tfvars (gitignored).
 */
async function prepareTerraform(url, bootstrapToken, accountId) {
  if (YES ? process.env.FLAREID_PREPARE_TERRAFORM !== "1" : !(await confirm("Finish setup now and prepare the Terraform example (Zero Trust + sample directory)?", false))) return null;
  const env = process.env;
  const domain = YES ? env.FLAREID_PRIMARY_DOMAIN || "" : await ask("Primary domain for sign-in names", { def: env.FLAREID_PRIMARY_DOMAIN || "example.com", help: "ada.lee signs in as ada.lee@<domain>." });
  const admin = YES ? env.FLAREID_ADMIN_USERNAME || "admin" : await ask("Administrator username", { def: "admin" });
  const team = YES ? env.CLOUDFLARE_TEAM_NAME || "" : await ask("Zero Trust team name", { help: "From https://<team>.cloudflareaccess.com", validate: (v) => (/^[a-z0-9-]+$/.test(v) ? "" : "Letters, digits and dashes.") });
  if (!domain || !team) {
    warn("Skipping the Terraform hand-off: a primary domain and a team name are needed.");
    return null;
  }
  const call = async (path, body, token = bootstrapToken) => {
    const res = await fetch(`${url}${path}`, { method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const json = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(`${path} answered HTTP ${res.status}: ${json.message ?? json.error ?? ""}`);
    return json;
  };
  try {
    log("First-run setup");
    const setup = await call("/api/v1/setup", { domain, admin: { username: admin }, complete: false });
    const key = await call("/api/v1/api-keys", { name: "terraform-example", scopes: ["admin"] });
    await call("/api/v1/setup", { complete: true });
    const tfvars = join(ROOT, "examples", "terraform-access", "terraform.tfvars");
    writeFileSync(
      tfvars,
      `# Written by npm run deploy:cli - gitignored. See terraform.tfvars.example for the options.
flareid_base_url      = ${JSON.stringify(url)}
flareid_api_key       = ${JSON.stringify(key.token)}
cloudflare_account_id = ${JSON.stringify(accountId)}
cloudflare_team_name  = ${JSON.stringify(team)}
sample_password       = ${JSON.stringify(`Demo-${randomBytes(6).toString("hex")}-1`)}
`,
      { mode: 0o600 }
    );
    detail(`administrator ${setup.admin?.upn}, API key "terraform-example", ${tfvars.replace(ROOT + "/", "")}`);
    return { upn: setup.admin?.upn ?? `${admin}@${domain}`, password: setup.admin?.password ?? "(the one you set)" };
  } catch (e) {
    warn(`Could not finish setup: ${e instanceof Error ? e.message : String(e)}. Open ${url}/setup instead.`);
    return null;
  }
}

function summary(url, bootstrapToken, reach, custom) {
  blank();
  lines(`======================================================================
FlareID is deployed: ${url}
======================================================================

Next: create the first administrator at

  ${url}/setup

with the bootstrap token${bootstrapToken ? " below" : " you saved from the first install"}. An administrator enrols a second
factor at first sign-in. Then mint an API key in Admin -> Integrations for
anything automated - the bootstrap token stops working once setup is done.

To upgrade later: git pull, then npm run deploy:cli -- --yes`);
  if (bootstrapToken) {
    blank();
    lines(`----------------------------------------------------------------------
BOOTSTRAP_TOKEN - shown once, it is a Worker secret from here on:

  ${bootstrapToken}
----------------------------------------------------------------------`);
  }
  if (reach === "access") {
    blank();
    warn("This hostname is behind Cloudflare Access (error 1050). An IdP must be reachable before");
    warn("anyone is signed in: add an Access bypass policy for it, or re-run with a custom domain.");
  } else if (reach === "timeout") {
    blank();
    warn(custom ? "The custom domain did not answer yet - its certificate can take a few minutes. Try /setup shortly." : "The Worker did not answer yet. Try /setup in a minute.");
  }
}

await main();
