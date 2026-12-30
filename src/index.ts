import { errorResponse } from "./lib/html.js";
import { CATALOG_ICONS } from "./lib/catalog-icons.generated.js";
import { refreshSpMetadata } from "./lib/saml/sp-metadata.js";
import { continueScimSync, drainScimDeprovisionQueue } from "./lib/scim-client.js";
import { accessAppsSyncDue, getCfOne, sweepWatchlist, syncAccessApps, syncLists } from "./lib/cfone.js";
import { snapshotToR2 } from "./lib/backup.js";
import { drainSsfOutbox } from "./lib/ssf.js";
import { handleLdapConnection } from "./ldap/index.js";
import { Hono } from "hono";
import type { Env } from "./env.js";
import { discovery } from "./routes/discovery.js";
import { mcp } from "./routes/mcp.js";
import { authorize } from "./routes/authorize.js";
import { saml } from "./routes/saml.js";
import { login } from "./routes/login.js";
import { federation } from "./routes/federation.js";
import { recovery } from "./routes/recovery.js";
import { oidcSession } from "./routes/oidc-session.js";
import { samlSlo } from "./routes/saml-slo.js";
import { token } from "./routes/token.js";
import { introspect } from "./routes/introspect.js";
import { device } from "./routes/device.js";
import { userinfo } from "./routes/userinfo.js";
import { account } from "./routes/account.js";
import { admin } from "./routes/admin.js";
import { api } from "./routes/api.js";
import { scimServer } from "./routes/scim-server.js";
import { ssfReceiver } from "./routes/ssf.js";
import { defaultBrand } from "./lib/brands.js";
import { getConsoleTimezone } from "./lib/settings.js";
import { brandAssets } from "./routes/brand-assets.js";
import { purgeExpiredState } from "./lib/cleanup.js";
import { purgeRetiredKeys } from "./lib/signing-keys.js";
import { registration } from "./routes/registration.js";
import { docs } from "./routes/docs.js";
import { csrfProtection, securityHeaders } from "./lib/security-headers.js";
import { edgeRateLimit } from "./lib/edge-limit.js";
import { recordRequestMetrics } from "./lib/metrics.js";
import { scheduledEnv, withResolvedIssuer } from "./lib/issuer.js";
import { isSetupCompleted } from "./lib/settings.js";
import { expireDueAccounts } from "./lib/account-lifetime.js";
import { setup } from "./routes/setup.js";

const app = new Hono<{ Bindings: Env }>();

// Every response, the API included.
app.use("*", securityHeaders);

// A declared body that can never be legitimate is refused before the
// request parser buffers it. Directory-import bundles are the largest
// honest payloads and sit far under this.
const MAX_BODY_BYTES = 4 * 1024 * 1024;
app.use("*", async (c, next) => {
  const declared = Number(c.req.header("content-length") ?? -1);
  if (declared > MAX_BODY_BYTES) return c.text("Request body too large.", 413);
  if (!(declared >= 0) && c.req.raw.body) {
    // No usable declared length (absent, malformed, or negative): buffer up
    // to the cap here, then hand
    // handlers a replayable body. Without this the same ceiling that stops
    // oversized Content-Length uploads wouldn't apply at all - the isolate
    // would buffer an unbounded stream.
    const reader = c.req.raw.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > MAX_BODY_BYTES) {
          await reader.cancel();
          return c.text("Request body too large.", 413);
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }
    const body = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      body.set(chunk, offset);
      offset += chunk.byteLength;
    }
    c.req.raw = new Request(c.req.raw, { body });
  }
  await next();
});

// Flood control for anonymous routes, before any handler can write anything.
app.use("*", edgeRateLimit);
// Per-request performance data point (Analytics Engine; no-op without the binding).
app.use("*", recordRequestMetrics);

app.get("/health", (c) => c.json({ status: "ok", service: "flareid-idp" }));

// App-catalog icons: committed under catalog/icons/, bundled by
// scripts/catalog-icons.mjs. Same-origin SVGs, so the launchpad and login
// pages show them inside the default img-src policy; long cache is fine
// because the bytes only change with a deploy.
app.get("/catalog-icons/:file", (c) => {
  const svg = CATALOG_ICONS[`icons/${c.req.param("file")}`];
  if (!svg) return c.notFound();
  return c.body(svg, 200, { "Content-Type": "image/svg+xml", "Cache-Control": "public, max-age=86400" });
});

// Mounted before the appName middleware: these are machine callers that never
// render a page, and they include the only routes that work on an instance with
// no users in it at all.
app.route("/", api);
// Inbound SCIM 2.0 (machine callers, bearer API keys), mounted with the API.
app.route("/", scimServer);
// Uploaded logos and custom stylesheets: static content, no page around them.
app.route("/", brandAssets);
// Shared Signals: transmitters push signed SETs; the signature is the auth.
app.route("/", ssfReceiver);
// Dynamic client registration (RFC 7591/7592): machine callers, bearer tokens.
app.route("/", registration);
// Public documentation: static per deployment, so no brand or settings lookup.
app.route("/", docs);

// Resolves the default brand's display name and logo once per request so
// every downstream handler/view can read them synchronously via
// c.get("appName") and c.get("logoUrl"). Pages for a known person (My
// account) and the auth-flow pages resolve that person's brand instead.
app.use("*", async (c, next) => {
  const [brand, consoleTz] = await Promise.all([defaultBrand(c.env), getConsoleTimezone(c.env)]);
  c.set("appName", brand.appName);
  c.set("logoUrl", brand.logoUrl);
  c.set("consoleTz", consoleTz);
  await next();
});

// Browser routes only - the API above authenticates with bearer tokens.
app.use("*", csrfProtection);

// A fresh deployment has nobody to sign in as: send the visitor to first-run setup.
app.get("/", async (c) => c.redirect((await isSetupCompleted(c.env)) ? "/account" : "/setup", 302));

app.route("/", setup);
app.route("/", discovery);
app.route("/", mcp);
app.route("/", authorize);
app.route("/", saml);
app.route("/", login);
app.route("/", federation);
app.route("/", recovery);
app.route("/", oidcSession);
app.route("/", samlSlo);
app.route("/", token);
app.route("/", introspect);
app.route("/", device);
app.route("/", userinfo);
app.route("/", account);
app.route("/", admin);

/**
 * A deploy that skipped the migrations (e.g. a build whose deploy command is
 * plain `wrangler deploy` rather than `npm run deploy`) has an empty database:
 * say how to fix it instead of failing every request opaquely.
 */
function unmigrated(err: unknown, request: Request, appName: string): Response | null {
  if (!/no such table/i.test(err instanceof Error ? err.message : String(err))) return null;
  return errorResponse(
    request,
    appName,
    503,
    "This FlareID's database has not been set up yet. Run `npm run deploy` (it applies the migrations), or set the build's deploy command to `npm run deploy` and redeploy."
  );
}

app.onError((err, c) => {
  console.error(err);
  return (
    unmigrated(err, c.req.raw, c.get("appName") ?? "FlareID") ??
    errorResponse(c.req.raw, c.get("appName") ?? "FlareID", 500, "Something went wrong on our side. Please try again in a moment.")
  );
});

app.notFound((c) => errorResponse(c.req.raw, c.get("appName") ?? "FlareID", 404, "There's no page at this address. Check the link, or go back."));

export default {
  // ISSUER_URL is resolved here, once, before anything reads it: the pinned
  // var, else the issuer stored at setup, else (before setup) the request's
  // own https origin - see lib/issuer.ts. Everything downstream sees a
  // non-empty c.env.ISSUER_URL.
  async fetch(request: Request, env: Env, ctx: ExecutionContext) {
    try {
      const resolved = await withResolvedIssuer(env, request);
      if (resolved instanceof Response) return resolved;
      return await app.fetch(request, resolved, ctx);
    } catch (err) {
      const res = unmigrated(err, request, env.APP_NAME || "FlareID");
      if (!res) throw err;
      console.error(err);
      return res;
    }
  },

  // Inbound TCP: Spectrum hands LDAP(S) connections here (LDAP.md).
  connect: handleLdapConnection,

  // Hourly Cron Trigger (wrangler.jsonc): garbage-collect expired codes, tokens,
  // sessions, devices and old audit entries. Logged so a run is visible in
  // Workers logs; failures surface there too rather than failing silently.
  //
  // There is no request to take an issuer from, so ISSUER_URL is the pinned or
  // stored one, or "" before setup. None of the jobs below depends on it (none
  // mints a token or builds a link); a future one that does must skip when it
  // is empty.
  async scheduled(_controller: ScheduledController, rawEnv: Env, ctx: ExecutionContext) {
    const env = await scheduledEnv(rawEnv);
    ctx.waitUntil(
      purgeExpiredState(env).then(
        (removed) => console.log(JSON.stringify({ event: "cleanup", removed })),
        (err) => console.error(JSON.stringify({ event: "cleanup_failed", error: String(err) }))
      )
    );
    // Accounts whose active period ended without anyone looking them up.
    ctx.waitUntil(
      expireDueAccounts(env).then(
        (ended) => ended > 0 && console.log(JSON.stringify({ event: "accounts_expired", ended })),
        (err) => console.error(JSON.stringify({ event: "account_expiry_failed", error: String(err) }))
      )
    );
    // Retired signing keys past their RETIRED_PUBLISH_HOURS window. Separate from
    // purgeExpiredState, whose report reads its batch results by position.
    ctx.waitUntil(
      purgeRetiredKeys(env).then(
        (removed) => removed > 0 && console.log(JSON.stringify({ event: "signing_keys_purged", removed })),
        (err) => console.error(JSON.stringify({ event: "signing_key_purge_failed", error: String(err) }))
      )
    );
    // Threats: lift lapsed IP blocks, auto-block per the rules that ask for it.
    ctx.waitUntil(
      import("./lib/threats.js")
        .then((m) => m.runThreatSweep(env))
        .then(
          (r) => (r.expired > 0 || r.autoBlocked > 0) && console.log(JSON.stringify({ event: "threat_sweep", ...r })),
          (err) => console.error(JSON.stringify({ event: "threat_sweep_failed", error: String(err) }))
        )
    );
    // Re-read SP metadata registered from a URL (daily per SP).
    ctx.waitUntil(refreshSpMetadata(env).catch((err) => console.error(JSON.stringify({ event: "saml_metadata_refresh_error", error: String(err) }))));
    // Carry on a full SCIM sync that did not fit in one invocation.
    ctx.waitUntil(continueScimSync(env).catch((err) => console.error(JSON.stringify({ event: "scim_sync_continue_failed", error: String(err) }))));
    // Retry queued downstream SCIM deletions (replace-mode import, reset).
    ctx.waitUntil(
      drainScimDeprovisionQueue(env).then(
        (r) => r.removed + r.failed > 0 && console.log(JSON.stringify({ event: "scim_deprovision", ...r })),
        (err) => console.error(JSON.stringify({ event: "scim_deprovision_failed", error: String(err) }))
      )
    );
    // Cloudflare One: drop lapsed watchlist flags, push the enabled
    // gateway-list syncs, and refresh the Access-app mirror. Off entirely
    // until the connection is configured; a failed app pull keeps the last
    // good snapshot rather than wiping reachability.
    ctx.waitUntil(
      sweepWatchlist(env)
        .then(async (swept) => {
          const config = await getCfOne(env);
          if (!config?.apiToken) return { swept, synced: 0, failed: 0, apps: 0 };
          const r = await syncLists(env, config);
          // The Access-app mirror refreshes on its configured cadence; a
          // failed pull keeps the last good snapshot.
          const apps = !(await accessAppsSyncDue(env))
            ? 0
            : await syncAccessApps(env, config).then((a) => a.synced, (err) => {
                console.error(JSON.stringify({ event: "cfone_access_apps_failed", error: String(err) }));
                return -1;
              });
          return { swept, synced: r.synced.length, failed: Object.keys(r.failed).length, apps };
        })
        .then(
          (r) => (r.swept > 0 || r.synced > 0 || r.failed > 0 || r.apps > 0) && console.log(JSON.stringify({ event: "cfone_sync", ...r })),
          (err) => console.error(JSON.stringify({ event: "cfone_sync_failed", error: String(err) }))
        )
    );
    // Shared Signals: retry SET deliveries that failed earlier (lib/ssf.ts).
    ctx.waitUntil(
      drainSsfOutbox(env).then(
        (r) => (r.sent > 0 || r.failed > 0) && console.log(JSON.stringify({ event: "ssf_drain", ...r })),
        (err) => console.error(JSON.stringify({ event: "ssf_drain_failed", error: String(err) }))
      )
    );
    // Daily whole-database snapshot when the optional R2 binding is set (docs/dr.md).
    ctx.waitUntil(
      snapshotToR2(env).then(
        (r) => r.written && console.log(JSON.stringify({ event: "backup_snapshot", key: r.written })),
        (err) => console.error(JSON.stringify({ event: "backup_snapshot_failed", error: String(err) }))
      )
    );
  },
} satisfies ExportedHandler<Env>;
