import { z } from "@hono/zod-openapi";
import { apiCtx, ServiceError } from "../services/context.js";
import { assertMayTouchUser } from "../services/guards.js";
import { accessLogoutDomain } from "../lib/access-logout.js";
import { setAccessLogout, ACCESS_APPS_SYNC_HOURS, accessAppsSyncHours, configureAccessApp, enabledListSyncs, flagUser, getCfOne, grantHints, LIST_SYNCS, listAccessApps, listSyncStatus, saveCfOne, setEnabledListSyncs, sweepWatchlist, syncAccessApps, syncLists, unflagUser, watchlist } from "../lib/cfone.js";
import { logAudit } from "../lib/audit.js";
import { cfOAuthClient, cfOAuthDisconnect, saveCfOAuthClient } from "../lib/cf-oauth.js";
import { setupAccessLogin } from "../lib/cf-setup.js";
import { cfOneClearCaches, cfOneReady } from "../lib/cfone.js";
import { auditActor } from "../lib/api-auth.js";
import { getSetting, setSetting } from "../lib/settings.js";
import { defineRoute, notFound, param, readJson, type ApiContext } from "./openapi.js";
import type { UserRow } from "../lib/types.js";

/**
 * The Cloudflare One (Zero Trust) connection: account id + API token + the
 * Access tenant, the reusable-list syncs it drives, and the risk watchlist it
 * feeds. The console's Integrations -> Cloudflare One page.
 */

const CfOneSchema = z
  .object({
    configured: z.boolean(),
    account_id: z.string().openapi({ description: "The Cloudflare account Zero Trust lives in." }),
    team: z.string().openapi({ description: "Zero Trust team name - the Access tenant https://{team}.cloudflareaccess.com." }),
    access_aud: z.string().openapi({ description: "AUD tag of the Access application protecting the admin console; empty disables the JWT check." }),
    access_logout: z.boolean().openapi({ description: "Sign-out also ends the Cloudflare Access session (https://{team}.cloudflareaccess.com/cdn-cgi/access/logout), since Access takes no part in OIDC logout. Needs `team`." }),
    api_token_set: z.boolean().openapi({ description: "Whether an API token is stored; the token itself is never returned." }),
    auth: z.enum(["token", "oauth"]).openapi({ description: "How FlareID reaches Cloudflare: a pasted API token, or Connect with Cloudflare (OAuth, made in the console)." }),
    oauth_client_id: z.string().openapi({ description: "The Cloudflare OAuth client used by Connect with Cloudflare; empty when none. Its secret is never returned." }),
    lists: z.array(z.string()).openapi({ description: "The list syncs that run (see /sync for per-group syncs)." }),
    list_status: z.array(z.object({ key: z.string(), cf_list_id: z.string(), kind: z.string(), item_count: z.number(), synced_at: z.string().nullable() })),
    watchlist: z.array(z.object({ user_id: z.number(), upn: z.string(), reason: z.string(), source: z.string(), flagged_at: z.string(), expires_at: z.string().nullable() })),
    apps_sync_hours: z.number().openapi({ description: "How often the scheduled pull refreshes the Access-app mirror (1, 2, 6, 12 or 24 hours)." }),
  })
  .openapi("CloudflareOne");

async function cfOneJson(env: ApiContext["env"]) {
  const config = await getCfOne(env);
  return {
    configured: Boolean(config),
    account_id: config?.accountId ?? "",
    team: config?.team ?? "",
    access_aud: config?.accessAud ?? "",
    access_logout: (await getSetting(env, "cfone.access_logout")) === "true",
    api_token_set: Boolean(config?.apiToken),
    auth: config?.auth ?? "token",
    oauth_client_id: (await cfOAuthClient(env))?.clientId ?? "",
    lists: [...(await enabledListSyncs(env))],
    list_status: await listSyncStatus(env),
    watchlist: await watchlist(env),
    apps_sync_hours: await accessAppsSyncHours(env),
  };
}

defineRoute(
  { method: "get", path: "/api/v1/integrations/cloudflare-one", tag: "Cloudflare One", permission: "cfone:read", summary: "Read the Cloudflare One connection and sync status", response: CfOneSchema },
  async (c) => c.json(await cfOneJson(c.env))
);

defineRoute(
  {
    method: "put",
    path: "/api/v1/integrations/cloudflare-one/oauth-client",
    tag: "Cloudflare One",
    permission: "cfone:write",
    summary: "Set the Cloudflare OAuth client for Connect with Cloudflare",
    description:
      "The OAuth client registered in the Cloudflare dashboard (Manage Account -> OAuth clients) with redirect URL `{issuer}/admin/integrations/cf-one/oauth/callback`. The connection itself is made in the console, because an administrator has to approve it on Cloudflare's consent screen. An omitted or empty `client_secret` keeps the stored one; an empty `client_id` removes the client. `CF_OAUTH_CLIENT_ID` / `CF_OAUTH_CLIENT_SECRET` variables on the Worker override it.",
    body: z.object({ client_id: z.string(), client_secret: z.string().optional() }),
    response: z.object({ ok: z.literal(true), client_id: z.string() }),
  },
  async (c) => {
    const body = await readJson<{ client_id: string; client_secret?: string }>(c);
    await saveCfOAuthClient(c.env, { clientId: String(body.client_id ?? ""), clientSecret: body.client_secret });
    await logAudit(c.env, auditActor(c.get("apiActor")), "cfone.oauth_client_saved", "cloudflare-one", undefined, c.req.raw);
    return c.json({ ok: true as const, client_id: (await cfOAuthClient(c.env))?.clientId ?? "" });
  }
);

defineRoute(
  {
    method: "delete",
    path: "/api/v1/integrations/cloudflare-one/oauth",
    tag: "Cloudflare One",
    permission: "cfone:write",
    summary: "Disconnect Connect with Cloudflare",
    description: "Revokes the OAuth refresh token at Cloudflare and forgets the tokens. The account id, team and anything set up through the connection stay; a stored API token takes over if there is one.",
    response: z.object({ ok: z.literal(true) }),
  },
  async (c) => {
    await cfOAuthDisconnect(c.env);
    cfOneClearCaches();
    await logAudit(c.env, auditActor(c.get("apiActor")), "cfone.oauth_disconnected", "cloudflare-one", undefined, c.req.raw);
    return c.json({ ok: true as const });
  }
);

defineRoute(
  {
    method: "post",
    path: "/api/v1/integrations/cloudflare-one/access-login",
    tag: "Cloudflare One",
    permission: "cfone:write",
    summary: "Add FlareID as a Zero Trust login method, with SCIM",
    description:
      "Over the Cloudflare One connection: creates (or updates) the OIDC client Access signs in through, adds FlareID as an OpenID Connect login method in Zero Trust with SCIM provisioning on, and points a SCIM target named Cloudflare Access at it. Running it again converges: the client secret is rotated and handed to Cloudflare in the same step. Needs the account id, credential and team name. `scim` is `configured` when the SCIM target was (re)written, `kept` when Cloudflare returned no new secret and the existing target stays, `missing` when there is no secret and no target.",
    response: z.object({ ok: z.literal(true), client_id: z.string(), idp_id: z.string(), created: z.boolean(), scim: z.enum(["configured", "kept", "missing"]) }),
  },
  async (c) => {
    const config = await getCfOne(c.env);
    if (!cfOneReady(config)) throw new ServiceError(400, "Connect the Zero Trust account first (account id and credential).");
    let result;
    try {
      result = await setupAccessLogin(c.env, config!, c.env.ISSUER_URL);
    } catch (e) {
      throw new ServiceError(400, e instanceof Error ? e.message : String(e));
    }
    await logAudit(c.env, auditActor(c.get("apiActor")), "cfone.access_login_setup", "cloudflare-one", { ...result }, c.req.raw);
    return c.json({ ok: true as const, ...result });
  }
);

defineRoute(
  {
    method: "put",
    path: "/api/v1/integrations/cloudflare-one/access-logout",
    tag: "Cloudflare One",
    permission: "cfone:write",
    summary: "Sign people out of Cloudflare Access too",
    description:
      "Cloudflare Access takes no part in OIDC logout, so an Access session outlives FlareID's and signs the person straight back in. With this on, sign-out (`POST /logout`) ends by sending the browser through `https://{team}.cloudflareaccess.com/cdn-cgi/access/logout`, back to FlareID's sign-in page. Changes only the switch and, when given, the team name; the rest of the Cloudflare One connection is untouched. A `CF_TEAM_DOMAIN` variable on the Worker overrides it.",
    body: z.object({
      enabled: z.boolean(),
      team: z.string().optional().openapi({ description: "Zero Trust team name, from https://{team}.cloudflareaccess.com. Required to switch on unless already saved." }),
    }),
    response: z.object({ ok: z.literal(true), enabled: z.boolean(), team: z.string(), logout_url: z.string().openapi({ description: "The Access logout sign-out passes through; empty when off." }) }),
  },
  async (c) => {
    const body = await readJson<{ enabled: boolean; team?: string }>(c);
    const team = body.team !== undefined ? String(body.team).trim().toLowerCase() : ((await getSetting(c.env, "cfone.team")) ?? "").trim();
    if (body.team !== undefined && team && !/^[a-z0-9-]+$/.test(team)) throw new ServiceError(400, "team is the bare team name (yourteam), not a URL.");
    if (body.enabled && !team) throw new ServiceError(400, "Switching this on needs the Zero Trust team name (team).");
    await setAccessLogout(c.env, { enabled: body.enabled === true, ...(body.team !== undefined ? { team } : {}) });
    await logAudit(c.env, auditActor(c.get("apiActor")), "cfone.access_logout", "cloudflare-one", { enabled: body.enabled === true, team }, c.req.raw);
    const domain = await accessLogoutDomain(c.env);
    return c.json({ ok: true as const, enabled: body.enabled === true, team, logout_url: domain ? `https://${domain}/cdn-cgi/access/logout` : "" });
  }
);

defineRoute(
  {
    method: "put",
    path: "/api/v1/integrations/cloudflare-one",
    tag: "Cloudflare One",
    permission: "cfone:write",
    summary: "Configure the Cloudflare One connection",
    description:
      "An empty `api_token` keeps the stored one; `lists` names the reusable-list syncs to run (risk-high, risk-medium, risk-low, deprovisioned, managed-domains, auth-fail-ips). Clearing `account_id` disconnects and stops the Access-JWT check.",
    body: z.object({
      account_id: z.string().openapi({ description: "Empty disconnects." }),
      api_token: z.string().optional().openapi({ description: "Zero Trust Read/Write token; omit to keep the stored one." }),
      team: z.string().optional(),
      access_aud: z.string().optional(),
      access_logout: z.boolean().optional(),
      lists: z.array(z.enum([...LIST_SYNCS.map((l) => l.key), "watchlist"] as unknown as [string, ...string[]])).optional().openapi({ description: "List syncs to run. `watchlist` (the old single list) still works and means the three risk lists." }),
      apps_sync_hours: z.number().optional().openapi({ description: "Access-app pull cadence: 1, 2, 6, 12 or 24 hours." }),
    }),
    response: CfOneSchema,
  },
  async (c) => {
    const body = await readJson<{ account_id?: string; api_token?: string; team?: string; access_aud?: string; access_logout?: boolean; lists?: string[]; apps_sync_hours?: number }>(c);
    if (body.access_logout && !String(body.team ?? "").trim()) throw new ServiceError(400, "access_logout needs the Zero Trust team name (team).");
    const current = await getCfOne(c.env);
    await saveCfOne(c.env, {
      accountId: String(body.account_id ?? "").trim(),
      apiToken: body.api_token?.trim() || undefined,
      team: String(body.team ?? "").trim(),
      accessAud: String(body.access_aud ?? "").trim(),
      accessLogout: body.access_logout,
    });
    if (body.lists) await setEnabledListSyncs(c.env, body.lists);
    if (body.apps_sync_hours !== undefined) {
      if (!(ACCESS_APPS_SYNC_HOURS as readonly number[]).includes(body.apps_sync_hours)) throw new ServiceError(400, `apps_sync_hours must be one of ${ACCESS_APPS_SYNC_HOURS.join(", ")}.`);
      await setSetting(c.env, "cfone.apps_sync_hours", String(body.apps_sync_hours));
    }
    await logAudit(c.env, auditActor(c.get("apiActor")), "cfone.configured", current?.accountId ?? "cloudflare-one", undefined, c.req.raw);
    return c.json(await cfOneJson(c.env));
  }
);

defineRoute(
  {
    method: "patch",
    path: "/api/v1/integrations/cloudflare-one",
    tag: "Cloudflare One",
    permission: "cfone:write",
    summary: "Change part of the Cloudflare One connection",
    description:
      "Only the fields supplied change; everything else keeps its value (PUT replaces the whole connection). `account_id: \"\"` still disconnects; an empty or missing `api_token` keeps the stored one. Setting `team` + `access_aud` turns on the admin-console Access check, which then refuses console requests that don't come through that Access application.",
    body: z.object({
      account_id: z.string().optional(),
      api_token: z.string().optional(),
      team: z.string().optional(),
      access_aud: z.string().optional(),
      access_logout: z.boolean().optional(),
      lists: z.array(z.enum([...LIST_SYNCS.map((l) => l.key), "watchlist"] as unknown as [string, ...string[]])).optional().openapi({ description: "List syncs to run. `watchlist` (the old single list) still works and means the three risk lists." }),
      apps_sync_hours: z.number().optional(),
    }),
    response: CfOneSchema,
  },
  async (c) => {
    const body = await readJson<{ account_id?: string; api_token?: string; team?: string; access_aud?: string; access_logout?: boolean; lists?: string[]; apps_sync_hours?: number }>(c);
    const stored = async (k: string) => ((await getSetting(c.env, k)) ?? "").trim();
    const accountId = body.account_id !== undefined ? String(body.account_id).trim() : await stored("cfone.account_id");
    const team = body.team !== undefined ? String(body.team).trim() : await stored("cfone.team");
    const accessAud = body.access_aud !== undefined ? String(body.access_aud).trim() : await stored("cfone.access_aud");
    const accessLogout = body.access_logout ?? (await stored("cfone.access_logout")) === "true";
    if (accessLogout && !team) throw new ServiceError(400, "access_logout needs the Zero Trust team name (team).");
    if (body.apps_sync_hours !== undefined && !(ACCESS_APPS_SYNC_HOURS as readonly number[]).includes(body.apps_sync_hours)) {
      throw new ServiceError(400, `apps_sync_hours must be one of ${ACCESS_APPS_SYNC_HOURS.join(", ")}.`);
    }
    await saveCfOne(c.env, { accountId, apiToken: body.api_token?.trim() || undefined, team, accessAud, accessLogout });
    if (body.lists) await setEnabledListSyncs(c.env, body.lists);
    if (body.apps_sync_hours !== undefined) await setSetting(c.env, "cfone.apps_sync_hours", String(body.apps_sync_hours));
    await logAudit(c.env, auditActor(c.get("apiActor")), "cfone.configured", accountId || "cloudflare-one", { fields: Object.keys(body) }, c.req.raw);
    return c.json(await cfOneJson(c.env));
  }
);

defineRoute(
  {
    method: "post",
    path: "/api/v1/integrations/cloudflare-one/sync",
    tag: "Cloudflare One",
    permission: "cfone:write",
    summary: "Run the list sync now",
    description: "Also runs the watchlist sweep (lapsed flags drop out). The scheduled job does the same on its own cadence.",
    response: z.object({ synced: z.array(z.string()), failed: z.record(z.string(), z.string()), swept: z.number() }),
  },
  async (c) => {
    const config = await getCfOne(c.env);
    if (!config?.apiToken) throw new ServiceError(400, "Cloudflare One is not configured: set the account id and API token first.");
    const result = await syncLists(c.env, config);
    const swept = await sweepWatchlist(c.env);
    await logAudit(c.env, auditActor(c.get("apiActor")), "cfone.synced", "cloudflare-one", { synced: result.synced.length, failed: Object.keys(result.failed).length }, c.req.raw);
    return c.json({ ...result, swept });
  }
);

defineRoute(
  {
    method: "put",
    path: "/api/v1/users/{username}/watch",
    tag: "Cloudflare One",
    permission: "cfone:write",
    summary: "Flag a user on the risk watchlist",
    description: "The watchlist is a system group whose member emails Cloudflare One can consume (list sync or a SCIM target). `ttl_hours` 0 means the flag stays until cleared.",
    body: z.object({ reason: z.string(), ttl_hours: z.number().optional() }),
    errors: [404],
    response: z.object({ ok: z.literal(true), watched: z.literal(true) }),
  },
  async (c) => {
    const user = await c.env.DB.prepare("SELECT * FROM users WHERE username = ?").bind(param(c, "username").toLowerCase()).first<UserRow>();
    if (!user) return notFound(c, `No user "${param(c, "username").toLowerCase()}".`);
    await assertMayTouchUser(apiCtx(c), user.id);
    const body = await readJson<{ reason?: string; ttl_hours?: number }>(c);
    if (!body.reason?.trim()) throw new ServiceError(400, "A reason is required.");
    await flagUser(c.env, user.id, body.reason.trim().slice(0, 300), "manual", Math.max(0, body.ttl_hours ?? 0));
    await logAudit(c.env, auditActor(c.get("apiActor")), "cfone.user_flagged", user.upn, { reason: body.reason.trim().slice(0, 300) }, c.req.raw);
    return c.json({ ok: true, watched: true });
  }
);

defineRoute(
  {
    method: "delete",
    path: "/api/v1/users/{username}/watch",
    tag: "Cloudflare One",
    permission: "cfone:write",
    summary: "Clear a user from the risk watchlist",
    errors: [404],
    response: z.object({ ok: z.literal(true), watched: z.literal(false) }),
  },
  async (c) => {
    const user = await c.env.DB.prepare("SELECT * FROM users WHERE username = ?").bind(param(c, "username").toLowerCase()).first<UserRow>();
    if (!user) return notFound(c, `No user "${param(c, "username").toLowerCase()}".`);
    await assertMayTouchUser(apiCtx(c), user.id);
    await unflagUser(c.env, user.id);
    await logAudit(c.env, auditActor(c.get("apiActor")), "cfone.user_unflagged", user.upn, undefined, c.req.raw);
    return c.json({ ok: true, watched: false });
  }
);


const CfAccessAppSchema = z
  .object({
    id: z.number(),
    cf_app_id: z.string().openapi({ description: "The application's UUID in the Cloudflare account." }),
    name: z.string(),
    type: z.string().openapi({ description: "The Access application type: self_hosted, saas, ssh, bookmark, ..." }),
    hostname: z.string().openapi({ description: "Launch target - the app's first self-hosted domain (or domain)." }),
    granting_group_id: z.number().nullable().openapi({ description: "Static group whose membership grants this app; Access policies should Include it." }),
    grant_hint: z.array(z.string()).openapi({ description: "FlareID group names the app's Allow policies selected at last sync." }),
    requestable: z.boolean(),
    synced_at: z.string(),
  })
  .openapi("CloudflareAccessApp");

const accessAppJson = (r: Awaited<ReturnType<typeof listAccessApps>>[number]) => ({
  id: r.id,
  cf_app_id: r.cf_app_id,
  name: r.name,
  type: r.type,
  hostname: r.hostname,
  granting_group_id: r.granting_group_id,
  grant_hint: grantHints(r),
  requestable: Boolean(r.requestable),
  synced_at: r.synced_at,
});

defineRoute(
  {
    method: "get",
    path: "/api/v1/integrations/cloudflare-one/access-apps",
    tag: "Cloudflare One",
    permission: "cfone:read",
    summary: "List synced Cloudflare Access applications",
    description: "Read-only mirror of the account's Access apps and their granting-group mapping. Sync fills the list; PATCH maps an app to the group whose membership grants it.",
    response: z.object({ access_apps: z.array(CfAccessAppSchema) }),
  },
  async (c) => c.json({ access_apps: (await listAccessApps(c.env)).map(accessAppJson) })
);

defineRoute(
  {
    method: "post",
    path: "/api/v1/integrations/cloudflare-one/access-apps/sync",
    tag: "Cloudflare One",
    permission: "cfone:write",
    summary: "Pull Access applications from Cloudflare now",
    description: "Upserts the mirror from GET /access/apps plus each app's policies; granting mappings and requestable flags survive. Apps that vanished upstream are removed along with their pending requests.",
    errors: [400],
    response: z.object({ synced: z.number(), removed: z.number() }),
  },
  async (c) => {
    const config = await getCfOne(c.env);
    if (!config?.apiToken) throw new ServiceError(400, "Cloudflare One is not configured: set the account id and API token first.");
    const result = await syncAccessApps(c.env, config);
    await logAudit(c.env, auditActor(c.get("apiActor")), "cfone.access_apps_synced", "cloudflare-one", { synced: result.synced, removed: result.removed }, c.req.raw);
    return c.json(result);
  }
);

defineRoute(
  {
    method: "patch",
    path: "/api/v1/integrations/cloudflare-one/access-apps/{id}",
    tag: "Cloudflare One",
    permission: "cfone:write",
    summary: "Map an Access app to its granting group",
    description: "The granting group must be static and non-system - approving a request is a manual membership write. `requestable` needs a granting group; clearing the group drops requestable.",
    body: z.object({
      granting_group_id: z.number().nullable().optional().openapi({ description: "Null unmaps the app (and drops requestable)." }),
      requestable: z.boolean().optional(),
    }),
    errors: [400, 404],
    response: CfAccessAppSchema,
  },
  async (c) => {
    const id = Number(param(c, "id"));
    const current = await c.env.DB.prepare("SELECT * FROM cf_access_apps WHERE id = ?").bind(id).first<{ granting_group_id: number | null; requestable: number }>();
    if (!current) return notFound(c, `No synced Access application ${id}.`);
    const body = await readJson<{ granting_group_id?: number | null; requestable?: boolean }>(c);
    const gid = body.granting_group_id === undefined ? current.granting_group_id : body.granting_group_id;
    const app = await configureAccessApp(c.env, id, gid, body.requestable ?? Boolean(current.requestable));
    await logAudit(c.env, auditActor(c.get("apiActor")), "cfone.access_app_configured", app.name, { granting_group_id: app.granting_group_id, requestable: app.requestable }, c.req.raw);
    return c.json(accessAppJson(app));
  }
);
