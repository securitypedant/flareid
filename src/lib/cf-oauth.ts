import type { Env } from "../env.js";
import { getSetting } from "./settings.js";
import { sealMaybe, unsealMaybe } from "./sealed.js";
import { randomToken } from "./tokens.js";

/**
 * "Connect with Cloudflare": the Cloudflare One connection authorised through
 * Cloudflare's OAuth (dash.cloudflare.com/oauth2) instead of a pasted API
 * token. The administrator approves FlareID's OAuth client on Cloudflare's
 * consent screen, picks the account, and FlareID keeps a refresh token -
 * sealed, like the API token - from which it mints short-lived access tokens.
 *
 * Every Cloudflare call still goes through cfApi with config.apiToken:
 * getCfOne hands it the current OAuth access token when the connection is
 * OAuth, so nothing downstream knows or cares which kind it is.
 *
 * The OAuth client itself (id + secret) is registered per deployment, because
 * its redirect URL is this instance's hostname: the CF_OAUTH_CLIENT_ID /
 * CF_OAUTH_CLIENT_SECRET vars, else the pair saved from the console.
 */

export const CF_OAUTH_AUTHORIZE = "https://dash.cloudflare.com/oauth2/auth";
export const CF_OAUTH_TOKEN = "https://dash.cloudflare.com/oauth2/token";
export const CF_OAUTH_REVOKE = "https://dash.cloudflare.com/oauth2/revoke";

/**
 * What the connection needs, as Cloudflare names the scopes (the client must
 * be allowed every one): Access login methods, SCIM, groups, apps and
 * policies; Zero Trust (Gateway lists, risk scores); the Access organization
 * (team domain); account settings (finding the account); the risk engine's
 * sources (intel, Access logs, analytics, Zero Trust PII); and a refresh token.
 */
export const CF_OAUTH_SCOPES = [
  "access-idp.write",
  "access-population.write",
  "access-group.write",
  // The account-level scope. Cloudflare has a zone-level one with the very
  // same name (zone-access.write), which FlareID does not use. Write covers
  // reading; access.read is not asked for because the dashboard's scope
  // picker offers only its zone-level twin under that name.
  "access.write",
  "teams.write",
  "teams.read",
  "access-acct.write",
  "account-settings.read",
  // Risk-engine sources: Cloudflare threat intelligence (IP reputation),
  // Access authentication logs, Gateway activity through analytics, and the
  // user identity in Zero Trust logs.
  "intel.read",
  "access-audit-log.read",
  "account-analytics.read",
  "teams-pii.read",
  // Threats: find FlareID's zone, keep its WAF custom rule (challenge mode)
  // or IP Access Rules (block mode), and switch on IP Access Rules for the
  // LDAP Spectrum app.
  "zone.read",
  "zone-waf.write",
  "firewall-services.write",
  "zone-settings.write",
  // Access applications that protect a Worker directly have no hostname of
  // their own: the Worker's Custom Domain or workers.dev address is read for
  // the launch link.
  // Metadata Read is the narrowest Workers scope, and the one the dashboard's
  // scope picker offers (it has no plain "Workers Scripts Read").
  "workers-scripts.metadata_read",
  "offline_access",
];

/**
 * Each scope under Cloudflare's own name and category (GET /oauth/scopes), as
 * the OAuth client's scope picker shows them. The id is what the API and
 * Cloudflare's error messages use.
 */
export const CF_OAUTH_SCOPE_GROUPS: { title: string; scopes: [id: string, name: string][] }[] = [
  {
    title: "Cloudflare One / Zero Trust",
    scopes: [
      ["access.write", "Access: Apps and Policies Write"],
      ["access-audit-log.read", "Access: Audit Logs Read"],
      ["access-group.write", "Access: Groups Write"],
      ["access-idp.write", "Access: Identity Providers Write"],
      ["access-acct.write", "Access: Organizations, Identity Providers, and Groups Write"],
      ["access-population.write", "Access: SCIM Population Write"],
      ["teams.read", "Zero Trust Read"],
      ["teams.write", "Zero Trust Write"],
      ["teams-pii.read", "Zero Trust: PII Read"],
    ],
  },
  { title: "Account & Billing", scopes: [["account-settings.read", "Account Settings Read"]] },
  {
    title: "Analytics & Logs",
    scopes: [
      ["account-analytics.read", "Account Analytics Read"],
      ["intel.read", "Intel Read"],
    ],
  },
  {
    title: "App Security",
    scopes: [
      ["firewall-services.write", "Firewall Services Write"],
      ["zone-waf.write", "Zone WAF Write"],
    ],
  },
  { title: "Developer Platform", scopes: [["workers-scripts.metadata_read", "Workers: Metadata Read"]] },
  {
    title: "DNS & Zones",
    scopes: [
      ["zone.read", "Zone Read"],
      ["zone-settings.write", "Zone Settings Write"],
    ],
  },
];

/** The dashboard name of a scope id, when FlareID asks for it. */
export function cfOAuthScopeName(id: string): string | undefined {
  for (const g of CF_OAUTH_SCOPE_GROUPS) for (const [sid, name] of g.scopes) if (sid === id) return name;
  return undefined;
}

const STATE_TTL_S = 600;
/** Refresh this long before the access token's stated expiry. */
const REFRESH_EARLY_MS = 120_000;

export function cfOAuthRedirectUri(issuer: string): string {
  return `${issuer.replace(/\/$/, "")}/admin/integrations/cf-one/oauth/callback`;
}

export async function cfOAuthClient(env: Env): Promise<{ clientId: string; clientSecret: string; fromEnv: boolean } | null> {
  if (env.CF_OAUTH_CLIENT_ID && env.CF_OAUTH_CLIENT_SECRET) return { clientId: env.CF_OAUTH_CLIENT_ID.trim(), clientSecret: env.CF_OAUTH_CLIENT_SECRET.trim(), fromEnv: true };
  const clientId = ((await getSetting(env, "cfone.oauth_client_id")) ?? "").trim();
  const clientSecret = ((await unsealMaybe(env, await getSetting(env, "cfone.oauth_client_secret"))) ?? "").trim();
  return clientId && clientSecret ? { clientId, clientSecret, fromEnv: false } : null;
}

async function putSettings(env: Env, pairs: [string, string][]): Promise<void> {
  const now = new Date().toISOString();
  await env.DB.batch(pairs.map(([k, v]) => env.DB.prepare("INSERT INTO idp_settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at").bind(k, v, now)));
}

/** Saves the OAuth client registered in Cloudflare; an empty secret keeps the stored one. */
export async function saveCfOAuthClient(env: Env, input: { clientId: string; clientSecret?: string }): Promise<void> {
  const pairs: [string, string][] = [["cfone.oauth_client_id", input.clientId.trim()]];
  if (input.clientSecret?.trim()) pairs.push(["cfone.oauth_client_secret", await sealMaybe(env, input.clientSecret.trim())]);
  if (!input.clientId.trim()) pairs.push(["cfone.oauth_client_secret", ""]);
  await putSettings(env, pairs);
}

function b64url(bytes: ArrayBuffer | Uint8Array): string {
  return btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/**
 * The URL to send the administrator's browser to. State and the PKCE verifier
 * live in KV for ten minutes, bound to the admin who started it, so a callback
 * can be completed once, by them, and only from a flow this instance began.
 */
export async function cfOAuthStartUrl(env: Env, issuer: string, userId: number): Promise<string> {
  const client = await cfOAuthClient(env);
  if (!client) throw new Error("No Cloudflare OAuth client is configured yet.");
  const state = randomToken(24);
  const verifier = randomToken(32);
  const challenge = b64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
  await env.SESSIONS_KV.put(`cfoauth:${state}`, JSON.stringify({ verifier, userId }), { expirationTtl: STATE_TTL_S });
  const url = new URL(CF_OAUTH_AUTHORIZE);
  url.search = new URLSearchParams({
    response_type: "code",
    client_id: client.clientId,
    redirect_uri: cfOAuthRedirectUri(issuer),
    scope: CF_OAUTH_SCOPES.join(" "),
    state,
    code_challenge: challenge,
    code_challenge_method: "S256",
  }).toString();
  return url.toString();
}

interface TokenResponse {
  access_token?: string;
  refresh_token?: string;
  expires_in?: number;
  error?: string;
  error_description?: string;
}

async function tokenRequest(env: Env, params: Record<string, string>): Promise<TokenResponse & { access_token: string }> {
  const client = await cfOAuthClient(env);
  if (!client) throw new Error("No Cloudflare OAuth client is configured.");
  const res = await fetch(CF_OAUTH_TOKEN, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
    // client_secret_post, as the client is registered.
    body: new URLSearchParams({ ...params, client_id: client.clientId, client_secret: client.clientSecret }),
    signal: AbortSignal.timeout(8000),
  });
  const body = (await res.json().catch(() => ({}))) as TokenResponse;
  if (!res.ok || !body.access_token) throw new Error(`Cloudflare refused the token request: ${body.error_description || body.error || `HTTP ${res.status}`}`);
  return body as TokenResponse & { access_token: string };
}

async function storeTokens(env: Env, t: TokenResponse & { access_token: string }): Promise<void> {
  const pairs: [string, string][] = [
    ["cfone.auth", "oauth"],
    ["cfone.oauth_access", await sealMaybe(env, t.access_token)],
    ["cfone.oauth_expires", String(Date.now() + (t.expires_in ?? 3600) * 1000)],
  ];
  // Refresh tokens may rotate; a response without one keeps the current one.
  if (t.refresh_token) pairs.push(["cfone.oauth_refresh", await sealMaybe(env, t.refresh_token)]);
  await putSettings(env, pairs);
}

async function cfGet<T>(token: string, path: string): Promise<T> {
  const res = await fetch(`https://api.cloudflare.com/client/v4${path}`, { headers: { Authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(8000) });
  const body = (await res.json().catch(() => ({}))) as { success?: boolean; result?: T; errors?: { message: string }[] };
  if (!res.ok || !body.success) throw new Error(body.errors?.map((e) => e.message).join("; ") || `HTTP ${res.status}`);
  return body.result as T;
}

/**
 * Finishes the flow: checks state (and that the same admin returns), swaps the
 * code for tokens, then finds the account the administrator granted and its
 * Zero Trust team name. Returns what it saved so the caller can audit it.
 */
export async function cfOAuthComplete(env: Env, issuer: string, userId: number, code: string, state: string): Promise<{ accountId: string; accountName: string; team: string; accounts: number }> {
  const raw = state ? await env.SESSIONS_KV.get(`cfoauth:${state}`) : null;
  if (!raw) throw new Error("This sign-in to Cloudflare expired or was already used. Start again.");
  await env.SESSIONS_KV.delete(`cfoauth:${state}`);
  const saved = JSON.parse(raw) as { verifier: string; userId: number };
  if (saved.userId !== userId) throw new Error("This sign-in to Cloudflare was started by someone else.");
  if (!code) throw new Error("Cloudflare did not return an authorisation code.");

  const tokens = await tokenRequest(env, { grant_type: "authorization_code", code, redirect_uri: cfOAuthRedirectUri(issuer), code_verifier: saved.verifier });
  const accounts = await cfGet<{ id: string; name: string }[]>(tokens.access_token, "/accounts?per_page=50");
  if (!accounts.length) throw new Error("The connection was approved, but no Cloudflare account was granted. Approve it again and pick an account.");
  // Keep the current account if it is among those granted; otherwise the first.
  const current = ((await getSetting(env, "cfone.account_id")) ?? "").trim();
  const account = accounts.find((a) => a.id === current) ?? accounts[0]!;
  let team = ((await getSetting(env, "cfone.team")) ?? "").trim();
  if (!team || account.id !== current) {
    try {
      const org = await cfGet<{ auth_domain?: string }>(tokens.access_token, `/accounts/${account.id}/access/organizations`);
      team = (org.auth_domain ?? "").replace(/\.cloudflareaccess\.com$/, "") || team;
    } catch {
      // No Zero Trust organization yet: the team name can be typed in later.
    }
  }
  await storeTokens(env, tokens);
  await putSettings(env, [["cfone.account_id", account.id], ["cfone.team", team]]);
  return { accountId: account.id, accountName: account.name, team, accounts: accounts.length };
}

/**
 * A usable access token for an OAuth connection, refreshed when it is close to
 * expiry; "" when there is none or the refresh fails (cfOneReady then reads
 * the connection as not ready, and callers fail soft as for a bad API token).
 */
export async function cfOAuthAccessToken(env: Env, s: Map<string, string>): Promise<string> {
  const access = ((await unsealMaybe(env, s.get("cfone.oauth_access"))) ?? "").trim();
  if (access && Number(s.get("cfone.oauth_expires") ?? 0) - REFRESH_EARLY_MS > Date.now()) return access;
  const refresh = ((await unsealMaybe(env, s.get("cfone.oauth_refresh"))) ?? "").trim();
  if (!refresh) return "";
  try {
    const t = await tokenRequest(env, { grant_type: "refresh_token", refresh_token: refresh });
    await storeTokens(env, t);
    return t.access_token;
  } catch (e) {
    console.warn("cf-oauth: refresh failed", e instanceof Error ? e.message : e);
    return "";
  }
}

/** Ends an OAuth connection: revokes the refresh token at Cloudflare (best effort) and forgets the tokens. The account id and team stay. */
export async function cfOAuthDisconnect(env: Env): Promise<void> {
  const refresh = ((await unsealMaybe(env, await getSetting(env, "cfone.oauth_refresh"))) ?? "").trim();
  const client = await cfOAuthClient(env);
  if (refresh && client) {
    await fetch(CF_OAUTH_REVOKE, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ token: refresh, token_type_hint: "refresh_token", client_id: client.clientId, client_secret: client.clientSecret }),
      signal: AbortSignal.timeout(5000),
    }).catch(() => undefined);
  }
  await putSettings(env, [["cfone.auth", "token"], ["cfone.oauth_access", ""], ["cfone.oauth_refresh", ""], ["cfone.oauth_expires", "0"]]);
}
