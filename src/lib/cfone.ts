import { createRemoteJWKSet, jwtVerify, type JWTPayload } from "jose";
import type { Env } from "../env.js";
import { ServiceError } from "../services/context.js";
import { getSetting, setSetting } from "./settings.js";
import { adminRoleGroupIds } from "./admin-roles.js";
import { resolveGroupMemberUserIds } from "./groups.js";
import type { GroupRow } from "./types.js";
import { timed, recordEvent } from "./metrics.js";
import { sealMaybe, unsealMaybe } from "./sealed.js";
import { cfOAuthAccessToken } from "./cf-oauth.js";

/**
 * Cloudflare One (Zero Trust) integrations.
 *
 * One connection per instance - a Cloudflare account id plus an API token with
 * Zero Trust Read/Write - feeds four things:
 *
 *  - Access JWT verification for the admin plane: when the deployment sits
 *    behind Cloudflare Access, /admin requires the CF_Authorization JWT minted
 *    for the configured application, so hitting the Worker origin directly
 *    cannot skip the front door.
 *  - Device-cert posture: an authentication policy can require a verified WARP
 *    device certificate (request.cf.tlsClientAuth) for sign-in.
 *  - User risk score: policies can cap the ZT risk level at sign-in, and user
 *    pages show the current level (GET /zt_risk_scoring/{user_id}).
 *  - Reusable list sync: gateway/lists kept in step with directory data -
 *    group member emails, the risk watchlist, deprovisioned users, managed
 *    domains, and source IPs with repeated sign-in failures.
 *
 * The token lives in idp_settings like other integration secrets
 * (scim_targets.secret). Every outbound call funnels through cfApi so status
 * is recorded and failures fail soft - a Cloudflare outage must not lock
 * people out of sign-in.
 */

const CF_API = "https://api.cloudflare.com/client/v4";
const CF_API_TIMEOUT_MS = 4000;

export interface CfOneConfig {
  accountId: string;
  apiToken: string;
  /** Zero Trust team name - the Access tenant host is https://{team}.cloudflareaccess.com. */
  team: string;
  /** AUD tag of the Access application protecting /admin ("" = JWT check off). */
  accessAud: string;
  /** How apiToken was obtained: a pasted API token, or "Connect with Cloudflare" (lib/cf-oauth.ts). */
  auth: "token" | "oauth";
}

const cfOneCache = new Map<string, { config: CfOneConfig | null; at: number }>();
const CF_CONFIG_TTL_MS = 60_000;

/** Tests reset the database but not these isolate-level caches. */
export function cfOneClearCaches(): void {
  cfOneCache.clear();
  riskCache.clear();
  accessJwks.clear();
}

export async function getCfOne(env: Env): Promise<CfOneConfig | null> {
  const hit = cfOneCache.get("c");
  if (hit && Date.now() - hit.at < CF_CONFIG_TTL_MS) return hit.config;
  const { results } = await env.DB.prepare("SELECT key, value FROM idp_settings WHERE key LIKE 'cfone.%'").all<{ key: string; value: string }>();
  const s = new Map(results.map((r) => [r.key, r.value]));
  const accountId = (s.get("cfone.account_id") ?? "").trim();
  // An OAuth connection hands out its current (refreshed) access token in place of the pasted one.
  const auth = s.get("cfone.auth") === "oauth" ? "oauth" : "token";
  const apiToken = auth === "oauth" ? await cfOAuthAccessToken(env, s) : ((await unsealMaybe(env, s.get("cfone.api_token"))) ?? "").trim();
  const config: CfOneConfig | null = accountId ? { accountId, apiToken, team: (s.get("cfone.team") ?? "").trim(), accessAud: (s.get("cfone.access_aud") ?? "").trim(), auth } : null;
  cfOneCache.set("c", { config, at: Date.now() });
  return config;
}

/** Sign-out chaining through Access (lib/access-logout.ts): the switch and, when given, the team name - nothing else changes. */
export async function setAccessLogout(env: Env, input: { enabled: boolean; team?: string }): Promise<void> {
  const now = new Date().toISOString();
  const pairs: [string, string][] = [["cfone.access_logout", input.enabled ? "true" : "false"]];
  if (input.team !== undefined) pairs.push(["cfone.team", input.team]);
  await env.DB.batch(pairs.map(([k, v]) => env.DB.prepare("INSERT INTO idp_settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at").bind(k, v, now)));
  cfOneCache.delete("c");
}

export async function saveCfOne(env: Env, input: { accountId: string; apiToken?: string; team: string; accessAud: string; accessLogout?: boolean }): Promise<void> {
  const now = new Date().toISOString();
  // A different account (or none) means the Access-app mirror belongs to the
  // old one: drop it and any pending asks rather than leave stale cards and
  // requestable apps pointing at an account we no longer talk to.
  const previous = (await getSetting(env, "cfone.account_id"))?.trim() ?? "";
  if (input.accountId !== previous) {
    await env.DB.batch([
      env.DB.prepare("DELETE FROM access_requests WHERE target_type = 'cfapp'"),
      env.DB.prepare("DELETE FROM cf_access_apps"),
    ]);
  }
  const pairs: [string, string][] = [
    ["cfone.account_id", input.accountId],
    ["cfone.team", input.team],
    ["cfone.access_aud", input.accessAud],
  ];
  // Sign-out chaining through Access's logout (lib/access-logout.ts); unset keeps the stored choice.
  if (input.accessLogout !== undefined) pairs.push(["cfone.access_logout", input.accessLogout ? "true" : "false"]);
  // An empty token keeps the stored one, like the SCIM target secret. A pasted
  // token is a choice of how to connect: it replaces an OAuth connection.
  if (input.apiToken) pairs.push(["cfone.api_token", await sealMaybe(env, input.apiToken)], ["cfone.auth", "token"]);
  await env.DB.batch(pairs.map(([k, v]) => env.DB.prepare("INSERT INTO idp_settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at").bind(k, v, now)));
  cfOneCache.delete("c");
}

/** True when list sync / risk-score pulls have the credential they need. */
export function cfOneReady(config: CfOneConfig | null): boolean {
  return Boolean(config && config.accountId && config.apiToken);
}

export async function cfApi(env: Env, config: CfOneConfig, path: string, init: RequestInit = {}): Promise<{ success: boolean; result?: unknown; errors?: { message: string }[] }> {
  const res = await timed(env, "cf.api", fetch(`${CF_API}${path}`, {
    ...init,
    headers: { Authorization: `Bearer ${config.apiToken}`, "Content-Type": "application/json", ...(init.headers ?? {}) },
    signal: AbortSignal.timeout(CF_API_TIMEOUT_MS),
  }));
  const body = (await res.json()) as { success: boolean; result?: unknown; errors?: { message: string }[] };
  if (!res.ok || !body.success) throw new CfApiError(res.status, body.errors?.map((e) => e.message).join("; ") || `HTTP ${res.status}`);
  return body;
}

export class CfApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

// ---------------------------------------------------------------------------
// Access JWT for the admin plane
// ---------------------------------------------------------------------------

const accessJwks = new Map<string, ReturnType<typeof createRemoteJWKSet>>();

function teamJwks(team: string) {
  let jwks = accessJwks.get(team);
  if (!jwks) {
    jwks = createRemoteJWKSet(new URL(`https://${team}.cloudflareaccess.com/cdn-cgi/access/certs`));
    accessJwks.set(team, jwks);
  }
  return jwks;
}

/**
 * The Access identity for the request, or null when there is none valid. The
 * JWT arrives in the CF_Authorization cookie or the Cf-Access-Jwt-Assertion
 * header (which takes precedence, matching Access's own order).
 */
export async function accessJwtFor(config: CfOneConfig, request: Request): Promise<JWTPayload | null> {
  if (!config.team || !config.accessAud) return null;
  const header = request.headers.get("Cf-Access-Jwt-Assertion");
  const cookie = /(?:^|;\s*)CF_Authorization=([^;]+)/.exec(request.headers.get("Cookie") ?? "")?.[1];
  const token = header || cookie;
  if (!token) return null;
  try {
    const { payload } = await jwtVerify(token, teamJwks(config.team), {
      issuer: `https://${config.team}.cloudflareaccess.com`,
      audience: config.accessAud,
    });
    return payload;
  } catch {
    return null;
  }
}

/** The person's email from a verified Access JWT ("" for service-token clients). */
export function accessJwtEmail(payload: JWTPayload): string {
  return typeof payload.email === "string" ? payload.email : "";
}

// ---------------------------------------------------------------------------
// Device-cert posture
// ---------------------------------------------------------------------------

interface TlsClientAuth {
  certPresented?: string;
  certVerified?: string;
  certSubjectDN?: string;
}

/** The request carries a client certificate Cloudflare verified (a WARP device cert under mTLS). */
export function deviceCertVerified(request: Request): boolean {
  const auth = (request as Request & { cf?: { tlsClientAuth?: TlsClientAuth } }).cf?.tlsClientAuth;
  return auth?.certPresented === "1" && auth?.certVerified === "SUCCESS";
}

// ---------------------------------------------------------------------------
// User risk score
// ---------------------------------------------------------------------------

export type RiskLevel = "info" | "low" | "medium" | "high";
const RISK_ORDER: RiskLevel[] = ["info", "low", "medium", "high"];

export function riskAtMost(level: RiskLevel | undefined, max: string): boolean {
  if (!max || !level) return true;
  return RISK_ORDER.indexOf(level) <= RISK_ORDER.indexOf(max as RiskLevel);
}

export interface RiskScore {
  level: RiskLevel;
  events: { id: string; name: string; risk_level: string; timestamp: string }[];
  fetchedAt: number;
}

// Sign-in and the user page both ask; a short per-isolate cache keeps a burst
// of attempts from becoming a burst of API calls.
const riskCache = new Map<string, { score: RiskScore | null; at: number }>();
const RISK_CACHE_MS = 5 * 60 * 1000;

/**
 * The user's Cloudflare ZT risk level: the Access user row keyed on their
 * email, then zt_risk_scoring/{id}. Null when the integration is off, the user
 * has no Cloudflare identity, or the API fails - callers decide whether a
 * policy's risk cap treats "unknown" as pass (it does: a broken integration
 * must not be an outage).
 */
export async function riskScoreFor(env: Env, config: CfOneConfig, email: string): Promise<RiskScore | null> {
  const key = email.toLowerCase();
  const hit = riskCache.get(key);
  if (hit && Date.now() - hit.at < RISK_CACHE_MS) return hit.score;
  let score: RiskScore | null = null;
  try {
    const users = await cfApi(env, config, `/accounts/${config.accountId}/access/users?email=${encodeURIComponent(key)}`);
    const ztUser = (users.result as { id?: string }[] | undefined)?.[0];
    if (ztUser?.id) {
      const risk = await cfApi(env, config, `/accounts/${config.accountId}/zt_risk_scoring/${ztUser.id}`);
      const r = risk.result as { risk_level?: string; events?: RiskScore["events"] } | undefined;
      const level = (RISK_ORDER as string[]).includes(r?.risk_level ?? "") ? (r!.risk_level as RiskLevel) : "info";
      score = { level, events: r?.events ?? [], fetchedAt: Date.now() };
    }
  } catch (err) {
    recordEvent(env, "cf.risk_error", err instanceof Error ? err.message : "error");
  }
  riskCache.set(key, { score, at: Date.now() });
  return score;
}

// ---------------------------------------------------------------------------
// Reusable list sync
// ---------------------------------------------------------------------------

export type CfListKind = "EMAIL" | "DOMAIN" | "IP";

interface CfListRow {
  key: string;
  cf_list_id: string;
  kind: string;
  item_count: number;
  synced_at: string | null;
}

/** The lists sync maintains; which ones run is the cfone.lists setting's business. */
export const LIST_SYNCS = [
  { key: "risk-high", name: "FlareID high risk users", kind: "EMAIL" as CfListKind, description: "People FlareID's risk engine rates High - block or isolate" },
  { key: "risk-medium", name: "FlareID medium risk users", kind: "EMAIL" as CfListKind, description: "People FlareID's risk engine rates Medium - tighten inspection" },
  { key: "risk-low", name: "FlareID low risk users", kind: "EMAIL" as CfListKind, description: "People FlareID's risk engine rates Low - a single risk signal" },
  { key: "deprovisioned", name: "FlareID deprovisioned", kind: "EMAIL" as CfListKind, description: "Accounts FlareID has disabled - block or tighten inspection" },
  { key: "managed-domains", name: "FlareID managed domains", kind: "DOMAIN" as CfListKind, description: "Directory's managed UPN domains - trusted senders for Email Security" },
  { key: "auth-fail-ips", name: "FlareID sign-in failures", kind: "IP" as CfListKind, description: "Source IPs with repeated recent sign-in failures - short-lived, CGNAT-safe" },
] as const;
export type ListSyncKey = (typeof LIST_SYNCS)[number]["key"] | `group:${number}`;

export async function enabledListSyncs(env: Env): Promise<Set<string>> {
  const raw = await getSetting(env, "cfone.lists");
  try {
    const keys = new Set((JSON.parse(raw ?? "[]") as unknown[]).map(String));
    // The watchlist list became the risk engine's three lists.
    if (keys.delete("watchlist")) for (const k of ["risk-high", "risk-medium", "risk-low"]) keys.add(k);
    return keys;
  } catch {
    return new Set();
  }
}

export async function setEnabledListSyncs(env: Env, keys: string[]): Promise<void> {
  const valid = new Set<string>(LIST_SYNCS.map((l) => l.key));
  // "watchlist" (the old single list) still works for older callers: it means the three risk lists.
  const expanded = keys.flatMap((k) => (k === "watchlist" ? ["risk-high", "risk-medium", "risk-low"] : [k]));
  await setSetting(env, "cfone.lists", JSON.stringify([...new Set(expanded)].filter((k) => valid.has(k))));
}

/** The remote list for a sync key, created when missing. */
async function ensureList(env: Env, config: CfOneConfig, key: string, name: string, kind: CfListKind, description: string): Promise<string> {
  const row = await env.DB.prepare("SELECT * FROM cf_lists WHERE key = ?").bind(key).first<CfListRow>();
  if (row) return row.cf_list_id;
  const created = await cfApi(env, config, `/accounts/${config.accountId}/gateway/lists`, {
    method: "POST",
    body: JSON.stringify({ name, type: kind, description }),
  });
  const id = (created.result as { id: string }).id;
  await env.DB.prepare("INSERT INTO cf_lists (key, cf_list_id, kind, item_count, synced_at) VALUES (?, ?, ?, 0, NULL)").bind(key, id, kind).run();
  return id;
}

/** Full-replace a list's items (PUT overwrites when items are supplied). */
async function replaceList(env: Env, config: CfOneConfig, key: string, cfListId: string, name: string, kind: CfListKind, values: string[], description: string): Promise<void> {
  try {
    await cfApi(env, config, `/accounts/${config.accountId}/gateway/lists/${cfListId}`, {
      method: "PUT",
      body: JSON.stringify({ name, items: values.map((value) => ({ value })) }),
    });
  } catch (err) {
    // Someone deleted the remote list out from under us: recreate and retry once.
    if (!(err instanceof CfApiError) || err.status !== 404) throw err;
    await env.DB.prepare("DELETE FROM cf_lists WHERE key = ?").bind(key).run();
    const fresh = await ensureList(env, config, key, name, kind, description);
    await cfApi(env, config, `/accounts/${config.accountId}/gateway/lists/${fresh}`, {
      method: "PUT",
      body: JSON.stringify({ name, items: values.map((value) => ({ value })) }),
    });
  }
  await env.DB.prepare("UPDATE cf_lists SET item_count = ?, synced_at = ? WHERE key = ?").bind(values.length, new Date().toISOString(), key).run();
}

// ---------------------------------------------------------------------------
// The risk watchlist
// ---------------------------------------------------------------------------

/**
 * The risk watchlist is now the risk engine (lib/risk.ts). These wrappers keep
 * the watchlist's callers - the flag/unflag buttons and API routes - working
 * on top of it: a flag is a manual "at least High" setting, unflagging removes
 * it, and the watchlist is everyone the engine rates High.
 */
export const WATCHLIST_GROUP_NAME = "User Risk: High";

export interface WatchedRow {
  user_id: number;
  reason: string;
  source: string;
  flagged_at: string;
  expires_at: string | null;
  upn: string;
  display_name: string | null;
}

/** Everyone the engine rates High, with their top reason. */
export async function watchlist(env: Env): Promise<WatchedRow[]> {
  const { usersAtRisk } = await import("./risk.js");
  const manual = new Map((await env.DB.prepare("SELECT user_id, set_by, set_at, expires_at FROM risk_manual").all<{ user_id: number; set_by: string; set_at: string; expires_at: string | null }>()).results.map((r) => [r.user_id, r]));
  return (await usersAtRisk(env))
    .filter((r) => r.level === "high")
    .map((r) => ({ user_id: r.user_id, upn: r.upn, display_name: r.display_name, reason: r.reasons[0]?.detail || r.reasons[0]?.label || "Set by an administrator", source: manual.has(r.user_id) ? "manual" : "engine", flagged_at: manual.get(r.user_id)?.set_at ?? r.updated_at ?? "", expires_at: manual.get(r.user_id)?.expires_at ?? null }));
}

export async function watchedUser(env: Env, userId: number) {
  const row = await env.DB.prepare("SELECT risk_level FROM users WHERE id = ?").bind(userId).first<{ risk_level: string }>();
  return row?.risk_level === "high" ? (await watchlist(env)).find((w) => w.user_id === userId) ?? null : null;
}

/** A manual flag: "at least High", for ttlHours (0 = until removed). */
export async function flagUser(env: Env, userId: number, reason: string, source: "manual" | "auto:fails" | "ssf", ttlHours = 0, actor = "an administrator"): Promise<void> {
  const { recordSignal, setManualRisk } = await import("./risk.js");
  if (source === "ssf") {
    await recordSignal(env, userId, "shared_signal", { detail: reason });
    return;
  }
  await setManualRisk(env, userId, { mode: "floor", level: "high", reason, expiresAt: ttlHours ? new Date(Date.now() + ttlHours * 3600_000).toISOString() : null }, source === "manual" ? actor : source);
}

export async function unflagUser(env: Env, userId: number, actor = "an administrator"): Promise<void> {
  const { removeManualRisk } = await import("./risk.js");
  await removeManualRisk(env, userId, actor);
}

/** Cron: the risk engine's sweep (decay, expiry, Cloudflare levels, list resync). */
export async function sweepWatchlist(env: Env): Promise<number> {
  const { sweepRisk } = await import("./risk.js");
  return (await sweepRisk(env)).recalculated;
}

// ---------------------------------------------------------------------------
// List sync content
// ---------------------------------------------------------------------------

/** Emails of a group's members - resolved for dynamic groups, rows for static. */
async function groupMemberEmails(env: Env, group: GroupRow): Promise<string[]> {
  const ids = await resolveGroupMemberUserIds(env, group);
  if (!ids.length) return [];
  const { results } = await env.DB.prepare("SELECT upn FROM users WHERE id IN (SELECT value FROM json_each(?)) AND upn LIKE '%@%'").bind(JSON.stringify(ids)).all<{ upn: string }>();
  return results.map((r) => r.upn);
}

/** Emails of the people the risk engine currently rates at a level (users.risk_level). */
function riskEmails(level: "high" | "medium" | "low") {
  return async (env: Env): Promise<string[]> => {
    const { results } = await env.DB.prepare("SELECT upn FROM users WHERE risk_level = ? AND upn LIKE '%@%'").bind(level).all<{ upn: string }>();
    return results.map((r) => r.upn);
  };
}

async function deprovisionedEmails(env: Env): Promise<string[]> {
  const { results } = await env.DB.prepare("SELECT upn FROM users WHERE status != 'active' AND upn LIKE '%@%'").all<{ upn: string }>();
  return results.map((r) => r.upn);
}

async function managedDomains(env: Env): Promise<string[]> {
  const { results } = await env.DB.prepare("SELECT domain FROM domains ORDER BY domain").all<{ domain: string }>();
  return results.map((r) => r.domain);
}

/** Sign-in failures per source IP in the last hour; 8+ earns a list slot. */
async function authFailIps(env: Env): Promise<string[]> {
  const { results } = await env.DB.prepare(
    `SELECT ip, COUNT(*) AS n FROM audit_log
      WHERE action = 'login.failed' AND ip IS NOT NULL AND ip != '' AND at > ?
      GROUP BY ip HAVING n >= 8 LIMIT 500`
  ).bind(new Date(Date.now() - 3600_000).toISOString()).all<{ ip: string; n: number }>();
  return results.map((r) => r.ip);
}

/** Runs every enabled sync once (or only the keys named); failures are logged per-list, not thrown. */
export async function syncLists(env: Env, config: CfOneConfig, only?: string[]): Promise<{ synced: string[]; failed: Record<string, string> }> {
  const enabled = await enabledListSyncs(env);
  // The watchlist list is gone (replaced by the risk lists): remove it from the account once.
  const old = await env.DB.prepare("SELECT cf_list_id FROM cf_lists WHERE key = 'watchlist'").first<{ cf_list_id: string }>();
  if (old) {
    await cfApi(env, config, `/accounts/${config.accountId}/gateway/lists/${old.cf_list_id}`, { method: "DELETE" }).catch(() => undefined);
    await env.DB.prepare("DELETE FROM cf_lists WHERE key = 'watchlist'").run();
  }
  const synced: string[] = [];
  const failed: Record<string, string> = {};

  // Groups flagged for sync each get their own list.
  const { results: syncGroups } = await env.DB.prepare("SELECT * FROM groups WHERE cf_list_sync = 1 AND system = ''").all<GroupRow>();
  for (const g of syncGroups) enabled.add(`group:${g.id}`);

  const run = async (key: string, name: string, kind: CfListKind, description: string, values: () => Promise<string[]>) => {
    try {
      const listId = await ensureList(env, config, key, name, kind, description);
      await replaceList(env, config, key, listId, name, kind, await values(), description);
      synced.push(key);
    } catch (err) {
      failed[key] = err instanceof Error ? err.message : String(err);
      recordEvent(env, "cf.list_sync_error", `${key} ${failed[key]}`);
    }
  };

  const valueFns: Record<string, (env: Env) => Promise<string[]>> = { "risk-high": riskEmails("high"), "risk-medium": riskEmails("medium"), "risk-low": riskEmails("low"), deprovisioned: deprovisionedEmails, "managed-domains": managedDomains, "auth-fail-ips": authFailIps };
  const wanted = (key: string) => enabled.has(key) && (!only || only.includes(key));
  for (const def of LIST_SYNCS) {
    if (wanted(def.key) && valueFns[def.key]) await run(def.key, def.name, def.kind, def.description, () => valueFns[def.key]!(env));
  }
  for (const g of only ? [] : syncGroups) {
    await run(`group:${g.id}`, `FlareID: ${g.name}`, "EMAIL", `Members of the ${g.name} group in FlareID`, () => groupMemberEmails(env, g));
  }
  return { synced, failed };
}

/** List-sync status for the console page. */
export async function listSyncStatus(env: Env): Promise<CfListRow[]> {
  const { results } = await env.DB.prepare("SELECT * FROM cf_lists ORDER BY key").all<CfListRow>();
  return results;
}

// ---------------------------------------------------------------------------
// Access applications (pull)
// ---------------------------------------------------------------------------

/**
 * Cloudflare Access applications, read-only pulled from the account. Access is
 * the authority for reachability - FlareID never writes app or policy config.
 * Each mirrored row maps the app to the static group whose membership grants
 * it: Access policies Include the group claim FlareID mints, so an approved
 * request is just a membership write and Access enforces from there.
 */

export interface CfAccessAppRow {
  id: number;
  cf_app_id: string;
  name: string;
  type: string;
  hostname: string;
  granting_group_id: number | null;
  /** JSON array: FlareID group names found in the app's Allow policies at last sync. */
  grant_hint: string;
  requestable: number;
  synced_at: string;
  updated_at: string;
}

export async function listAccessApps(env: Env): Promise<CfAccessAppRow[]> {
  return (await env.DB.prepare("SELECT * FROM cf_access_apps ORDER BY name").all<CfAccessAppRow>()).results;
}

/** How often the scheduled pull refreshes the Access-app mirror (hours). */
export const ACCESS_APPS_SYNC_HOURS = [1, 2, 6, 12, 24] as const;
const ACCESS_APPS_SYNC_DEFAULT = 6;

export async function accessAppsSyncHours(env: Env): Promise<number> {
  const h = Number(await getSetting(env, "cfone.apps_sync_hours"));
  return (ACCESS_APPS_SYNC_HOURS as readonly number[]).includes(h) ? h : ACCESS_APPS_SYNC_DEFAULT;
}

/** True when the mirror is empty or older than the configured cadence. */
export async function accessAppsSyncDue(env: Env): Promise<boolean> {
  const last = Date.parse((await getSetting(env, "cfone.apps_synced_at")) ?? "");
  if (!last) return true;
  return Date.now() - last >= (await accessAppsSyncHours(env)) * 3600_000;
}

export function grantHints(row: Pick<CfAccessAppRow, "grant_hint">): string[] {
  try {
    return (JSON.parse(row.grant_hint || "[]") as unknown[]).map(String);
  } catch {
    return [];
  }
}

interface CfAccessApp {
  id: string;
  name?: string;
  type?: string;
  domain?: string;
  self_hosted_domains?: string[];
  /**
   * The newer shape: every public hostname and private address the app covers
   * - or a Worker itself (`worker` / `preview_worker` with a `worker_id`),
   * which Access then protects on every hostname the Worker answers on.
   */
  destinations?: { type?: string; uri?: string; worker_id?: string }[];
}

/** The Worker an Access app protects directly, when it names one rather than a hostname. */
function accessAppWorkerId(a: Pick<CfAccessApp, "destinations">): string {
  return a.destinations?.find((d) => (d.type === "worker" || d.type === "preview_worker") && d.worker_id)?.worker_id ?? "";
}

/**
 * Where each of these Workers can be opened: its first Custom Domain, else
 * its workers.dev address when that is switched on. Needs Workers Metadata
 * Read on the connection; without it (or on any failure) the result is just
 * empty and those apps keep no launch link - the sync itself never fails.
 */
async function workerHostnames(env: Env, config: CfOneConfig, workerIds: string[]): Promise<Map<string, string>> {
  const out = new Map<string, string>();
  if (!workerIds.length) return out;
  const acct = `/accounts/${config.accountId}`;
  const get = async <T>(path: string): Promise<T | null> => {
    try {
      return ((await cfApi(env, config, path)).result as T | undefined) ?? null;
    } catch {
      return null;
    }
  };
  // worker_id is the Worker's id, not its name: the script list carries both.
  const scripts = (await get<{ id?: string; tag?: string }[]>(`${acct}/workers/scripts`)) ?? [];
  const nameByWorkerId = new Map(scripts.filter((sc) => sc.id && sc.tag).map((sc) => [sc.tag!, sc.id!]));
  const domains = (await get<{ hostname?: string; service?: string; enabled?: boolean }[]>(`${acct}/workers/domains`)) ?? [];
  const account = await get<{ subdomain?: string }>(`${acct}/workers/subdomain`);
  for (const id of new Set(workerIds)) {
    const name = nameByWorkerId.get(id) ?? (await get<{ name?: string }>(`${acct}/workers/workers/${encodeURIComponent(id)}`))?.name ?? "";
    if (!name) continue;
    const custom = domains.find((d) => d.service === name && d.enabled !== false && d.hostname)?.hostname;
    if (custom) {
      out.set(id, custom);
      continue;
    }
    if (!account?.subdomain) continue;
    const dev = await get<{ enabled?: boolean }>(`${acct}/workers/scripts/${encodeURIComponent(name)}/subdomain`);
    if (dev?.enabled) out.set(id, `${name}.${account.subdomain}.workers.dev`);
  }
  return out;
}

/**
 * Where an Access app is reached, for its launch link: the first self-hosted
 * domain, else its first public destination (apps defined with destinations
 * carry no `domain`), else `domain`. "" when it has none (SSH, MCP servers).
 */
export function accessAppHostname(a: Pick<CfAccessApp, "domain" | "self_hosted_domains" | "destinations">): string {
  return a.self_hosted_domains?.find(Boolean) ?? a.destinations?.find((d) => (d.type ?? "public") === "public" && d.uri)?.uri ?? a.domain ?? "";
}

/** A policy/group selector rule: only the shapes that name a group claim matter. */
interface CfSelector {
  oidc?: { group_id?: string };
  saml?: { attribute_name?: string; attribute_value?: string };
  group?: { id?: string };
}

interface CfPolicy {
  decision?: string;
  include?: CfSelector[];
}

/** Group-claim values a rule set names directly (IdP group selectors). */
function selectorClaims(rules: CfSelector[] | undefined, out: Set<string>): void {
  for (const r of rules ?? []) {
    if (r.oidc?.group_id) out.add(r.oidc.group_id);
    // A SAML attribute only counts when the attribute itself is groupish -
    // matching any attribute_value invites false hints (a "department" that
    // shares a name with a group).
    if (r.saml?.attribute_value && /group|memberof/i.test(r.saml.attribute_name ?? "")) out.add(r.saml.attribute_value);
  }
}

/** Reusable Access groups can themselves name group claims (and nest); one fetch each, seen-guarded. */
async function accessGroupClaims(env: Env, config: CfOneConfig, groupId: string, seen: Set<string>, out: Set<string>): Promise<void> {
  if (seen.has(groupId)) return;
  seen.add(groupId);
  const body = await cfApi(env, config, `/accounts/${config.accountId}/access/groups/${groupId}`);
  for (const r of ((body.result as { include?: CfSelector[] } | undefined)?.include ?? [])) {
    if (r.group?.id) await accessGroupClaims(env, config, r.group.id, seen, out);
    else selectorClaims([r], out);
  }
}

/**
 * Pulls the account's Access applications and upserts the mirror: name, type,
 * launch hostname, and a grant hint (the FlareID group names each app's Allow
 * policies select on, via IdP group claims or reusable Access groups).
 * granting_group_id/requestable survive re-syncs; apps that vanished upstream
 * are dropped along with their pending requests.
 */
export async function syncAccessApps(env: Env, config: CfOneConfig): Promise<{ synced: number; removed: number }> {
  const apps: CfAccessApp[] = [];
  for (let page = 1; page <= 20; page++) {
    const body = await cfApi(env, config, `/accounts/${config.accountId}/access/apps?per_page=50&page=${page}`);
    const page_ = (body.result as CfAccessApp[] | undefined) ?? [];
    apps.push(...page_);
    if (page_.length < 50) break;
  }

  // A hint is only worth keeping when it names a real FlareID group - that's
  // the claim Access would match at request time anyway.
  const nameByLower = new Map(
    (await env.DB.prepare("SELECT name FROM groups").all<{ name: string }>()).results.map((g) => [g.name.toLowerCase(), g.name])
  );

  // Per-app policies are a second call each; run them together. One app's
  // policy fetch failing only costs that app its hint - never sinks the sync.
  const hintsByCfId = new Map<string, string[]>();
  await Promise.all(
    apps.map(async (app) => {
      const candidates = new Set<string>();
      const seen = new Set<string>();
      try {
        const body = await cfApi(env, config, `/accounts/${config.accountId}/access/apps/${app.id}/policies`);
        for (const p of (body.result as CfPolicy[] | undefined) ?? []) {
          if (p.decision !== "allow") continue;
          for (const r of p.include ?? []) {
            if (r.group?.id) await accessGroupClaims(env, config, r.group.id, seen, candidates);
            else selectorClaims([r], candidates);
          }
        }
      } catch {
        /* no hint for this app */
      }
      hintsByCfId.set(
        app.id,
        [...new Set([...candidates].map((h) => nameByLower.get(h.toLowerCase())).filter((n): n is string => Boolean(n)))]
      );
    })
  );

  // Apps that protect a Worker carry no hostname of their own: ask Cloudflare where the Worker lives.
  const workerHosts = await workerHostnames(env, config, apps.filter((a) => !accessAppHostname(a)).map(accessAppWorkerId).filter(Boolean));
  const hostnameOf = (a: CfAccessApp) => accessAppHostname(a) || workerHosts.get(accessAppWorkerId(a)) || "";

  const t = new Date().toISOString();
  const existing = await listAccessApps(env);
  const liveIds = new Set(apps.map((a) => a.id));
  const gone = existing.filter((r) => !liveIds.has(r.cf_app_id));
  await env.DB.batch([
    ...apps.map((a) =>
      env.DB.prepare(
        `INSERT INTO cf_access_apps (cf_app_id, name, type, hostname, grant_hint, synced_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(cf_app_id) DO UPDATE SET name = excluded.name, type = excluded.type, hostname = excluded.hostname, grant_hint = excluded.grant_hint, synced_at = excluded.synced_at, updated_at = excluded.updated_at`
      ).bind(a.id, a.name ?? "", a.type ?? "", hostnameOf(a), JSON.stringify(hintsByCfId.get(a.id) ?? []), t, t)
    ),
    ...gone.flatMap((r) => [
      env.DB.prepare("DELETE FROM access_requests WHERE target_type = 'cfapp' AND target_id = ?").bind(r.id),
      env.DB.prepare("DELETE FROM cf_access_apps WHERE id = ?").bind(r.id),
    ]),
  ]);
  // Stamps the cadence check; a failed pull never reaches this, so a broken
  // token retires to hourly retries rather than locking the mirror out.
  await setSetting(env, "cfone.apps_synced_at", t);
  return { synced: apps.length, removed: gone.length };
}

/**
 * Sets the granting group and requestability for a synced Access app. The
 * granting group must be a static, non-system group - approving a request is a
 * manual membership write, which only those can take. Requestable needs a
 * granting group; clearing the group drops requestable too.
 */
export async function configureAccessApp(env: Env, appId: number, grantingGroupId: number | null, requestable: boolean): Promise<CfAccessAppRow> {
  const app = await env.DB.prepare("SELECT * FROM cf_access_apps WHERE id = ?").bind(appId).first<CfAccessAppRow>();
  if (!app) throw new ServiceError(404, "That Access application is not synced - run a sync first.");
  if (grantingGroupId !== null) {
    const g = await env.DB.prepare("SELECT * FROM groups WHERE id = ?").bind(grantingGroupId).first<GroupRow>();
    if (!g) throw new ServiceError(400, "That group does not exist.");
    if (g.rule) throw new ServiceError(400, `"${g.name}" fills itself by rule - a granting group has to be static.`);
    if (g.system) throw new ServiceError(400, `"${g.name}" is maintained by the system; it can't grant an app.`);
    // A role-linked group turns "approve this app request" into "grant an
    // admin role" - the same reason managers can't be named on it.
    if ((await adminRoleGroupIds(env)).has(grantingGroupId)) throw new ServiceError(400, `"${g.name}" confers an admin role; it can't be a granting group.`);
  }
  // Requestable needs a group to join: asking for it on an unmapped app is an
  // error, while unmapping an app quietly drops the flag (it can't work
  // without a group anyway).
  if (requestable && grantingGroupId === null && app.granting_group_id === null) {
    throw new ServiceError(400, "Pick the group that grants this app before making it requestable.");
  }
  const wants = requestable && grantingGroupId !== null;
  await env.DB.prepare("UPDATE cf_access_apps SET granting_group_id = ?, requestable = ?, updated_at = ? WHERE id = ?")
    .bind(grantingGroupId, wants ? 1 : 0, new Date().toISOString(), appId)
    .run();
  return (await env.DB.prepare("SELECT * FROM cf_access_apps WHERE id = ?").bind(appId).first<CfAccessAppRow>())!;
}

/** The launch target for a synced app - Access serves HTTPS on its domains. */
export function accessAppHref(row: Pick<CfAccessAppRow, "hostname">): string {
  const h = row.hostname.trim();
  if (!h) return "";
  return /^https?:\/\//i.test(h) ? h : `https://${h}`;
}
