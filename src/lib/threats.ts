import type { Env } from "../env.js";
import { getSetting, setSetting } from "./settings.js";
import { logAudit } from "./audit.js";
import { recordEvent } from "./metrics.js";
import { BARE_IP_SQL } from "../services/monitoring.js";

/**
 * Threats: suspect source IPs found in the audit log (failures across LDAP,
 * sign-in, API keys and the rest), blocking them, and pushing blocks to
 * Cloudflare.
 *
 * Enforcement:
 * - "challenge" (default): a WAF custom rule on FlareID's hostname gives
 *   blocked IPs a Managed Challenge. The IPs are written into the rule
 *   (account IP lists aren't available to OAuth clients), so the rule holds as
 *   many as fit in its expression.
 * - "block": one IP Access Rule (block) per IP on the zone. That covers web
 *   traffic and, once the Spectrum app has IP Access Rules switched on, LDAP.
 * - Always: the LDAP listener refuses blocked IPs itself, so LDAP is covered
 *   with no Cloudflare connection at all, and in challenge mode (Spectrum
 *   only honours allow and block, and an IP Access Rule would block the web
 *   too).
 */

// ---------------------------------------------------------------------------
// IP helpers
// ---------------------------------------------------------------------------

const V4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;

export function isIpv4(s: string): boolean {
  return V4.test(s);
}

/** Eight 16-bit groups, or null when it isn't an IPv6 address. */
function v6Groups(s: string): number[] | null {
  if (!/^[0-9a-fA-F:.]+$/.test(s) || !s.includes(":")) return null;
  let head = s;
  let tail4: number[] = [];
  const lastColon = s.lastIndexOf(":");
  const maybe4 = s.slice(lastColon + 1);
  if (maybe4.includes(".")) {
    if (!isIpv4(maybe4)) return null;
    const o = maybe4.split(".").map(Number);
    tail4 = [(o[0]! << 8) | o[1]!, (o[2]! << 8) | o[3]!];
    head = s.slice(0, lastColon + 1) + "0";
  }
  const halves = head.split("::");
  if (halves.length > 2) return null;
  const parse = (part: string) => (part ? part.split(":") : []).map((h) => (/^[0-9a-fA-F]{1,4}$/.test(h) ? parseInt(h, 16) : NaN));
  const left = parse(halves[0]!);
  const right = halves.length === 2 ? parse(halves[1]!) : [];
  if (tail4.length) (right.length ? right : left).pop();
  const fill = 8 - left.length - right.length - tail4.length;
  if (halves.length === 1 ? fill !== 0 : fill < 0) return null;
  const groups = [...left, ...Array(halves.length === 2 ? fill : 0).fill(0), ...right, ...tail4];
  return groups.length === 8 && groups.every((g) => Number.isInteger(g) && g >= 0 && g <= 0xffff) ? groups : null;
}

export function isIpv6(s: string): boolean {
  return v6Groups(s) !== null;
}

export function isIp(s: string): boolean {
  return isIpv4(s) || isIpv6(s);
}

/** An audit row's IP without the port LDAP rows used to carry; null for empty or "unknown". */
export function bareIp(raw: string | null | undefined): string | null {
  if (!raw || raw === "unknown") return null;
  const v6 = /^\[([^\]]+)\]:\d+$/.exec(raw);
  if (v6) return v6[1]!;
  const v4 = /^(\d{1,3}(?:\.\d{1,3}){3}):\d+$/.exec(raw);
  if (v4) return v4[1]!;
  return raw;
}

function toBig(ip: string): { v: bigint; bits: 32 | 128 } | null {
  if (isIpv4(ip)) return { v: ip.split(".").reduce((a, o) => (a << 8n) | BigInt(o), 0n), bits: 32 };
  const g = v6Groups(ip);
  return g ? { v: g.reduce((a, x) => (a << 16n) | BigInt(x), 0n), bits: 128 } : null;
}

/** Parses "ip" or "ip/len"; null when malformed. */
export function parseCidr(s: string): { base: bigint; len: number; bits: 32 | 128 } | null {
  const [ip, lenRaw] = s.trim().split("/");
  const b = toBig(ip ?? "");
  if (!b) return null;
  const len = lenRaw === undefined ? b.bits : Number(lenRaw);
  if (!Number.isInteger(len) || len < 0 || len > b.bits) return null;
  const mask = len === 0 ? 0n : ((1n << BigInt(len)) - 1n) << BigInt(b.bits - len);
  return { base: b.v & mask, len, bits: b.bits };
}

export function ipInCidr(ip: string, cidr: string): boolean {
  const b = toBig(ip);
  const c = parseCidr(cidr);
  if (!b || !c || b.bits !== c.bits) return false;
  const mask = c.len === 0 ? 0n : ((1n << BigInt(c.len)) - 1n) << BigInt(c.bits - c.len);
  return (b.v & mask) === c.base;
}

function v6Prefix64(ip: string): string {
  const g = v6Groups(ip)!;
  return `${g.slice(0, 4).map((x) => x.toString(16)).join(":")}::/64`;
}

/**
 * What a block covers: an IPv4 address or range as given; a single IPv6
 * address widens to its /64 (one host typically holds the whole /64, and
 * rotating within it is free). Null when it's neither an IP nor a CIDR.
 */
export function blockKey(input: string): string | null {
  const s = input.trim();
  if (isIpv4(s)) return s;
  if (isIpv6(s)) return v6Prefix64(s);
  const c = parseCidr(s);
  if (!c || !s.includes("/")) return null;
  if (c.bits === 32 && c.len < 8) return null;
  if (c.bits === 128 && c.len < 32) return null;
  const [ip] = s.split("/");
  if (c.bits === 128 && c.len === 64) return v6Prefix64(ip!);
  if (c.bits === 32 && c.len === 32) return ip!;
  return `${ip}/${c.len}`;
}

// ---------------------------------------------------------------------------
// Settings and rules
// ---------------------------------------------------------------------------

export type ThreatRuleKey = "ldap_scan" | "password_spray" | "failure_burst" | "api_key_guessing";

export interface ThreatRule {
  /** Suggest IPs matching this rule on the Threats page. */
  enabled: boolean;
  /** Block them automatically (hourly), unless allowlisted or someone signed in from them. */
  autoBlock: boolean;
  count: number;
  windowMinutes: number;
}

export interface ThreatSettings {
  enforcement: "challenge" | "block";
  rules: Record<ThreatRuleKey, ThreatRule>;
  /** Hours an automatic block lasts; 0 = permanent. */
  autoBlockHours: number;
  /** The expiry a manual block defaults to, in hours; 0 = permanent. */
  defaultBlockHours: number;
  /** IPs and CIDRs never blocked, by hand or automatically. */
  allowlist: string[];
}

export const THREAT_RULES: { key: ThreatRuleKey; label: string; description: string; countLabel: string; defaults: ThreatRule }[] = [
  {
    key: "ldap_scan",
    label: "LDAP probing",
    description: "Failed LDAP binds from one IP with no successful bind from it - typically a scanner trying random or default DNs.",
    countLabel: "Failed binds",
    defaults: { enabled: true, autoBlock: false, count: 10, windowMinutes: 60 },
  },
  {
    key: "password_spray",
    label: "Password spraying",
    description: "Failed sign-ins or binds against many different accounts from one IP.",
    countLabel: "Different accounts",
    defaults: { enabled: true, autoBlock: false, count: 5, windowMinutes: 60 },
  },
  {
    key: "failure_burst",
    label: "Failure burst",
    description: "Many failures of any kind (sign-in, LDAP, API, SCIM, step-up) from one IP, with no success from it.",
    countLabel: "Failures",
    defaults: { enabled: true, autoBlock: false, count: 30, windowMinutes: 60 },
  },
  {
    key: "api_key_guessing",
    label: "API key guessing",
    description: "Requests with invalid API keys from one IP.",
    countLabel: "Invalid keys",
    defaults: { enabled: true, autoBlock: false, count: 10, windowMinutes: 60 },
  },
];

export const DEFAULT_THREAT_SETTINGS: ThreatSettings = {
  enforcement: "challenge",
  rules: Object.fromEntries(THREAT_RULES.map((r) => [r.key, { ...r.defaults }])) as Record<ThreatRuleKey, ThreatRule>,
  autoBlockHours: 24,
  defaultBlockHours: 0,
  allowlist: [],
};

const clampInt = (v: unknown, min: number, max: number, dflt: number) => {
  const n = Math.round(Number(v));
  return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : dflt;
};

/** Fills gaps with defaults and clamps everything; unknown keys are dropped. Allowlist entries that aren't IPs or CIDRs are dropped too. */
export function normalizeThreatSettings(raw: unknown, base: ThreatSettings = DEFAULT_THREAT_SETTINGS): ThreatSettings {
  const r = (raw && typeof raw === "object" ? raw : {}) as Partial<Record<keyof ThreatSettings, unknown>>;
  const rules = {} as Record<ThreatRuleKey, ThreatRule>;
  const rawRules = (r.rules && typeof r.rules === "object" ? r.rules : {}) as Record<string, Partial<ThreatRule>>;
  for (const def of THREAT_RULES) {
    const cur = base.rules[def.key] ?? def.defaults;
    const v = rawRules[def.key] ?? {};
    rules[def.key] = {
      enabled: typeof v.enabled === "boolean" ? v.enabled : cur.enabled,
      autoBlock: typeof v.autoBlock === "boolean" ? v.autoBlock : cur.autoBlock,
      count: clampInt(v.count ?? cur.count, 1, 100_000, def.defaults.count),
      windowMinutes: clampInt(v.windowMinutes ?? cur.windowMinutes, 5, 1440, def.defaults.windowMinutes),
    };
  }
  const allowlist = Array.isArray(r.allowlist) ? r.allowlist : base.allowlist;
  return {
    enforcement: r.enforcement === "block" || r.enforcement === "challenge" ? r.enforcement : base.enforcement,
    rules,
    autoBlockHours: clampInt(r.autoBlockHours ?? base.autoBlockHours, 0, 24 * 365, 24),
    defaultBlockHours: clampInt(r.defaultBlockHours ?? base.defaultBlockHours, 0, 24 * 365, 0),
    allowlist: [...new Set(allowlist.map((a) => String(a).trim()).filter((a) => a && parseCidr(a)))].slice(0, 500),
  };
}

const SETTINGS_KEY = "threat.settings";

export async function getThreatSettings(env: Env): Promise<ThreatSettings> {
  const raw = await getSetting(env, SETTINGS_KEY);
  if (!raw) return DEFAULT_THREAT_SETTINGS;
  try {
    return normalizeThreatSettings(JSON.parse(raw));
  } catch {
    return DEFAULT_THREAT_SETTINGS;
  }
}

export async function saveThreatSettings(env: Env, raw: unknown): Promise<ThreatSettings> {
  const value = normalizeThreatSettings(raw, await getThreatSettings(env));
  await setSetting(env, SETTINGS_KEY, JSON.stringify(value));
  return value;
}

export function allowlisted(s: ThreatSettings, ip: string): string | null {
  for (const a of s.allowlist) {
    if (a.includes("/") ? ipInCidr(ip.split("/")[0]!, a) : a === ip.split("/")[0]) return a;
  }
  return null;
}

// ---------------------------------------------------------------------------
// Suspects
// ---------------------------------------------------------------------------

export interface Suspect {
  ip: string;
  rules: { key: ThreatRuleKey; label: string; detail: string }[];
  failures: number;
  accounts: number;
  services: string[];
  firstSeen: string;
  lastSeen: string;
  /** Successful sign-ins, binds or tokens from this IP in the window: a shared address (an office, CGNAT) - careful. */
  successes: number;
  blocked: boolean;
  allowlistedBy: string | null;
}

const IP_PRESENT = "ip IS NOT NULL AND ip != '' AND ip != 'unknown'";

/** IPs matching any enabled rule, busiest first. */
export async function findSuspects(env: Env, s?: ThreatSettings): Promise<Suspect[]> {
  s ??= await getThreatSettings(env);
  const since = (min: number) => new Date(Date.now() - min * 60_000).toISOString();
  const rules = THREAT_RULES.filter((d) => s!.rules[d.key].enabled);
  if (!rules.length) return [];
  const maxWindow = Math.max(...rules.map((d) => s!.rules[d.key].windowMinutes));
  const queries = rules.map((d) => {
    const r = s!.rules[d.key];
    const at = since(r.windowMinutes);
    switch (d.key) {
      case "ldap_scan":
        return env.DB.prepare(`SELECT ${BARE_IP_SQL} AS ip, COUNT(*) AS n, SUM(details LIKE '%bad_dn%') AS bad FROM audit_log WHERE at > ? AND outcome = 'failure' AND action LIKE 'ldap.%' AND ${IP_PRESENT} GROUP BY 1 HAVING n >= ? ORDER BY n DESC LIMIT 200`).bind(at, r.count);
      case "password_spray":
        return env.DB.prepare(`SELECT ${BARE_IP_SQL} AS ip, COUNT(DISTINCT lower(target)) AS n, 0 AS bad FROM audit_log WHERE at > ? AND action IN ('login.failed', 'login.mfa_failed', 'login.passkey_failed', 'ldap.bind.failed') AND target IS NOT NULL AND ${IP_PRESENT} GROUP BY 1 HAVING n >= ? ORDER BY n DESC LIMIT 200`).bind(at, r.count);
      case "failure_burst":
        return env.DB.prepare(`SELECT ${BARE_IP_SQL} AS ip, COUNT(*) AS n, 0 AS bad FROM audit_log WHERE at > ? AND outcome = 'failure' AND ${IP_PRESENT} GROUP BY 1 HAVING n >= ? ORDER BY n DESC LIMIT 200`).bind(at, r.count);
      case "api_key_guessing":
        return env.DB.prepare(`SELECT ${BARE_IP_SQL} AS ip, COUNT(*) AS n, 0 AS bad FROM audit_log WHERE at > ? AND action = 'api.auth_failed' AND ${IP_PRESENT} GROUP BY 1 HAVING n >= ? ORDER BY n DESC LIMIT 200`).bind(at, r.count);
    }
  });
  const results = await env.DB.batch(queries);
  const matched = new Map<string, Suspect["rules"]>();
  rules.forEach((d, i) => {
    const r = s!.rules[d.key];
    const win = r.windowMinutes >= 120 && r.windowMinutes % 60 === 0 ? `${r.windowMinutes / 60} hours` : `${r.windowMinutes} minutes`;
    for (const row of results[i]!.results as { ip: string; n: number; bad: number }[]) {
      const detail =
        d.key === "ldap_scan" ? `${row.n} failed LDAP binds in ${win}${row.bad ? ` (${row.bad} with a malformed or unknown DN)` : ""}`
        : d.key === "password_spray" ? `Failures against ${row.n} different accounts in ${win}`
        : d.key === "failure_burst" ? `${row.n} failures in ${win}`
        : `${row.n} invalid API keys in ${win}`;
      matched.set(row.ip, [...(matched.get(row.ip) ?? []), { key: d.key, label: d.label, detail }]);
    }
  });
  if (!matched.size) return [];
  const ips = [...matched.keys()];
  const at = since(maxWindow);
  const { results: stats } = await env.DB.prepare(
    `SELECT ${BARE_IP_SQL} AS ip,
            SUM(outcome = 'failure') AS failures,
            SUM(outcome = 'success') AS successes,
            COUNT(DISTINCT CASE WHEN outcome = 'failure' THEN lower(target) END) AS accounts,
            group_concat(DISTINCT CASE WHEN outcome = 'failure' THEN substr(action, 1, instr(action || '.', '.') - 1) END) AS services,
            MIN(at) AS first, MAX(at) AS last
       FROM audit_log WHERE at > ? AND ${IP_PRESENT} AND ${BARE_IP_SQL} IN (SELECT value FROM json_each(?)) GROUP BY 1`
  ).bind(at, JSON.stringify(ips)).all<{ ip: string; failures: number; successes: number; accounts: number; services: string | null; first: string; last: string }>();
  const byIp = new Map(stats.map((r) => [r.ip, r]));
  const blocked = await activeBlocks(env);
  const out: Suspect[] = ips.map((ip) => {
    const st = byIp.get(ip);
    return {
      ip,
      rules: matched.get(ip)!,
      failures: st?.failures ?? 0,
      accounts: st?.accounts ?? 0,
      services: (st?.services ?? "").split(",").filter(Boolean),
      firstSeen: st?.first ?? "",
      lastSeen: st?.last ?? "",
      successes: st?.successes ?? 0,
      blocked: blocked.some((b) => coveredBy(ip, b.ip)),
      allowlistedBy: allowlisted(s!, ip),
    };
  });
  // Rules matched rather than raw volume first, so a spray outranks one noisy client.
  return out.sort((a, b) => b.rules.length - a.rules.length || b.failures - a.failures).slice(0, 200);
}

// ---------------------------------------------------------------------------
// Blocks
// ---------------------------------------------------------------------------

export interface BlockedIp {
  ip: string;
  reason: string;
  source: string;
  created_by: string | null;
  created_at: string;
  expires_at: string | null;
  cf_rule_id: string | null;
}

export async function activeBlocks(env: Env): Promise<BlockedIp[]> {
  const { results } = await env.DB.prepare("SELECT * FROM blocked_ips WHERE expires_at IS NULL OR expires_at > ? ORDER BY created_at DESC").bind(new Date().toISOString()).all<BlockedIp>();
  return results;
}

/** Whether an address falls under a block key (an IP, a range, an IPv6 /64). */
export function coveredBy(ip: string, key: string): boolean {
  return key.includes("/") ? ipInCidr(ip, key) : ip === key;
}

export class ThreatError extends Error {}

const blockCache = { at: 0, keys: [] as string[] };
const BLOCKED_KV = "threat:blocked";

async function refreshBlockCache(env: Env): Promise<void> {
  const keys = (await activeBlocks(env)).map((b) => b.ip);
  await env.SESSIONS_KV.put(BLOCKED_KV, JSON.stringify(keys));
  blockCache.at = Date.now();
  blockCache.keys = keys;
}

export function threatClearCaches(): void {
  blockCache.at = 0;
  blockCache.keys = [];
}

/** The LDAP listener's check: from memory for a minute, then KV (written whenever blocks change). */
export async function isIpBlocked(env: Env, ip: string): Promise<boolean> {
  if (Date.now() - blockCache.at > 60_000) {
    const raw = await env.SESSIONS_KV.get(BLOCKED_KV);
    if (raw === null) await refreshBlockCache(env);
    else {
      blockCache.keys = JSON.parse(raw) as string[];
      blockCache.at = Date.now();
    }
  }
  return blockCache.keys.some((k) => coveredBy(ip, k));
}

export interface BlockInput {
  ip: string;
  reason: string;
  /** Hours until it lapses; 0 or null = permanent. */
  hours?: number | null;
  source?: string;
}

/**
 * Blocks an IP or range. Refused: malformed input, an allowlisted address,
 * and the caller's own address (an admin mustn't shut themselves out). Doesn't
 * push to Cloudflare - call syncEnforcement (the routes do, in waitUntil).
 */
export async function blockIp(env: Env, actor: { id: number | null; upn: string } | null, input: BlockInput, callerIp: string | null, request?: Request): Promise<BlockedIp> {
  const key = blockKey(input.ip);
  if (!key) throw new ThreatError(`"${input.ip}" isn't an IP address or range (IPv4 /8 or narrower, IPv6 /32 or narrower).`);
  const s = await getThreatSettings(env);
  const allow = allowlisted(s, key);
  if (allow) throw new ThreatError(`${key} is on the allowlist (${allow}). Remove it there first.`);
  if (callerIp && coveredBy(callerIp, key)) throw new ThreatError(`${key} covers your own address (${callerIp}), so it would block you.`);
  const now = new Date();
  const hours = input.hours ?? 0;
  const expires = hours > 0 ? new Date(now.getTime() + hours * 3_600_000).toISOString() : null;
  const reason = input.reason.trim().slice(0, 300) || "Blocked by an administrator";
  await env.DB.prepare(
    `INSERT INTO blocked_ips (ip, reason, source, created_by, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)
     ON CONFLICT(ip) DO UPDATE SET reason = excluded.reason, source = excluded.source, created_by = excluded.created_by, created_at = excluded.created_at, expires_at = excluded.expires_at`
  ).bind(key, reason, input.source ?? "manual", actor?.upn ?? null, now.toISOString(), expires).run();
  await refreshBlockCache(env);
  await logAudit(env, actor, input.source?.startsWith("auto:") ? "threat.auto_block_added" : "threat.block_added", key, { reason, expires_at: expires, source: input.source ?? "manual" }, request);
  return (await env.DB.prepare("SELECT * FROM blocked_ips WHERE ip = ?").bind(key).first<BlockedIp>())!;
}

/** Removes a block (and its IP Access Rule, when one was created). False when there was none. */
export async function unblockIp(env: Env, actor: { id: number | null; upn: string } | null, ip: string, request?: Request, why = "removed"): Promise<boolean> {
  const key = blockKey(ip) ?? ip;
  const row = await env.DB.prepare("SELECT * FROM blocked_ips WHERE ip = ?").bind(key).first<BlockedIp>();
  if (!row) return false;
  if (row.cf_rule_id) await deleteAccessRule(env, row.cf_rule_id).catch(() => undefined);
  await env.DB.prepare("DELETE FROM blocked_ips WHERE ip = ?").bind(key).run();
  await refreshBlockCache(env);
  await logAudit(env, actor, why === "expired" ? "threat.block_expired" : "threat.block_removed", key, { reason: row.reason, source: row.source }, request);
  return true;
}

/**
 * Hourly: lift lapsed blocks, then auto-block IPs matching a rule with
 * auto-block on - never an allowlisted IP, nor one someone signed in from in
 * the window (a shared address). Pushes to Cloudflare when anything changed.
 */
export async function runThreatSweep(env: Env): Promise<{ expired: number; autoBlocked: number }> {
  const { results: lapsed } = await env.DB.prepare("SELECT ip FROM blocked_ips WHERE expires_at IS NOT NULL AND expires_at <= ?").bind(new Date().toISOString()).all<{ ip: string }>();
  for (const r of lapsed) await unblockIp(env, { id: null, upn: "system" }, r.ip, undefined, "expired");
  const s = await getThreatSettings(env);
  let autoBlocked = 0;
  if (THREAT_RULES.some((d) => s.rules[d.key].enabled && s.rules[d.key].autoBlock)) {
    for (const sus of await findSuspects(env, s)) {
      const auto = sus.rules.find((r) => s.rules[r.key].autoBlock);
      if (!auto || sus.blocked || sus.allowlistedBy || sus.successes > 0) continue;
      try {
        await blockIp(env, { id: null, upn: "system" }, { ip: sus.ip, reason: `${auto.label}: ${auto.detail}`, hours: s.autoBlockHours, source: `auto:${auto.key}` }, null);
        autoBlocked++;
      } catch {
        // Malformed or now-allowlisted: skip.
      }
    }
  }
  if (lapsed.length || autoBlocked) await syncEnforcement(env).catch(() => undefined);
  return { expired: lapsed.length, autoBlocked };
}

// ---------------------------------------------------------------------------
// Cloudflare enforcement
// ---------------------------------------------------------------------------

export interface EnforcementStatus {
  at: string;
  ok: boolean;
  message: string;
  zone?: string;
  host?: string;
}

const STATUS_KEY = "threat.enforcement_status";
const WAF_REF = "flareid_blocked_ips";
/** Cloudflare's limit on a rule expression is 4,096 characters; leave room for the wrapper. */
const WAF_EXPRESSION_BUDGET = 3_900;

async function setStatus(env: Env, ok: boolean, message: string, extra: Partial<EnforcementStatus> = {}): Promise<void> {
  await setSetting(env, STATUS_KEY, JSON.stringify({ at: new Date().toISOString(), ok, message: message.slice(0, 500), ...extra }));
}

export async function enforcementStatus(env: Env): Promise<EnforcementStatus | null> {
  try {
    return JSON.parse((await getSetting(env, STATUS_KEY)) ?? "null") as EnforcementStatus | null;
  } catch {
    return null;
  }
}

async function cf() {
  const { getCfOne, cfOneReady, cfApi } = await import("./cfone.js");
  return { getCfOne, cfOneReady, cfApi };
}

/** FlareID's own web hostname, from the issuer (the pinned var, else the one stored at setup). */
async function webHost(env: Env): Promise<string | null> {
  const { storedIssuer } = await import("./issuer.js");
  const issuer = env.ISSUER_URL || (await storedIssuer(env));
  try {
    return issuer ? new URL(issuer).hostname : null;
  } catch {
    return null;
  }
}

/** The zone holding the hostname: tries each parent name (idp.example.com, then example.com). Cached per host. */
async function findZone(env: Env, host: string): Promise<string> {
  const cached = await getSetting(env, "threat.zone");
  if (cached) {
    const [h, id] = cached.split(" ");
    if (h === host && id) return id;
  }
  const { getCfOne, cfApi } = await cf();
  const config = (await getCfOne(env))!;
  const labels = host.split(".");
  for (let i = 0; i < labels.length - 1; i++) {
    const name = labels.slice(i).join(".");
    const body = await cfApi(env, config, `/zones?name=${encodeURIComponent(name)}&account.id=${encodeURIComponent(config.accountId)}`);
    const zone = (body.result as { id: string }[] | undefined)?.[0];
    if (zone) {
      await setSetting(env, "threat.zone", `${host} ${zone.id}`);
      return zone.id;
    }
  }
  throw new ThreatError(`No zone for ${host} in this Cloudflare account (the connection needs Zone Read).`);
}

async function deleteAccessRule(env: Env, ruleId: string): Promise<void> {
  const { getCfOne, cfOneReady, cfApi } = await cf();
  const config = await getCfOne(env);
  const host = await webHost(env);
  if (!cfOneReady(config) || !host) return;
  const zone = await findZone(env, host);
  await cfApi(env, config!, `/zones/${zone}/firewall/access_rules/rules/${ruleId}`, { method: "DELETE" }).catch((e: { status?: number }) => {
    if (e.status !== 404) throw e;
  });
}

/** The WAF custom rule's expression for these block keys, newest first, as many as fit. */
export function wafExpression(host: string, keys: string[]): { expression: string; included: number } {
  const parts: string[] = [];
  let len = 0;
  for (const k of keys) {
    if (len + k.length + 1 > WAF_EXPRESSION_BUDGET) break;
    parts.push(k);
    len += k.length + 1;
  }
  // A rule needs a valid expression even with nothing to block; it's disabled then.
  return { expression: `(http.host eq "${host}" and ip.src in {${parts.length ? parts.join(" ") : "192.0.2.1"}})`, included: parts.length };
}

/**
 * Makes Cloudflare match the blocks: the WAF custom rule (challenge mode)
 * or IP Access Rules (block mode), and removes the other mode's leftovers.
 * Records the outcome for the Threats page.
 */
export async function syncEnforcement(env: Env): Promise<EnforcementStatus> {
  const { getCfOne, cfOneReady, cfApi } = await cf();
  const config = await getCfOne(env);
  const host = await webHost(env);
  if (!cfOneReady(config)) {
    await setStatus(env, false, "Cloudflare One isn't connected: only LDAP is enforced (by FlareID itself). Connect Cloudflare to challenge or block web traffic.");
    return (await enforcementStatus(env))!;
  }
  if (!host) {
    await setStatus(env, false, "FlareID's issuer URL isn't set yet, so there's no hostname for the WAF rule.");
    return (await enforcementStatus(env))!;
  }
  const s = await getThreatSettings(env);
  const blocks = await activeBlocks(env);
  try {
    const zone = await findZone(env, host);
    const api = (path: string, init?: RequestInit) => cfApi(env, config!, `/zones/${zone}${path}`, init);
    // The WAF rule: holds the IPs in challenge mode; disabled in block mode.
    const { expression, included } = wafExpression(host, s.enforcement === "challenge" ? blocks.map((b) => b.ip) : []);
    const rule = { ref: WAF_REF, description: "FlareID blocked IPs - managed by FlareID (Security > Threats); edits here are overwritten", expression, action: "managed_challenge", enabled: s.enforcement === "challenge" && included > 0 };
    type Ruleset = { id: string; rules?: { id: string; ref?: string }[] };
    let entry = null as Ruleset | null;
    try {
      entry = (await api("/rulesets/phases/http_request_firewall_custom/entrypoint")).result as Ruleset;
    } catch (e) {
      if ((e as { status?: number }).status !== 404) throw e;
    }
    const existing = entry?.rules?.find((r) => r.ref === WAF_REF);
    if (existing) await api(`/rulesets/${entry!.id}/rules/${existing.id}`, { method: "PATCH", body: JSON.stringify(rule) });
    else if (rule.enabled) {
      if (entry) await api(`/rulesets/${entry.id}/rules`, { method: "POST", body: JSON.stringify(rule) });
      else await api("/rulesets/phases/http_request_firewall_custom/entrypoint", { method: "PUT", body: JSON.stringify({ rules: [rule] }) });
    }
    // IP Access Rules: one per block in block mode; none otherwise.
    let created = 0;
    for (const b of blocks) {
      if (s.enforcement === "block" && !b.cf_rule_id) {
        const v6 = b.ip.includes(":");
        const target = b.ip.includes("/") ? "ip_range" : v6 ? "ip6" : "ip";
        const res = await api("/firewall/access_rules/rules", { method: "POST", body: JSON.stringify({ mode: "block", configuration: { target, value: b.ip }, notes: `FlareID: ${b.reason}`.slice(0, 500) }) });
        await env.DB.prepare("UPDATE blocked_ips SET cf_rule_id = ? WHERE ip = ?").bind((res.result as { id: string }).id, b.ip).run();
        created++;
      } else if (s.enforcement !== "block" && b.cf_rule_id) {
        await api(`/firewall/access_rules/rules/${b.cf_rule_id}`, { method: "DELETE" }).catch((e: { status?: number }) => {
          if (e.status !== 404) throw e;
        });
        await env.DB.prepare("UPDATE blocked_ips SET cf_rule_id = NULL WHERE ip = ?").bind(b.ip).run();
      }
    }
    const message =
      s.enforcement === "challenge"
        ? `${included} of ${blocks.length} blocked ${blocks.length === 1 ? "address" : "addresses"} get a Managed Challenge on ${host}${included < blocks.length ? ` - the rest don't fit in one WAF rule (newest kept)` : ""}. LDAP refuses them in FlareID.`
        : `${blocks.length} blocked ${blocks.length === 1 ? "address is" : "addresses are"} blocked by IP Access Rules on the zone${created ? ` (${created} new)` : ""}.`;
    await setStatus(env, true, message, { zone, host });
  } catch (e) {
    await setStatus(env, false, e instanceof Error ? e.message : String(e), { host });
  }
  return (await enforcementStatus(env))!;
}

export interface SpectrumApp {
  id: string;
  protocol: string;
  hostname: string;
  ipFirewall: boolean;
}

/** The zone's Spectrum apps and whether each honours IP Access Rules (block mode relies on it for LDAP). */
export async function spectrumApps(env: Env): Promise<SpectrumApp[] | { error: string }> {
  const { getCfOne, cfOneReady, cfApi } = await cf();
  const config = await getCfOne(env);
  const host = await webHost(env);
  if (!cfOneReady(config) || !host) return { error: "Cloudflare One isn't connected." };
  try {
    const zone = await findZone(env, host);
    const body = await cfApi(env, config!, `/zones/${zone}/spectrum/apps?per_page=100`);
    return ((body.result as { id: string; protocol?: string; dns?: { name?: string }; ip_firewall?: boolean }[] | undefined) ?? []).map((a) => ({ id: a.id, protocol: a.protocol ?? "", hostname: a.dns?.name ?? "", ipFirewall: Boolean(a.ip_firewall) }));
  } catch (e) {
    return { error: e instanceof Error ? e.message : String(e) };
  }
}

/** Switches on IP Access Rules for a Spectrum app: Spectrum's update replaces the app, so the current definition is sent back with ip_firewall set. */
export async function enableSpectrumIpFirewall(env: Env, appId: string): Promise<void> {
  const { getCfOne, cfApi } = await cf();
  const config = (await getCfOne(env))!;
  const zone = await findZone(env, (await webHost(env))!);
  const app = (await cfApi(env, config, `/zones/${zone}/spectrum/apps/${encodeURIComponent(appId)}`)).result as Record<string, unknown>;
  const { id: _id, created_on: _c, modified_on: _m, ...rest } = app;
  await cfApi(env, config, `/zones/${zone}/spectrum/apps/${encodeURIComponent(appId)}`, { method: "PUT", body: JSON.stringify({ ...rest, ip_firewall: true }) });
}

// ---------------------------------------------------------------------------
// IP investigation
// ---------------------------------------------------------------------------

export interface IpReport {
  ip: string;
  reverseDns: { names: string[]; confirmed: boolean } | { error: string };
  whois:
    | { name: string | null; handle: string | null; range: string | null; country: string | null; owner: string | null; abuse: string | null; registered: string | null; updated: string | null; remarks: string | null; source: string | null }
    | { error: string };
  cloudflare: { asn: string | null; network: string | null; country: string | null; type: string | null; risks: string[] } | { error: string } | null;
  activity: {
    since: string;
    failures: number;
    successes: number;
    info: number;
    firstSeen: string | null;
    lastSeen: string | null;
    byService: { service: string; failures: number; successes: number }[];
    accountsTried: { target: string; n: number }[];
    signedIn: string[];
  };
  blocked: BlockedIp | null;
  allowlistedBy: string | null;
}

async function dohJson(name: string, type: string): Promise<{ data: string; type: number }[]> {
  const res = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`, { headers: { Accept: "application/dns-json" }, signal: AbortSignal.timeout(3000) });
  if (!res.ok) throw new Error(`DNS over HTTPS answered ${res.status}`);
  const body = (await res.json()) as { Answer?: { data: string; type: number }[] };
  return body.Answer ?? [];
}

export function reverseName(ip: string): string {
  if (isIpv4(ip)) return `${ip.split(".").reverse().join(".")}.in-addr.arpa`;
  const g = v6Groups(ip)!;
  return `${g.map((x) => x.toString(16).padStart(4, "0")).join("").split("").reverse().join(".")}.ip6.arpa`;
}

async function reverseDns(ip: string): Promise<IpReport["reverseDns"]> {
  try {
    const names = (await dohJson(reverseName(ip), "PTR")).filter((a) => a.type === 12).map((a) => a.data.replace(/\.$/, ""));
    let confirmed = false;
    if (names[0]) {
      // Forward-confirmed: the name resolves back to this address. Anyone can publish any PTR.
      const fwd = await dohJson(names[0], isIpv4(ip) ? "A" : "AAAA").catch(() => []);
      const want = toBig(ip)?.v;
      confirmed = fwd.some((a) => toBig(a.data)?.v === want);
    }
    return { names, confirmed };
  } catch (e) {
    return { error: e instanceof Error ? e.message : String(e) };
  }
}

type RdapEntity = { roles?: string[]; vcardArray?: [string, [string, unknown, string, unknown][]]; entities?: RdapEntity[]; handle?: string };

function vcard(e: RdapEntity, field: string): string | null {
  const v = e.vcardArray?.[1]?.find((f) => f[0] === field)?.[3];
  return typeof v === "string" ? v : null;
}

function findEntity(list: RdapEntity[] | undefined, role: string): RdapEntity | null {
  for (const e of list ?? []) {
    if (e.roles?.includes(role)) return e;
    const inner = findEntity(e.entities, role);
    if (inner) return inner;
  }
  return null;
}

async function whois(ip: string): Promise<IpReport["whois"]> {
  try {
    // rdap.org redirects to the registry that holds the address (ARIN, RIPE, APNIC, LACNIC, AFRINIC).
    const res = await fetch(`https://rdap.org/ip/${encodeURIComponent(ip)}`, { headers: { Accept: "application/rdap+json, application/json" }, redirect: "follow", signal: AbortSignal.timeout(6000) });
    if (!res.ok) throw new Error(`RDAP answered ${res.status}`);
    const b = (await res.json()) as {
      name?: string; handle?: string; startAddress?: string; endAddress?: string; country?: string; port43?: string;
      cidr0_cidrs?: { v4prefix?: string; v6prefix?: string; length?: number }[];
      entities?: RdapEntity[]; remarks?: { description?: string[] }[]; events?: { eventAction?: string; eventDate?: string }[];
    };
    const cidr = b.cidr0_cidrs?.[0];
    const owner = findEntity(b.entities, "registrant") ?? findEntity(b.entities, "administrative");
    const abuse = findEntity(b.entities, "abuse");
    const event = (a: string) => b.events?.find((e) => e.eventAction === a)?.eventDate?.slice(0, 10) ?? null;
    return {
      name: b.name ?? null,
      handle: b.handle ?? null,
      range: cidr ? `${cidr.v4prefix ?? cidr.v6prefix}/${cidr.length}` : b.startAddress ? `${b.startAddress} - ${b.endAddress}` : null,
      country: b.country ?? null,
      owner: owner ? vcard(owner, "fn") ?? owner.handle ?? null : null,
      abuse: abuse ? vcard(abuse, "email") : null,
      registered: event("registration"),
      updated: event("last changed"),
      remarks: b.remarks?.flatMap((r) => r.description ?? []).join(" ").slice(0, 600) || null,
      source: b.port43 ?? (res.url ? new URL(res.url).hostname : "rdap.org"),
    };
  } catch (e) {
    return { error: e instanceof Error ? e.message : String(e) };
  }
}

async function cloudflareIntel(env: Env, ip: string): Promise<IpReport["cloudflare"]> {
  const { getCfOne, cfOneReady, cfApi } = await cf();
  const config = await getCfOne(env);
  if (!cfOneReady(config)) return null;
  try {
    const body = await cfApi(env, config!, `/accounts/${config!.accountId}/intel/ip?${isIpv4(ip) ? "ipv4" : "ipv6"}=${encodeURIComponent(ip)}`);
    const r = (body.result as { belongs_to_ref?: { value?: string | number; description?: string; country?: string; type?: string }; risk_types?: { name?: string }[] }[] | undefined)?.[0];
    const ref = r?.belongs_to_ref;
    return {
      asn: ref?.value != null ? String(ref.value).replace(/^(?!AS)/, "AS") : null,
      network: ref?.description ?? null,
      country: ref?.country ?? null,
      type: ref?.type ?? null,
      risks: (r?.risk_types ?? []).map((t) => t.name ?? "").filter(Boolean),
    };
  } catch (e) {
    return { error: e instanceof Error ? e.message : String(e) };
  }
}

async function ipActivity(env: Env, ip: string): Promise<IpReport["activity"]> {
  const since = new Date(Date.now() - 30 * 86_400_000).toISOString();
  const match = "at > ? AND (ip = ? OR ip LIKE ? OR ip LIKE ?)";
  const args = [since, ip, `${ip}:%`, `[${ip}]:%`];
  const [totals, services, accounts, signedIn] = await env.DB.batch([
    env.DB.prepare(`SELECT SUM(outcome = 'failure') AS f, SUM(outcome = 'success') AS s, SUM(outcome = 'info') AS i, MIN(at) AS first, MAX(at) AS last FROM audit_log WHERE ${match}`).bind(...args),
    env.DB.prepare(`SELECT substr(action, 1, instr(action || '.', '.') - 1) AS service, SUM(outcome = 'failure') AS failures, SUM(outcome = 'success') AS successes FROM audit_log WHERE ${match} GROUP BY 1 ORDER BY failures + successes DESC LIMIT 12`).bind(...args),
    env.DB.prepare(`SELECT target, COUNT(*) AS n FROM audit_log WHERE ${match} AND outcome = 'failure' AND target IS NOT NULL AND target != '' GROUP BY lower(target) ORDER BY n DESC LIMIT 20`).bind(...args),
    env.DB.prepare(`SELECT DISTINCT COALESCE(actor_upn, target) AS who FROM audit_log WHERE ${match} AND action IN ('login.success', 'ldap.bind.success') LIMIT 20`).bind(...args),
  ]);
  const t = totals!.results[0] as { f: number | null; s: number | null; i: number | null; first: string | null; last: string | null } | undefined;
  return {
    since,
    failures: t?.f ?? 0,
    successes: t?.s ?? 0,
    info: t?.i ?? 0,
    firstSeen: t?.first ?? null,
    lastSeen: t?.last ?? null,
    byService: services!.results as { service: string; failures: number; successes: number }[],
    accountsTried: accounts!.results as { target: string; n: number }[],
    signedIn: (signedIn!.results as { who: string | null }[]).map((r) => r.who ?? "").filter(Boolean),
  };
}

/** Everything about an IP: reverse DNS, whois (RDAP), Cloudflare's view, and what FlareID saw from it. External lookups are cached for a day. */
export async function investigateIp(env: Env, ip: string): Promise<IpReport> {
  if (!isIp(ip)) throw new ThreatError(`"${ip}" isn't an IP address.`);
  const cacheKey = `ipinfo:${ip}`;
  const cached = await env.SESSIONS_KV.get(cacheKey);
  let ext: Pick<IpReport, "reverseDns" | "whois" | "cloudflare">;
  if (cached) ext = JSON.parse(cached) as typeof ext;
  else {
    const [reverse, w, c] = await Promise.all([reverseDns(ip), whois(ip), cloudflareIntel(env, ip)]);
    ext = { reverseDns: reverse, whois: w, cloudflare: c };
    // Failures aren't cached: the next look retries them.
    if (!("error" in reverse) && !("error" in w) && !(c && "error" in c)) await env.SESSIONS_KV.put(cacheKey, JSON.stringify(ext), { expirationTtl: 86_400 });
  }
  const blocks = await activeBlocks(env);
  return {
    ip,
    ...ext,
    activity: await ipActivity(env, ip),
    blocked: blocks.find((b) => coveredBy(ip, b.ip)) ?? null,
    allowlistedBy: allowlisted(await getThreatSettings(env), ip),
  };
}

/** The LDAP listener calls this for a refused connection: counted as a metric, not audited (a scanner would flood the log). */
export function noteRefusedConnection(env: Env): void {
  recordEvent(env, "ldap.refused_blocked_ip");
}
