import type { Env } from "../env.js";
import { logAudit } from "./audit.js";
import { getSetting, setSetting } from "./settings.js";
import { getClientIp, recordRateAttempt } from "./rate-limit.js";
import { describeUserAgent } from "./signin-history.js";

/**
 * The user risk engine.
 *
 * Signals - a failed second factor, a sign-in from a new country, Cloudflare
 * rating someone High - each add points to a person's score when they fire.
 * Points decay with a half-life, so risk fades when the behaviour stops; a
 * signal marked sticky keeps its points until it is resolved (a password
 * change resolves the credential signals, an administrator can resolve
 * anything), so waiting out the decay is no way around it. A signal can also
 * set a floor - a level the person stays at whatever the points say - and
 * once someone reaches High it is held until an administrator clears it or
 * the person fixes the cause.
 *
 * The score maps to a level (none / low / medium / high) using thresholds;
 * an administrator can set a person's risk by hand, either as a floor ("at
 * least medium") or a pin (exactly this level, the engine ignored), with an
 * expiry. The level is stored on the identity (users.risk_*), mirrored into
 * the built-in "User Risk: ..." groups (and so into the groups claim and
 * SCIM), synced to Cloudflare Gateway lists, and decides what the person may
 * do in FlareID itself (levels policy). Every change of level is kept in
 * risk_history and the audit log.
 *
 * Everything is tunable in one settings document (Security -> Risk engine),
 * with a preview of who would land where and a scenario tester.
 */

export type RiskLevel = "none" | "low" | "medium" | "high";
export const RISK_LEVELS: RiskLevel[] = ["none", "low", "medium", "high"];
export type RatedLevel = Exclude<RiskLevel, "none">;
export const RATED_LEVELS: RatedLevel[] = ["low", "medium", "high"];
const rank = (l: RiskLevel) => RISK_LEVELS.indexOf(l);
const maxLevel = (a: RiskLevel, b: RiskLevel): RiskLevel => (rank(a) >= rank(b) ? a : b);
export const isRiskLevel = (v: unknown): v is RiskLevel => RISK_LEVELS.includes(v as RiskLevel);
export const levelLabel = (l: RiskLevel) => (l === "none" ? "None" : l[0]!.toUpperCase() + l.slice(1));

/** The built-in groups that mirror the levels (groups.system = 'risk:{level}'). */
export const RISK_GROUPS: Record<RatedLevel, string> = { high: "User Risk: High", medium: "User Risk: Medium", low: "User Risk: Low" };
/** Names nobody else may give a group - the risk groups and the old watchlist's. */
export const RESERVED_GROUP_NAMES: string[] = [...Object.values(RISK_GROUPS), "Risk watchlist"];

// ---------------------------------------------------------------------------
// Signals and settings
// ---------------------------------------------------------------------------

export type SignalKey =
  | "failed_password"
  | "failed_mfa"
  | "success_after_failures"
  | "password_spray"
  | "new_country"
  | "impossible_travel"
  | "anonymizer"
  | "hosting_network"
  | "new_device"
  | "breached_password"
  | "account_report"
  | "shared_signal"
  | "cloudflare_risk"
  | "ip_reputation"
  | "access_denied"
  | "gateway_blocks"
  | "takeover_pattern"
  | "dormant_account";

type ParamKey = "count" | "windowMinutes" | "windowHours" | "longCount" | "longWindowHours" | "days" | "speedKmh" | "accounts";

export interface SignalSetting {
  enabled: boolean;
  points: number;
  /** Keeps its points (and floor) until resolved, instead of decaying. */
  sticky: boolean;
  /** A level the person stays at while the signal is live ("none" = no floor). */
  floor: RiskLevel;
  count?: number;
  windowMinutes?: number;
  windowHours?: number;
  longCount?: number;
  longWindowHours?: number;
  days?: number;
  speedKmh?: number;
  accounts?: number;
}

export interface SignalDef {
  key: SignalKey;
  label: string;
  description: string;
  source: "FlareID" | "Sign-in request" | "Cloudflare";
  params: { key: ParamKey; label: string; min: number; max: number }[];
  /** Resolved by a password change (credential signals). */
  credential?: boolean;
  defaults: SignalSetting;
}

const off = (points: number, extra: Partial<SignalSetting> = {}): SignalSetting => ({ enabled: true, points, sticky: false, floor: "none", ...extra });

export const SIGNALS: SignalDef[] = [
  {
    key: "failed_password",
    label: "Failed passwords",
    description: "Wrong passwords for this person: a burst in a short window, or a slow build-up over a long one.",
    source: "FlareID",
    credential: true,
    params: [
      { key: "count", label: "Failures", min: 1, max: 100 },
      { key: "windowMinutes", label: "within minutes", min: 1, max: 1440 },
      { key: "longCount", label: "or failures", min: 1, max: 1000 },
      { key: "longWindowHours", label: "within hours", min: 1, max: 720 },
    ],
    defaults: off(15, { count: 5, windowMinutes: 15, longCount: 20, longWindowHours: 168 }),
  },
  {
    key: "failed_mfa",
    label: "Failed second factor",
    description: "The right password followed by wrong codes: the password is probably known to someone else.",
    source: "FlareID",
    credential: true,
    params: [
      { key: "count", label: "Failures", min: 1, max: 100 },
      { key: "windowMinutes", label: "within minutes", min: 1, max: 1440 },
    ],
    defaults: off(35, { sticky: true, count: 3, windowMinutes: 15 }),
  },
  {
    key: "success_after_failures",
    label: "Success after failed passwords",
    description: "A sign-in that succeeds soon after the failed-password signal fired.",
    source: "FlareID",
    credential: true,
    params: [{ key: "windowMinutes", label: "Within minutes", min: 1, max: 1440 }],
    defaults: off(25, { sticky: true, windowMinutes: 60 }),
  },
  {
    key: "password_spray",
    label: "Password spraying from their IP",
    description: "Signing in from an IP address that failed against many different accounts.",
    source: "FlareID",
    credential: true,
    params: [
      { key: "accounts", label: "Accounts", min: 2, max: 1000 },
      { key: "windowMinutes", label: "within minutes", min: 1, max: 1440 },
    ],
    defaults: off(25, { accounts: 5, windowMinutes: 60 }),
  },
  {
    key: "new_country",
    label: "New country",
    description: "A sign-in from a country this person has not signed in from recently.",
    source: "Sign-in request",
    params: [{ key: "days", label: "Not seen in days", min: 1, max: 365 }],
    defaults: off(10, { days: 90 }),
  },
  {
    key: "impossible_travel",
    label: "Impossible travel",
    description: "Two sign-ins further apart than anyone could travel in the time between them.",
    source: "Sign-in request",
    params: [{ key: "speedKmh", label: "Faster than km/h", min: 100, max: 5000 }],
    defaults: off(40, { speedKmh: 900 }),
  },
  {
    key: "anonymizer",
    label: "Tor",
    description: "A sign-in from a Tor exit node.",
    source: "Sign-in request",
    params: [],
    defaults: off(30),
  },
  {
    key: "hosting_network",
    label: "Hosting network",
    description: "A sign-in from a cloud or hosting provider's network (the networks list below), where people rarely are.",
    source: "Sign-in request",
    params: [],
    defaults: off(15),
  },
  {
    key: "new_device",
    label: "New device",
    description: "A sign-in from a browser and system (Safari on iOS, say) this person has not used recently. Browser updates do not count.",
    source: "Sign-in request",
    params: [{ key: "days", label: "Not seen in days", min: 1, max: 365 }],
    defaults: off(5, { days: 90 }),
  },
  {
    key: "breached_password",
    label: "Breached password",
    description: "The password used to sign in appears in known breaches (checked privately with Have I Been Pwned).",
    source: "FlareID",
    credential: true,
    params: [],
    defaults: off(40, { sticky: true }),
  },
  {
    key: "account_report",
    label: '"This wasn\'t me" report',
    description: "The person reported a session or device they don't recognise.",
    source: "FlareID",
    params: [],
    defaults: off(30, { sticky: true, floor: "high" }),
  },
  {
    key: "shared_signal",
    label: "Security signal received",
    description: "A security event about this person from a Shared Signals transmitter.",
    source: "FlareID",
    params: [],
    defaults: off(40, { sticky: true, floor: "medium" }),
  },
  {
    key: "cloudflare_risk",
    label: "Cloudflare Zero Trust risk",
    description: "Cloudflare's own risk level for this person, mapped to a floor below. Needs the Cloudflare connection.",
    source: "Cloudflare",
    params: [],
    defaults: off(0),
  },
  {
    key: "ip_reputation",
    label: "Risky IP address",
    description: "Cloudflare's threat intelligence lists the sign-in IP as risky: an anonymiser, botnet, malware or similar. Needs the Cloudflare connection with Intel Read.",
    source: "Cloudflare",
    params: [],
    defaults: off(30),
  },
  {
    key: "access_denied",
    label: "Denied by Cloudflare Access",
    description: "Cloudflare Access refused this person repeatedly - blocked by policy, wrong country or device. Read from the Access authentication logs every hour.",
    source: "Cloudflare",
    params: [
      { key: "count", label: "Denials", min: 1, max: 1000 },
      { key: "windowMinutes", label: "within minutes", min: 5, max: 1440 },
    ],
    defaults: off(10, { count: 5, windowMinutes: 60 }),
  },
  {
    key: "gateway_blocks",
    label: "Blocked by Gateway",
    description: "Cloudflare Gateway blocked many DNS lookups from this person's devices (malware, phishing, or anything your policies block). Read from Gateway analytics every hour; needs Account Analytics Read and Zero Trust PII Read.",
    source: "Cloudflare",
    params: [
      { key: "count", label: "Blocked lookups", min: 1, max: 100000 },
      { key: "windowHours", label: "within hours", min: 1, max: 72 },
    ],
    defaults: off(15, { count: 20, windowHours: 24 }),
  },
  {
    key: "takeover_pattern",
    label: "Account-takeover pattern",
    description: "The password changed, or a second factor or passkey was removed or replaced, soon after a risky sign-in (new country, impossible travel, Tor, hosting network, risky IP, spraying or failed codes). Adding a sign-in method does not count.",
    source: "FlareID",
    params: [{ key: "windowHours", label: "Within hours", min: 1, max: 168 }],
    defaults: off(40, { sticky: true, windowHours: 24 }),
  },
  {
    key: "dormant_account",
    label: "Dormant account active again",
    description: "A sign-in after a long time without one.",
    source: "FlareID",
    params: [{ key: "days", label: "No sign-in for days", min: 7, max: 365 }],
    defaults: off(20, { days: 90 }),
  },
];

export const SIGNAL_BY_KEY = new Map(SIGNALS.map((s) => [s.key, s]));

export interface LevelPolicy {
  signIn: "allow" | "mfa" | "block";
  /** Sign the person out everywhere when they reach this level. */
  revokeSessions: boolean;
  requestAccess: boolean;
  console: "allow" | "stepup" | "block";
  personalTokens: boolean;
}

export interface RiskSettings {
  halfLifeHours: number;
  thresholds: Record<RatedLevel, number>;
  /** Once High, stay High until cleared or fixed - decay alone does not lower it. */
  holdHigh: boolean;
  retentionDays: number;
  /** Networks (ASNs) counted as hosting providers. */
  hostingAsns: number[];
  /** Cloudflare's level -> the floor it sets here. */
  cfMap: Record<RatedLevel, RiskLevel>;
  signals: Record<SignalKey, SignalSetting>;
  levels: Record<RatedLevel, LevelPolicy>;
}

/** AWS, Google Cloud, Azure, DigitalOcean, OVH, Hetzner, Linode/Akamai, Vultr, Oracle, Alibaba, Tencent, Scaleway, Contabo, Leaseweb, M247. */
export const DEFAULT_HOSTING_ASNS = [16509, 14618, 15169, 396982, 8075, 14061, 16276, 24940, 63949, 20473, 31898, 45102, 132203, 12876, 51167, 60781, 9009];

export const DEFAULT_RISK_SETTINGS: RiskSettings = {
  halfLifeHours: 24,
  thresholds: { low: 1, medium: 40, high: 70 },
  holdHigh: true,
  retentionDays: 90,
  hostingAsns: DEFAULT_HOSTING_ASNS,
  cfMap: { low: "low", medium: "medium", high: "high" },
  signals: Object.fromEntries(SIGNALS.map((s) => [s.key, s.defaults])) as Record<SignalKey, SignalSetting>,
  levels: {
    low: { signIn: "allow", revokeSessions: false, requestAccess: true, console: "allow", personalTokens: true },
    medium: { signIn: "mfa", revokeSessions: false, requestAccess: false, console: "stepup", personalTokens: true },
    high: { signIn: "block", revokeSessions: true, requestAccess: false, console: "block", personalTokens: false },
  },
};

const SETTINGS_KEY = "risk.settings";
const clamp = (v: unknown, min: number, max: number, dflt: number) => {
  const n = Number(v);
  return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : dflt;
};

/** Merges a stored or submitted document over the defaults, clamping every number - an odd value never breaks scoring. */
export function normalizeRiskSettings(raw: unknown): RiskSettings {
  const r = (raw && typeof raw === "object" ? raw : {}) as Partial<RiskSettings> & Record<string, unknown>;
  const d = DEFAULT_RISK_SETTINGS;
  const t = (r.thresholds ?? {}) as Partial<Record<RatedLevel, number>>;
  const low = clamp(t.low, 1, 1000, d.thresholds.low);
  const medium = clamp(t.medium, low, 1000, Math.max(low, d.thresholds.medium));
  const high = clamp(t.high, medium, 1000, Math.max(medium, d.thresholds.high));
  const signals = {} as Record<SignalKey, SignalSetting>;
  for (const def of SIGNALS) {
    const s = ((r.signals ?? {}) as Record<string, Partial<SignalSetting>>)[def.key] ?? {};
    const out: SignalSetting = {
      enabled: typeof s.enabled === "boolean" ? s.enabled : def.defaults.enabled,
      points: clamp(s.points, 0, 1000, def.defaults.points),
      sticky: typeof s.sticky === "boolean" ? s.sticky : def.defaults.sticky,
      floor: isRiskLevel(s.floor) ? s.floor : def.defaults.floor,
    };
    for (const p of def.params) out[p.key] = clamp(s[p.key], p.min, p.max, def.defaults[p.key] ?? p.min);
    signals[def.key] = out;
  }
  const levels = {} as Record<RatedLevel, LevelPolicy>;
  for (const l of RATED_LEVELS) {
    const v = ((r.levels ?? {}) as Record<string, Partial<LevelPolicy>>)[l] ?? {};
    const dl = d.levels[l];
    levels[l] = {
      signIn: v.signIn === "allow" || v.signIn === "mfa" || v.signIn === "block" ? v.signIn : dl.signIn,
      revokeSessions: typeof v.revokeSessions === "boolean" ? v.revokeSessions : dl.revokeSessions,
      requestAccess: typeof v.requestAccess === "boolean" ? v.requestAccess : dl.requestAccess,
      console: v.console === "allow" || v.console === "stepup" || v.console === "block" ? v.console : dl.console,
      personalTokens: typeof v.personalTokens === "boolean" ? v.personalTokens : dl.personalTokens,
    };
  }
  const cf = (r.cfMap ?? {}) as Partial<Record<RatedLevel, RiskLevel>>;
  return {
    halfLifeHours: clamp(r.halfLifeHours, 1, 24 * 90, d.halfLifeHours),
    thresholds: { low, medium, high },
    holdHigh: typeof r.holdHigh === "boolean" ? r.holdHigh : d.holdHigh,
    retentionDays: clamp(r.retentionDays, 7, 730, d.retentionDays),
    hostingAsns: Array.isArray(r.hostingAsns) ? [...new Set(r.hostingAsns.map(Number).filter((n) => Number.isInteger(n) && n > 0))].slice(0, 500) : d.hostingAsns,
    cfMap: { low: isRiskLevel(cf.low) ? cf.low : d.cfMap.low, medium: isRiskLevel(cf.medium) ? cf.medium : d.cfMap.medium, high: isRiskLevel(cf.high) ? cf.high : d.cfMap.high },
    signals,
    levels,
  };
}

let settingsCache: { value: RiskSettings; at: number } | null = null;

export async function getRiskSettings(env: Env): Promise<RiskSettings> {
  if (settingsCache && Date.now() - settingsCache.at < 30_000) return settingsCache.value;
  let raw: unknown = null;
  try {
    raw = JSON.parse((await getSetting(env, SETTINGS_KEY)) ?? "null");
  } catch {
    raw = null;
  }
  const value = normalizeRiskSettings(raw);
  settingsCache = { value, at: Date.now() };
  return value;
}

export async function saveRiskSettings(env: Env, raw: unknown): Promise<RiskSettings> {
  const value = normalizeRiskSettings(raw);
  await setSetting(env, SETTINGS_KEY, JSON.stringify(value));
  settingsCache = { value, at: Date.now() };
  return value;
}

/** Tests reset the database but not this isolate-level cache. */
export function riskClearCaches(): void {
  settingsCache = null;
}

// ---------------------------------------------------------------------------
// Scoring
// ---------------------------------------------------------------------------

export interface RiskEventRow {
  id: number;
  user_id: number;
  signal: string;
  points: number;
  sticky: number;
  floor: string;
  detail: string;
  ip: string | null;
  at: string;
  resolved_at: string | null;
  resolved_by: string | null;
}

export interface ManualRisk {
  mode: "floor" | "pin";
  level: RiskLevel;
  reason: string;
  set_by: string;
  set_at: string;
  expires_at: string | null;
}

export interface RiskReason {
  signal: string;
  label: string;
  points: number;
  sticky: boolean;
  floor: RiskLevel;
  detail: string;
  at: string;
}

export interface Assessment {
  score: number;
  /** The level the signals and floors give, before holding and manual settings. */
  engineLevel: RiskLevel;
  level: RiskLevel;
  held: boolean;
  manual: ManualRisk | null;
  reasons: RiskReason[];
}

export function levelForScore(score: number, s: RiskSettings): RiskLevel {
  if (score >= s.thresholds.high) return "high";
  if (score >= s.thresholds.medium) return "medium";
  if (score >= s.thresholds.low) return "low";
  return "none";
}

/** Pure scoring: unresolved events, decayed to `now`, plus floors, the hold and any manual setting. */
export function assess(events: Pick<RiskEventRow, "signal" | "points" | "sticky" | "floor" | "detail" | "at" | "resolved_at">[], s: RiskSettings, now: number, manual: ManualRisk | null, held: boolean): Assessment {
  let score = 0;
  let floor: RiskLevel = "none";
  const reasons: RiskReason[] = [];
  for (const e of events) {
    if (e.resolved_at) continue;
    const cfg = s.signals[e.signal as SignalKey];
    if (cfg && !cfg.enabled) continue;
    const ageH = Math.max(0, (now - Date.parse(e.at)) / 3_600_000);
    const current = e.sticky ? e.points : e.points * Math.pow(0.5, ageH / s.halfLifeHours);
    const floorLive = isRiskLevel(e.floor) && e.floor !== "none" && (e.sticky || ageH < s.halfLifeHours * 2);
    if (current < 0.5 && !floorLive) continue;
    score += current;
    if (floorLive) floor = maxLevel(floor, e.floor as RiskLevel);
    reasons.push({ signal: e.signal, label: SIGNAL_BY_KEY.get(e.signal as SignalKey)?.label ?? e.signal, points: Math.round(current * 10) / 10, sticky: Boolean(e.sticky), floor: floorLive ? (e.floor as RiskLevel) : "none", detail: e.detail, at: e.at });
  }
  score = Math.round(score * 10) / 10;
  const engineLevel = maxLevel(levelForScore(score, s), floor);
  let level = s.holdHigh && held ? "high" : engineLevel;
  if (manual) level = manual.mode === "pin" ? manual.level : maxLevel(level, manual.level);
  reasons.sort((a, b) => b.points - a.points || (a.floor === b.floor ? 0 : rank(b.floor) - rank(a.floor)));
  return { score, engineLevel, level, held: s.holdHigh && held, manual, reasons: reasons.slice(0, 8) };
}

// ---------------------------------------------------------------------------
// Storage and applying a level
// ---------------------------------------------------------------------------

interface UserRiskRow {
  id: number;
  upn: string;
  risk_level: string;
  risk_held: string;
  risk_grace_until: string | null;
}

async function liveManual(env: Env, userId: number): Promise<ManualRisk | null> {
  const row = await env.DB.prepare("SELECT mode, level, reason, set_by, set_at, expires_at FROM risk_manual WHERE user_id = ?").bind(userId).first<ManualRisk>();
  if (!row) return null;
  if (row.expires_at && Date.parse(row.expires_at) <= Date.now()) {
    await env.DB.prepare("DELETE FROM risk_manual WHERE user_id = ?").bind(userId).run();
    return null;
  }
  return row;
}

async function liveEvents(env: Env, userId: number, s: RiskSettings): Promise<RiskEventRow[]> {
  const since = new Date(Date.now() - s.retentionDays * 86_400_000).toISOString();
  return (await env.DB.prepare("SELECT * FROM risk_events WHERE user_id = ? AND resolved_at IS NULL AND at > ? ORDER BY at DESC LIMIT 500").bind(userId, since).all<RiskEventRow>()).results;
}

export async function assessUser(env: Env, userId: number): Promise<Assessment | null> {
  const user = await env.DB.prepare("SELECT id, upn, risk_level, risk_held, risk_grace_until FROM users WHERE id = ?").bind(userId).first<UserRiskRow>();
  if (!user) return null;
  const s = await getRiskSettings(env);
  return assess(await liveEvents(env, userId, s), s, Date.now(), await liveManual(env, userId), user.risk_held === "high");
}

/** Creates the three built-in groups when missing (the watchlist migration renamed the old group into "User Risk: High"). */
export async function ensureRiskGroups(env: Env): Promise<Record<RatedLevel, number>> {
  const ids = {} as Record<RatedLevel, number>;
  for (const l of RATED_LEVELS) {
    const system = `risk:${l}`;
    let row = await env.DB.prepare("SELECT id FROM groups WHERE system = ?").bind(system).first<{ id: number }>();
    if (!row) {
      await env.DB.prepare("INSERT INTO groups (name, description, system, builtin) VALUES (?, ?, ?, 1) ON CONFLICT(name) DO NOTHING")
        .bind(RISK_GROUPS[l], `People the risk engine rates ${levelLabel(l)}. Membership follows the engine; set a person's risk on their page.`, system)
        .run();
      row = await env.DB.prepare("SELECT id FROM groups WHERE system = ?").bind(system).first<{ id: number }>();
      if (!row) throw new Error(`The name "${RISK_GROUPS[l]}" is held by a group that is not the built-in risk group - rename or delete it first.`);
    }
    ids[l] = row.id;
  }
  return ids;
}

async function syncRiskGroups(env: Env, userId: number, level: RiskLevel): Promise<void> {
  const ids = await ensureRiskGroups(env);
  await env.DB.batch([
    env.DB.prepare("DELETE FROM group_members WHERE user_id = ? AND group_id IN (?, ?, ?)").bind(userId, ids.low, ids.medium, ids.high),
    ...(level === "none" ? [] : [env.DB.prepare("INSERT OR IGNORE INTO group_members (group_id, user_id) VALUES (?, ?)").bind(ids[level], userId)]),
  ]);
}

export interface ApplyOptions {
  /** Who or what caused this recalculation, for history and audit ("risk engine" by default). */
  actor?: string;
  cause?: string;
  /** Lets the caller run the Cloudflare list sync after the response. */
  defer?: (p: Promise<unknown>) => void;
  request?: Request;
}

/**
 * Recalculates a person's risk and makes everything follow: the stored level,
 * the built-in groups, SCIM, history and audit, Cloudflare lists, signing out
 * on entering a level that says so, and a Shared Signals event on reaching High.
 */
export async function applyRisk(env: Env, userId: number, opts: ApplyOptions = {}): Promise<Assessment | null> {
  const user = await env.DB.prepare("SELECT id, upn, risk_level, risk_held, risk_grace_until FROM users WHERE id = ?").bind(userId).first<UserRiskRow>();
  if (!user) return null;
  const s = await getRiskSettings(env);
  const manual = await liveManual(env, userId);
  const a = assess(await liveEvents(env, userId, s), s, Date.now(), manual, user.risk_held === "high");
  const held = s.holdHigh && (a.engineLevel === "high" || user.risk_held === "high") ? "high" : "";
  const before = (isRiskLevel(user.risk_level) ? user.risk_level : "none") as RiskLevel;
  const now = new Date().toISOString();
  await env.DB.prepare("UPDATE users SET risk_level = ?, risk_score = ?, risk_reasons = ?, risk_updated_at = ?, risk_held = ? WHERE id = ?")
    .bind(a.level, a.score, JSON.stringify(a.reasons.slice(0, 5)), now, held, userId)
    .run();
  if (before === a.level) return a;

  const actor = opts.actor ?? "risk engine";
  const cause = opts.cause ?? (a.manual ? `manual ${a.manual.mode}` : a.reasons[0]?.label ?? (a.level === "none" ? "risk faded" : "signals"));
  await env.DB.prepare("INSERT INTO risk_history (user_id, at, from_level, to_level, score, cause, actor) VALUES (?, ?, ?, ?, ?, ?, ?)").bind(userId, now, before, a.level, a.score, cause.slice(0, 300), actor.slice(0, 200)).run();
  await logAudit(env, null, "user.risk_changed", user.upn, { from: before, to: a.level, score: a.score, cause, by: actor }, opts.request);
  await syncRiskGroups(env, userId, a.level);
  const { pushUsersById } = await import("./scim-client.js");
  await pushUsersById(env, [userId]).catch(() => undefined);

  const rising = rank(a.level) > rank(before);
  const policy = a.level === "none" ? null : s.levels[a.level];
  if (rising && policy?.revokeSessions && !graceActive(user.risk_grace_until)) {
    const { revokeAllSessionsForUser } = await import("./sessions.js");
    const n = await revokeAllSessionsForUser(env, userId);
    if (n) await logAudit(env, null, "user.risk_sessions_revoked", user.upn, { level: a.level, sessions: n }, opts.request);
  }
  if (rising && a.level === "high") {
    const { emitAndDrain, SSF_EVENTS } = await import("./ssf.js");
    await emitAndDrain(env, SSF_EVENTS["risc.credential-change-required"], { format: "email", email: user.upn }).catch(() => undefined);
  }
  await setSetting(env, "risk.lists_dirty", "1");
  const sync = syncRiskLists(env).catch(() => undefined);
  if (opts.defer) opts.defer(sync);
  else await sync;
  return a;
}

/** Pushes the three User Risk lists to Cloudflare when the connection and the list syncs are on; fails soft. */
export async function syncRiskLists(env: Env): Promise<void> {
  const { getCfOne, cfOneReady, syncLists } = await import("./cfone.js");
  const config = await getCfOne(env);
  if (!cfOneReady(config)) return;
  await syncLists(env, config!, ["risk-high", "risk-medium", "risk-low"]);
  await setSetting(env, "risk.lists_dirty", "");
}

export function graceActive(until: string | null | undefined): boolean {
  return Boolean(until && Date.parse(until) > Date.now());
}

// ---------------------------------------------------------------------------
// Recording signals
// ---------------------------------------------------------------------------

export interface SignalInput {
  detail?: string;
  ip?: string | null;
  /** Overrides the configured points/floor (Cloudflare's mapped level). */
  points?: number;
  floor?: RiskLevel;
  /** Skip when the same signal already fired within this many minutes. */
  dedupeMinutes?: number;
}

/** Records one signal without recalculating; returns whether it was recorded. */
export async function addSignal(env: Env, userId: number, signal: SignalKey, input: SignalInput = {}): Promise<boolean> {
  const s = await getRiskSettings(env);
  const cfg = s.signals[signal];
  if (!cfg?.enabled) return false;
  if (input.dedupeMinutes) {
    const since = new Date(Date.now() - input.dedupeMinutes * 60_000).toISOString();
    if (await env.DB.prepare("SELECT 1 FROM risk_events WHERE user_id = ? AND signal = ? AND resolved_at IS NULL AND at > ?").bind(userId, signal, since).first()) return false;
  }
  await env.DB.prepare("INSERT INTO risk_events (user_id, signal, points, sticky, floor, detail, ip, at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
    .bind(userId, signal, input.points ?? cfg.points, cfg.sticky ? 1 : 0, input.floor ?? cfg.floor, (input.detail ?? "").slice(0, 300), input.ip ?? null, new Date().toISOString())
    .run();
  return true;
}

/** Records a signal and recalculates. */
export async function recordSignal(env: Env, userId: number, signal: SignalKey, input: SignalInput = {}, opts: ApplyOptions = {}): Promise<Assessment | null> {
  if (!(await addSignal(env, userId, signal, input))) return null;
  return applyRisk(env, userId, { cause: SIGNAL_BY_KEY.get(signal)?.label, ...opts });
}

/** A wrong password for a known account: the burst and slow-build counters, and the per-IP spraying check. */
export async function noteFailedPassword(env: Env, userId: number, ip: string | null, opts: ApplyOptions = {}): Promise<void> {
  const s = await getRiskSettings(env);
  const cfg = s.signals.failed_password;
  if (cfg.enabled) {
    const burst = await recordRateAttempt(env, `risk:pw:${userId}`, (cfg.count ?? 5) - 1, cfg.windowMinutes ?? 15);
    const slow = await recordRateAttempt(env, `risk:pwl:${userId}`, (cfg.longCount ?? 20) - 1, (cfg.longWindowHours ?? 168) * 60);
    if (burst || slow) {
      await recordSignal(env, userId, "failed_password", { ip, detail: burst ? `${cfg.count}+ failed passwords within ${cfg.windowMinutes} minutes` : `${cfg.longCount}+ failed passwords within ${cfg.longWindowHours} hours`, dedupeMinutes: cfg.windowMinutes }, opts);
    }
  }
  const spray = s.signals.password_spray;
  if (spray.enabled && ip) {
    const since = new Date(Date.now() - (spray.windowMinutes ?? 60) * 60_000).toISOString();
    const row = await env.DB.prepare("SELECT COUNT(DISTINCT target) AS n FROM audit_log WHERE action = 'login.failed' AND ip = ? AND at > ?").bind(ip, since).first<{ n: number }>();
    if ((row?.n ?? 0) >= (spray.accounts ?? 5)) await env.SESSIONS_KV.put(`risk:spray:${ip}`, "1", { expirationTtl: Math.max(60, (spray.windowMinutes ?? 60) * 60) });
  }
}

/** The right password, then a wrong second factor. */
export async function noteFailedMfa(env: Env, userId: number, ip: string | null, opts: ApplyOptions = {}): Promise<void> {
  const cfg = (await getRiskSettings(env)).signals.failed_mfa;
  if (!cfg.enabled) return;
  if (await recordRateAttempt(env, `risk:mfa:${userId}`, (cfg.count ?? 3) - 1, cfg.windowMinutes ?? 15)) {
    await recordSignal(env, userId, "failed_mfa", { ip, detail: `${cfg.count}+ wrong codes after the right password within ${cfg.windowMinutes} minutes`, dedupeMinutes: cfg.windowMinutes }, opts);
  }
}

interface CfMeta {
  country?: string;
  latitude?: string | number;
  longitude?: string | number;
  asn?: number;
  asOrganization?: string;
}

function distanceKm(lat1: number, lon1: number, lat2: number, lon2: number): number {
  const toRad = (d: number) => (d * Math.PI) / 180;
  const dLat = toRad(lat2 - lat1);
  const dLon = toRad(lon2 - lon1);
  const h = Math.sin(dLat / 2) ** 2 + Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) ** 2;
  return 2 * 6371 * Math.asin(Math.sqrt(h));
}

/**
 * Everything a successful sign-in can tell the engine, before the session is
 * minted (so a risky sign-in can be stopped by the level it produces): where
 * it came from compared with before, the network, the device, whether it
 * follows failed passwords or comes from a spraying IP, and Cloudflare's own
 * level. Records the sign-in's location, then recalculates once.
 */
export async function assessSignIn(env: Env, userId: number, request: Request, opts: ApplyOptions = {}): Promise<Assessment | null> {
  const s = await getRiskSettings(env);
  const cf = ((request as Request & { cf?: CfMeta }).cf ?? {}) as CfMeta;
  const ip = getClientIp(request);
  const ua = request.headers.get("User-Agent") ?? "";
  // The browser and system, not the exact version: an update is not a new device.
  const device = describeUserAgent(ua);
  const lat = cf.latitude !== undefined ? Number(cf.latitude) : NaN;
  const lon = cf.longitude !== undefined ? Number(cf.longitude) : NaN;
  const lookbackDays = Math.max(s.signals.new_country.days ?? 90, s.signals.new_device.days ?? 90);
  const prior = (
    await env.DB.prepare("SELECT at, country, lat, lon, device FROM sign_in_geo WHERE user_id = ? AND at > ? ORDER BY at DESC LIMIT 200")
      .bind(userId, new Date(Date.now() - lookbackDays * 86_400_000).toISOString())
      .all<{ at: string; country: string | null; lat: number | null; lon: number | null; device: string | null }>()
  ).results;
  const within = (days: number) => prior.filter((p) => Date.parse(p.at) > Date.now() - days * 86_400_000);
  // The second step of the same sign-in (a code after the password) is not a
  // new sign-in: same browser and address within minutes - just recalculate.
  const lastSeen = (await env.DB.prepare("SELECT at, ip, device FROM sign_in_geo WHERE user_id = ? ORDER BY at DESC LIMIT 1").bind(userId).first<{ at: string; ip: string | null; device: string | null }>());
  if (lastSeen && lastSeen.ip === ip && lastSeen.device === (device || null) && Date.now() - Date.parse(lastSeen.at) < 10 * 60_000) return applyRisk(env, userId, { cause: "sign-in", ...opts });
  const dormantDays = s.signals.dormant_account.days ?? 90;
  if (lastSeen && Date.now() - Date.parse(lastSeen.at) > dormantDays * 86_400_000) {
    await addSignal(env, userId, "dormant_account", { ip, detail: `First sign-in since ${lastSeen.at.slice(0, 10)} (over ${dormantDays} days)` });
  }
  if (ip && s.signals.ip_reputation.enabled) await checkIpReputation(env, userId, ip).catch(() => undefined);

  if (cf.country && cf.country !== "T1" && prior.length) {
    const seen = within(s.signals.new_country.days ?? 90);
    if (seen.length && !seen.some((p) => p.country === cf.country)) await addSignal(env, userId, "new_country", { ip, detail: `First sign-in from ${cf.country} in ${s.signals.new_country.days} days` });
  }
  const last = prior.find((p) => p.lat !== null && p.lon !== null);
  if (last && Number.isFinite(lat) && Number.isFinite(lon)) {
    const km = distanceKm(last.lat!, last.lon!, lat, lon);
    const hours = Math.max((Date.now() - Date.parse(last.at)) / 3_600_000, 1 / 60);
    if (km > 500 && km / hours > (s.signals.impossible_travel.speedKmh ?? 900)) {
      await addSignal(env, userId, "impossible_travel", { ip, detail: `${Math.round(km)} km from the previous sign-in (${last.country ?? "?"} → ${cf.country ?? "?"}) in ${hours < 1 ? `${Math.round(hours * 60)} minutes` : `${hours.toFixed(1)} hours`}` });
    }
  }
  if (cf.country === "T1") await addSignal(env, userId, "anonymizer", { ip, detail: "Signed in through Tor" });
  if (cf.asn && s.hostingAsns.includes(Number(cf.asn))) await addSignal(env, userId, "hosting_network", { ip, detail: `Signed in from ${cf.asOrganization ?? "a hosting network"} (AS${cf.asn})` });
  if (device && prior.length) {
    // Older rows hold a hash of the whole User-Agent. They can't say
    // which browser it was, so on their own they never make a device new.
    const seen = within(s.signals.new_device.days ?? 90).filter((p) => p.device && !/^[0-9a-f]{16}$/.test(p.device));
    if (seen.length && !seen.some((p) => p.device === device)) await addSignal(env, userId, "new_device", { ip, detail: `${device}: not seen in ${s.signals.new_device.days} days` });
  }
  const saf = s.signals.success_after_failures;
  if (saf.enabled) {
    const since = new Date(Date.now() - (saf.windowMinutes ?? 60) * 60_000).toISOString();
    if (await env.DB.prepare("SELECT 1 FROM risk_events WHERE user_id = ? AND signal = 'failed_password' AND resolved_at IS NULL AND at > ?").bind(userId, since).first()) {
      await addSignal(env, userId, "success_after_failures", { ip, detail: `Signed in within ${saf.windowMinutes} minutes of repeated failed passwords`, dedupeMinutes: saf.windowMinutes });
    }
  }
  if (ip && (await env.SESSIONS_KV.get(`risk:spray:${ip}`))) await addSignal(env, userId, "password_spray", { ip, detail: `Signed in from ${ip}, which failed against many accounts`, dedupeMinutes: 60 });
  if (s.signals.cloudflare_risk.enabled) await importCloudflareRisk(env, userId).catch(() => undefined);

  await env.DB.prepare("INSERT INTO sign_in_geo (user_id, at, ip, country, lat, lon, asn, as_org, device) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
    .bind(userId, new Date().toISOString(), ip, cf.country ?? null, Number.isFinite(lat) ? lat : null, Number.isFinite(lon) ? lon : null, cf.asn ? Number(cf.asn) : null, cf.asOrganization ?? null, device || null)
    .run();
  return applyRisk(env, userId, { cause: "sign-in", ...opts });
}

/**
 * Cloudflare's Zero Trust risk level for the person, as a floor: a new event
 * when the mapped level changes, the old one resolved; nothing (and old events
 * resolved) when Cloudflare rates them below the mapping. Does not recalculate.
 */
export async function importCloudflareRisk(env: Env, userId: number): Promise<void> {
  const s = await getRiskSettings(env);
  if (!s.signals.cloudflare_risk.enabled) return;
  const { getCfOne, cfOneReady, riskScoreFor } = await import("./cfone.js");
  const config = await getCfOne(env);
  if (!cfOneReady(config)) return;
  const upn = (await env.DB.prepare("SELECT upn FROM users WHERE id = ?").bind(userId).first<{ upn: string }>())?.upn;
  if (!upn) return;
  const score = await riskScoreFor(env, config!, upn);
  if (!score) return;
  const mapped: RiskLevel = score.level === "low" || score.level === "medium" || score.level === "high" ? s.cfMap[score.level] : "none";
  const current = await env.DB.prepare("SELECT id, floor FROM risk_events WHERE user_id = ? AND signal = 'cloudflare_risk' AND resolved_at IS NULL ORDER BY at DESC LIMIT 1").bind(userId).first<{ id: number; floor: string }>();
  if (current?.floor === mapped) return;
  if (current) await env.DB.prepare("UPDATE risk_events SET resolved_at = ?, resolved_by = 'cloudflare' WHERE user_id = ? AND signal = 'cloudflare_risk' AND resolved_at IS NULL").bind(new Date().toISOString(), userId).run();
  if (mapped !== "none") {
    await env.DB.prepare("INSERT INTO risk_events (user_id, signal, points, sticky, floor, detail, at) VALUES (?, 'cloudflare_risk', ?, 1, ?, ?, ?)")
      .bind(userId, s.signals.cloudflare_risk.points, mapped, `Cloudflare Zero Trust rates this person ${score.level}`, new Date().toISOString())
      .run();
  }
}

// ---------------------------------------------------------------------------
// Cloudflare sources (phase 2): IP reputation, Access denials, Gateway blocks
// ---------------------------------------------------------------------------

export interface SourceStatus {
  at: string;
  ok: boolean;
  message: string;
}

async function setSourceStatus(env: Env, key: string, ok: boolean, message: string): Promise<void> {
  await setSetting(env, `risk.source.${key}`, JSON.stringify({ at: new Date().toISOString(), ok, message: message.slice(0, 300) }));
}

export async function riskSourceStatus(env: Env): Promise<Record<string, SourceStatus | null>> {
  const out: Record<string, SourceStatus | null> = {};
  for (const k of ["ip_reputation", "access_denied", "gateway_blocks"]) {
    try {
      out[k] = JSON.parse((await getSetting(env, `risk.source.${k}`)) ?? "null") as SourceStatus | null;
    } catch {
      out[k] = null;
    }
  }
  return out;
}

async function cfReady(env: Env) {
  const { getCfOne, cfOneReady } = await import("./cfone.js");
  const config = await getCfOne(env);
  return cfOneReady(config) ? config! : null;
}

/**
 * Cloudflare threat intelligence on the sign-in IP (GET intel/ip): any risk
 * type - anonymiser, botnet, malware... - is the signal. Cached per IP for a
 * day, and given 1.5 seconds: a slow or failing lookup never holds up a
 * sign-in, it just doesn't count.
 */
export async function checkIpReputation(env: Env, userId: number, ip: string): Promise<void> {
  const config = await cfReady(env);
  if (!config) return;
  const cacheKey = `risk:intel:${ip}`;
  let risks: string[] | null = null;
  const cached = await env.SESSIONS_KV.get(cacheKey);
  if (cached !== null) risks = JSON.parse(cached) as string[];
  else {
    const param = ip.includes(":") ? "ipv6" : "ipv4";
    try {
      const res = await fetch(`https://api.cloudflare.com/client/v4/accounts/${config.accountId}/intel/ip?${param}=${encodeURIComponent(ip)}`, { headers: { Authorization: `Bearer ${config.apiToken}` }, signal: AbortSignal.timeout(1500) });
      const body = (await res.json().catch(() => ({}))) as { success?: boolean; result?: { risk_types?: { name?: string }[] }[]; errors?: { message: string }[] };
      if (!res.ok || !body.success) throw new Error(body.errors?.map((e) => e.message).join("; ") || `HTTP ${res.status}`);
      risks = (body.result ?? []).flatMap((r) => (r.risk_types ?? []).map((t) => t.name ?? "")).filter(Boolean);
      await env.SESSIONS_KV.put(cacheKey, JSON.stringify(risks), { expirationTtl: 86_400 });
      await setSourceStatus(env, "ip_reputation", true, "Looked up at sign-in");
    } catch (e) {
      await setSourceStatus(env, "ip_reputation", false, e instanceof Error ? e.message : String(e));
      return;
    }
  }
  if (risks?.length) await addSignal(env, userId, "ip_reputation", { ip, detail: `Cloudflare lists ${ip} as ${[...new Set(risks)].join(", ")}`, dedupeMinutes: 24 * 60 });
}

async function userIdsByEmail(env: Env, emails: string[]): Promise<Map<string, number>> {
  if (!emails.length) return new Map();
  const { results } = await env.DB.prepare("SELECT id, lower(upn) AS upn FROM users WHERE lower(upn) IN (SELECT lower(value) FROM json_each(?))").bind(JSON.stringify(emails)).all<{ id: number; upn: string }>();
  return new Map(results.map((r) => [r.upn, r.id]));
}

/**
 * Access authentication logs since the last poll: denied attempts counted per
 * person (in rate_limits, like failed passwords); reaching the count within
 * the window fires the signal. Does not recalculate - the sweep does.
 */
export async function pollAccessDenials(env: Env): Promise<number> {
  const s = await getRiskSettings(env);
  const cfg = s.signals.access_denied;
  if (!cfg.enabled) return 0;
  const config = await cfReady(env);
  if (!config) return 0;
  const until = new Date();
  // Resume from the last poll, but never reach back more than a day (after a pause, or the first time).
  const floor = new Date(until.getTime() - 86_400_000).toISOString();
  const saved = (await getSetting(env, "risk.access_logs_since")) || new Date(until.getTime() - 3_600_000).toISOString();
  const since = saved < floor ? floor : saved;
  const { cfApi } = await import("./cfone.js");
  try {
    const q = new URLSearchParams({ since, until: until.toISOString(), limit: "1000", direction: "asc" });
    const body = await cfApi(env, config, `/accounts/${config.accountId}/access/logs/access_requests?${q}`);
    const all = (body.result as { allowed?: boolean; user_email?: string; ip_address?: string; app_domain?: string; created_at?: string }[] | undefined) ?? [];
    const rows = all.filter((r) => r.allowed === false && r.user_email);
    const ids = await userIdsByEmail(env, [...new Set(rows.map((r) => r.user_email!.toLowerCase()))]);
    let fired = 0;
    for (const r of rows) {
      const uid = ids.get(r.user_email!.toLowerCase());
      if (!uid) continue;
      if (await recordRateAttempt(env, `risk:acc:${uid}`, (cfg.count ?? 3) - 1, cfg.windowMinutes ?? 60)) {
        if (await addSignal(env, uid, "access_denied", { ip: r.ip_address ?? null, detail: `Cloudflare Access denied ${cfg.count}+ attempts within ${cfg.windowMinutes} minutes (latest: ${r.app_domain ?? "an application"})`, dedupeMinutes: cfg.windowMinutes })) fired++;
      }
    }
    // A full page means more remain: carry on from the last row next time.
    const last = all.length >= 1000 ? all[all.length - 1]?.created_at : undefined;
    await setSetting(env, "risk.access_logs_since", last ?? until.toISOString());
    await setSourceStatus(env, "access_denied", true, `${rows.length} denied attempt${rows.length === 1 ? "" : "s"} read`);
    return fired;
  } catch (e) {
    await setSourceStatus(env, "access_denied", false, e instanceof Error ? e.message : String(e));
    return 0;
  }
}

/**
 * Gateway DNS blocks per person over the signal's window, from the GraphQL
 * Analytics API (the hourly CF1 Gateway DNS rollup, grouped by email - which
 * needs Zero Trust PII Read, or every email comes back "REDACTED").
 */
export async function pollGatewayBlocks(env: Env): Promise<number> {
  const s = await getRiskSettings(env);
  const cfg = s.signals.gateway_blocks;
  if (!cfg.enabled) return 0;
  const config = await cfReady(env);
  if (!config) return 0;
  const hours = cfg.windowHours ?? 24;
  const until = new Date();
  const since = new Date(until.getTime() - hours * 3_600_000);
  const query = `query($accountTag: string!, $since: Time!, $until: Time!) {
    viewer { accounts(filter: { accountTag: $accountTag }) {
      cf1GatewayDns1hGroups(limit: 5000, filter: { datetime_geq: $since, datetime_lt: $until, resolverDecision_in: ["blockedRule", "blockedByQueryName", "blockedByCategory"] }) {
        dimensions { email }
        sum { queries }
      }
    } }
  }`;
  try {
    const res = await fetch("https://api.cloudflare.com/client/v4/graphql", {
      method: "POST",
      headers: { Authorization: `Bearer ${config.apiToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ query, variables: { accountTag: config.accountId, since: since.toISOString(), until: until.toISOString() } }),
      signal: AbortSignal.timeout(8000),
    });
    const body = (await res.json().catch(() => ({}))) as { data?: { viewer?: { accounts?: { cf1GatewayDns1hGroups?: { dimensions?: { email?: string }; sum?: { queries?: number } }[] }[] } }; errors?: { message: string }[] | null };
    if (!res.ok || body.errors?.length) throw new Error(body.errors?.map((e) => e.message).join("; ") || `HTTP ${res.status}`);
    const groups = body.data?.viewer?.accounts?.[0]?.cf1GatewayDns1hGroups ?? [];
    const perEmail = new Map<string, number>();
    let redacted = false;
    for (const g of groups) {
      const email = (g.dimensions?.email ?? "").toLowerCase();
      if (!email || email === "redacted") {
        redacted ||= email === "redacted";
        continue;
      }
      perEmail.set(email, (perEmail.get(email) ?? 0) + (g.sum?.queries ?? 0));
    }
    const ids = await userIdsByEmail(env, [...perEmail.keys()]);
    let fired = 0;
    for (const [email, n] of perEmail) {
      const uid = ids.get(email);
      if (uid && n >= (cfg.count ?? 20) && (await addSignal(env, uid, "gateway_blocks", { detail: `Gateway blocked ${n} DNS lookups in the last ${hours} hours`, dedupeMinutes: hours * 60 }))) fired++;
    }
    await setSourceStatus(env, "gateway_blocks", !redacted, redacted ? "Emails came back REDACTED - the connection needs Zero Trust PII Read (reconnect Cloudflare)" : `${perEmail.size} ${perEmail.size === 1 ? "person" : "people"} with blocked lookups`);
    return fired;
  } catch (e) {
    await setSourceStatus(env, "gateway_blocks", false, e instanceof Error ? e.message : String(e));
    return 0;
  }
}

// ---------------------------------------------------------------------------
// The account-takeover pattern
// ---------------------------------------------------------------------------

/**
 * Audit actions that replace or remove a way to sign in - the second half of a
 * takeover. Adding one (a passkey, an authenticator app, email codes, first
 * security questions) is left out on purpose: it secures the account.
 */
export const TAKEOVER_ACTIONS = new Map([
  ["user.password_changed_self", "Password changed"],
  ["user.password_reset_completed", "Password reset"],
  ["user.passkey_removed", "Passkey removed"],
  ["user.mfa_disabled", "Authenticator app removed"],
  ["user.email_otp_disabled", "Email codes turned off"],
  ["user.security_questions_changed", "Security questions changed"],
  ["user.mfa_backup_codes_regenerated", "Backup codes regenerated"],
]);

/** The first half: signals that make a sign-in risky. A new device alone is not one: people change their password from a new phone all the time. */
const RISKY_SIGN_IN = ["new_country", "impossible_travel", "anonymizer", "hosting_network", "ip_reputation", "password_spray", "success_after_failures", "failed_mfa", "dormant_account"];

/** Called for a TAKEOVER_ACTIONS audit entry: fires when the change follows a risky sign-in within the window (resolved or not - the change itself may have resolved them). */
export async function noteAccountChange(env: Env, userId: number | null, upn: string | undefined, action: string): Promise<void> {
  const cfg = (await getRiskSettings(env)).signals.takeover_pattern;
  if (!cfg.enabled) return;
  const id = userId ?? (upn ? (await env.DB.prepare("SELECT id FROM users WHERE upn = ?").bind(upn).first<{ id: number }>())?.id : undefined);
  if (!id) return;
  const since = new Date(Date.now() - (cfg.windowHours ?? 24) * 3_600_000).toISOString();
  const risky = await env.DB.prepare(`SELECT signal, detail FROM risk_events WHERE user_id = ? AND at > ? AND signal IN (SELECT value FROM json_each(?)) ORDER BY at DESC LIMIT 1`).bind(id, since, JSON.stringify(RISKY_SIGN_IN)).first<{ signal: string; detail: string }>();
  if (!risky) return;
  const what = TAKEOVER_ACTIONS.get(action) ?? action;
  await recordSignal(env, id, "takeover_pattern", { detail: `${what} within ${cfg.windowHours} hours of a risky sign-in (${SIGNAL_BY_KEY.get(risky.signal as SignalKey)?.label.toLowerCase() ?? risky.signal})`, dedupeMinutes: 60 });
}

// ---------------------------------------------------------------------------
// Fixes and manual settings
// ---------------------------------------------------------------------------

/** A password change fixes the credential signals and releases a held High. */
export async function resolveCredentialRisk(env: Env, userId: number, by: string, opts: ApplyOptions = {}): Promise<void> {
  const keys = SIGNALS.filter((d) => d.credential).map((d) => d.key);
  const res = await env.DB.prepare(`UPDATE risk_events SET resolved_at = ?, resolved_by = ? WHERE user_id = ? AND resolved_at IS NULL AND signal IN (SELECT value FROM json_each(?))`)
    .bind(new Date().toISOString(), by, userId, JSON.stringify(keys))
    .run();
  const held = await env.DB.prepare("SELECT risk_held FROM users WHERE id = ?").bind(userId).first<{ risk_held: string }>();
  if (!res.meta.changes && !held?.risk_held) return;
  await env.DB.prepare("UPDATE users SET risk_held = '' WHERE id = ?").bind(userId).run();
  await applyRisk(env, userId, { cause: "password changed", actor: by, ...opts });
}

export async function setManualRisk(env: Env, userId: number, input: { mode: "floor" | "pin"; level: RiskLevel; reason: string; expiresAt: string | null }, actor: string, opts: ApplyOptions = {}): Promise<Assessment | null> {
  await env.DB.prepare(
    `INSERT INTO risk_manual (user_id, mode, level, reason, set_by, set_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(user_id) DO UPDATE SET mode = excluded.mode, level = excluded.level, reason = excluded.reason, set_by = excluded.set_by, set_at = excluded.set_at, expires_at = excluded.expires_at`
  )
    .bind(userId, input.mode, input.level, input.reason.slice(0, 300), actor.slice(0, 200), new Date().toISOString(), input.expiresAt)
    .run();
  const upn = (await env.DB.prepare("SELECT upn FROM users WHERE id = ?").bind(userId).first<{ upn: string }>())?.upn;
  await logAudit(env, null, "user.risk_set", upn, { mode: input.mode, level: input.level, reason: input.reason, expires_at: input.expiresAt, by: actor }, opts.request);
  return applyRisk(env, userId, { cause: `${input.mode === "pin" ? "pinned" : "set at least"} ${input.level} by ${actor}: ${input.reason}`, actor, ...opts });
}

/** Clears everything: the manual setting, every live signal and the hold. */
export async function clearRisk(env: Env, userId: number, actor: string, reason: string, opts: ApplyOptions = {}): Promise<Assessment | null> {
  const now = new Date().toISOString();
  await env.DB.batch([
    env.DB.prepare("DELETE FROM risk_manual WHERE user_id = ?").bind(userId),
    env.DB.prepare("UPDATE risk_events SET resolved_at = ?, resolved_by = ? WHERE user_id = ? AND resolved_at IS NULL").bind(now, actor.slice(0, 200), userId),
    env.DB.prepare("UPDATE users SET risk_held = '' WHERE id = ?").bind(userId),
  ]);
  const upn = (await env.DB.prepare("SELECT upn FROM users WHERE id = ?").bind(userId).first<{ upn: string }>())?.upn;
  await logAudit(env, null, "user.risk_cleared", upn, { reason, by: actor }, opts.request);
  return applyRisk(env, userId, { cause: `cleared by ${actor}${reason ? `: ${reason}` : ""}`, actor, ...opts });
}

/** Removes only the manual setting; signals and the hold stay. */
export async function removeManualRisk(env: Env, userId: number, actor: string, opts: ApplyOptions = {}): Promise<Assessment | null> {
  await env.DB.prepare("DELETE FROM risk_manual WHERE user_id = ?").bind(userId).run();
  return applyRisk(env, userId, { cause: `manual setting removed by ${actor}`, actor, ...opts });
}

// ---------------------------------------------------------------------------
// Enforcement
// ---------------------------------------------------------------------------

/** The stored level and the policy it carries; no policy for "none" or during a break-glass grace. */
export async function riskPolicyFor(env: Env, userId: number): Promise<{ level: RiskLevel; policy: LevelPolicy | null }> {
  const row = await env.DB.prepare("SELECT risk_level, risk_grace_until FROM users WHERE id = ?").bind(userId).first<{ risk_level: string; risk_grace_until: string | null }>();
  const level = (isRiskLevel(row?.risk_level) ? row!.risk_level : "none") as RiskLevel;
  if (level === "none" || graceActive(row?.risk_grace_until)) return { level, policy: null };
  return { level, policy: (await getRiskSettings(env)).levels[level] };
}

/** Break-glass: clears this account's risk and lets it act for a while whatever new signals arrive. */
export async function grantRiskGrace(env: Env, userId: number, minutes: number, actor: string): Promise<void> {
  await clearRisk(env, userId, actor, "break-glass recovery");
  await env.DB.prepare("UPDATE users SET risk_grace_until = ? WHERE id = ?").bind(new Date(Date.now() + minutes * 60_000).toISOString(), userId).run();
}

/** Super Admins (by name) whose current level blocks the console under these settings. */
export async function superAdminsLockedOut(env: Env, s: RiskSettings): Promise<{ locked: string[]; total: number }> {
  const { results } = await env.DB.prepare(
    `SELECT DISTINCT u.id, u.upn, u.risk_level, u.risk_grace_until FROM users u
       JOIN group_members gm ON gm.user_id = u.id
       JOIN groups g ON g.id = gm.group_id
      WHERE g.name = 'Super Admins' AND u.status = 'active'`
  ).all<{ id: number; upn: string; risk_level: string; risk_grace_until: string | null }>();
  const locked = results.filter((r) => isRiskLevel(r.risk_level) && r.risk_level !== "none" && !graceActive(r.risk_grace_until) && (s.levels[r.risk_level as RatedLevel].console === "block" || s.levels[r.risk_level as RatedLevel].signIn === "block")).map((r) => r.upn);
  return { locked, total: results.length };
}

// ---------------------------------------------------------------------------
// Preview, scenarios, sweep, reads
// ---------------------------------------------------------------------------

/** How many people land in each level under candidate settings, and who moves - nothing is saved. */
export async function previewRiskSettings(env: Env, raw: unknown): Promise<{ counts: Record<RiskLevel, number>; current: Record<RiskLevel, number>; changes: { upn: string; from: RiskLevel; to: RiskLevel }[] }> {
  const s = normalizeRiskSettings(raw);
  const live = await getRiskSettings(env);
  const since = new Date(Date.now() - Math.max(s.retentionDays, live.retentionDays) * 86_400_000).toISOString();
  const users = (
    await env.DB.prepare(
      `SELECT id, upn, risk_level, risk_held FROM users WHERE risk_level != 'none' OR id IN (SELECT user_id FROM risk_events WHERE resolved_at IS NULL AND at > ?) OR id IN (SELECT user_id FROM risk_manual)`
    ).bind(since).all<{ id: number; upn: string; risk_level: string; risk_held: string }>()
  ).results;
  const counts: Record<RiskLevel, number> = { none: 0, low: 0, medium: 0, high: 0 };
  const current: Record<RiskLevel, number> = { none: 0, low: 0, medium: 0, high: 0 };
  const changes: { upn: string; from: RiskLevel; to: RiskLevel }[] = [];
  for (const u of users) {
    const a = assess(await liveEvents(env, u.id, s), s, Date.now(), await liveManual(env, u.id), u.risk_held === "high");
    const from = (isRiskLevel(u.risk_level) ? u.risk_level : "none") as RiskLevel;
    counts[a.level]++;
    current[from]++;
    if (from !== a.level) changes.push({ upn: u.upn, from, to: a.level });
  }
  return { counts, current, changes: changes.slice(0, 100) };
}

export interface ScenarioStep {
  signal: SignalKey;
  /** Hours before "now" the signal fires (0 = now). */
  hoursAgo: number;
}

/** The scenario tester: the score and level a pattern produces now and as it fades over the next two days. */
export function simulateScenario(raw: unknown, steps: ScenarioStep[]): { now: Assessment; timeline: { hours: number; score: number; level: RiskLevel }[] } {
  const s = normalizeRiskSettings(raw);
  const now = Date.now();
  const events = steps
    .filter((st) => SIGNAL_BY_KEY.has(st.signal))
    .slice(0, 100)
    .map((st) => {
      const cfg = s.signals[st.signal];
      return { signal: st.signal, points: cfg.points, sticky: cfg.sticky ? 1 : 0, floor: cfg.floor, detail: "scenario", at: new Date(now - Math.max(0, Number(st.hoursAgo) || 0) * 3_600_000).toISOString(), resolved_at: null };
    });
  const first = assess(events, s, now, null, false);
  const held = s.holdHigh && first.engineLevel === "high";
  const timeline = [0, 1, 6, 12, 24, 36, 48].map((h) => {
    const a = assess(events, s, now + h * 3_600_000, null, held);
    return { hours: h, score: a.score, level: a.level };
  });
  return { now: first, timeline };
}

/** Cron: expire manual settings, recalculate everyone with live risk (decay), pull Cloudflare levels, prune old rows, resync lists when due. */
export async function sweepRisk(env: Env): Promise<{ recalculated: number }> {
  const s = await getRiskSettings(env);
  // The built-in groups exist from the start, not only once someone is rated.
  await ensureRiskGroups(env).catch(() => undefined);
  const now = new Date().toISOString();
  await env.DB.prepare("DELETE FROM risk_manual WHERE expires_at IS NOT NULL AND expires_at <= ?").bind(now).run();
  const cutoff = new Date(Date.now() - s.retentionDays * 86_400_000).toISOString();
  await env.DB.batch([
    env.DB.prepare("DELETE FROM risk_events WHERE at < ?").bind(cutoff),
    env.DB.prepare("DELETE FROM risk_history WHERE at < ?").bind(new Date(Date.now() - Math.max(s.retentionDays, 365) * 86_400_000).toISOString()),
    env.DB.prepare("DELETE FROM sign_in_geo WHERE at < ?").bind(new Date(Date.now() - 365 * 86_400_000).toISOString()),
  ]);
  // Cloudflare's hourly sources land as signals first, so the recalculation below sees them.
  await pollAccessDenials(env).catch(() => undefined);
  await pollGatewayBlocks(env).catch(() => undefined);
  const { results } = await env.DB.prepare(
    `SELECT id FROM users WHERE status = 'active' AND (risk_level != 'none' OR id IN (SELECT user_id FROM risk_events WHERE resolved_at IS NULL) OR id IN (SELECT user_id FROM risk_manual)) LIMIT 2000`
  ).all<{ id: number }>();
  for (const r of results) {
    if (s.signals.cloudflare_risk.enabled) await importCloudflareRisk(env, r.id).catch(() => undefined);
    await applyRisk(env, r.id, { cause: "scheduled recalculation" });
  }
  if ((await getSetting(env, "risk.lists_dirty")) === "1") await syncRiskLists(env).catch(() => undefined);
  return { recalculated: results.length };
}

export interface UserRiskView {
  level: RiskLevel;
  score: number;
  held: boolean;
  grace_until: string | null;
  updated_at: string | null;
  reasons: RiskReason[];
  manual: ManualRisk | null;
}

export async function userRiskView(env: Env, userId: number): Promise<UserRiskView | null> {
  const row = await env.DB.prepare("SELECT risk_level, risk_score, risk_held, risk_grace_until, risk_updated_at FROM users WHERE id = ?").bind(userId).first<{ risk_level: string; risk_score: number; risk_held: string; risk_grace_until: string | null; risk_updated_at: string | null }>();
  if (!row) return null;
  const a = await assessUser(env, userId);
  return { level: (isRiskLevel(row.risk_level) ? row.risk_level : "none") as RiskLevel, score: row.risk_score, held: row.risk_held === "high", grace_until: graceActive(row.risk_grace_until) ? row.risk_grace_until : null, updated_at: row.risk_updated_at, reasons: a?.reasons ?? [], manual: a?.manual ?? null };
}

export interface RiskHistoryItem {
  kind: "signal" | "level";
  at: string;
  signal?: string;
  label: string;
  points?: number;
  sticky?: boolean;
  floor?: string;
  detail: string;
  ip?: string | null;
  resolved_at?: string | null;
  resolved_by?: string | null;
  from?: string;
  to?: string;
  score?: number;
  actor?: string;
}

export async function userRiskHistory(env: Env, userId: number, limit = 100): Promise<RiskHistoryItem[]> {
  const events = (await env.DB.prepare("SELECT * FROM risk_events WHERE user_id = ? ORDER BY at DESC LIMIT ?").bind(userId, limit).all<RiskEventRow>()).results;
  const levels = (await env.DB.prepare("SELECT * FROM risk_history WHERE user_id = ? ORDER BY at DESC LIMIT ?").bind(userId, limit).all<{ at: string; from_level: string; to_level: string; score: number; cause: string; actor: string }>()).results;
  const items: RiskHistoryItem[] = [
    ...events.map((e) => ({ kind: "signal" as const, at: e.at, signal: e.signal, label: SIGNAL_BY_KEY.get(e.signal as SignalKey)?.label ?? e.signal, points: e.points, sticky: Boolean(e.sticky), floor: e.floor, detail: e.detail, ip: e.ip, resolved_at: e.resolved_at, resolved_by: e.resolved_by })),
    ...levels.map((l) => ({ kind: "level" as const, at: l.at, label: `${levelLabel(l.from_level as RiskLevel)} → ${levelLabel(l.to_level as RiskLevel)}`, detail: l.cause, from: l.from_level, to: l.to_level, score: l.score, actor: l.actor })),
  ];
  return items.sort((a, b) => b.at.localeCompare(a.at)).slice(0, limit);
}

/**
 * What each signal means to the person it is about. Fixed wording: no
 * thresholds, IP addresses or administrator notes, which would help someone
 * who has got into the account.
 */
const PERSON_REASONS: Record<SignalKey, string> = {
  failed_password: "repeated wrong passwords",
  failed_mfa: "repeated wrong codes after the right password",
  success_after_failures: "a sign-in soon after repeated wrong passwords",
  password_spray: "a sign-in from an address that tried many accounts",
  new_country: "a sign-in from a new country",
  impossible_travel: "sign-ins too far apart to travel between",
  anonymizer: "a sign-in through Tor",
  hosting_network: "a sign-in from a hosting provider's network",
  new_device: "a sign-in from a new device or browser",
  breached_password: "a password that appears in known breaches",
  account_report: "a session or device you reported as not you",
  shared_signal: "a security alert from another service",
  cloudflare_risk: "Cloudflare's own risk rating",
  ip_reputation: "a sign-in from an address known to be risky",
  access_denied: "repeated refusals by Cloudflare Access",
  gateway_blocks: "many blocked lookups from your devices",
  takeover_pattern: "a change to how you sign in soon after an unusual sign-in",
  dormant_account: "a sign-in after a long time away",
};

/**
 * Why each move between the User Risk groups happened, by access history id.
 * Worked out from the recorded level changes and the signals live at the time,
 * so entries from before this existed are explained too. A move with no
 * matching level change (its history has expired) is left out.
 */
export async function explainRiskMoves(env: Env, userId: number, moves: { id: number; at: string; action: "added" | "removed" }[]): Promise<Map<number, string>> {
  const [s, changes, events] = await Promise.all([
    getRiskSettings(env),
    env.DB.prepare("SELECT at, from_level, to_level, cause, actor FROM risk_history WHERE user_id = ? ORDER BY at DESC LIMIT 200").bind(userId).all<{ at: string; from_level: RiskLevel; to_level: RiskLevel; cause: string; actor: string }>(),
    env.DB.prepare("SELECT * FROM risk_events WHERE user_id = ? ORDER BY at DESC LIMIT 500").bind(userId).all<RiskEventRow>(),
  ]);
  const notes = new Map<number, string>();
  for (const move of moves) {
    // The group follows the level within moments of it being recorded.
    const t = Date.parse(move.at);
    const change = changes.results.find((h) => t - Date.parse(h.at) >= -1000 && t - Date.parse(h.at) < 30_000);
    if (!change) continue;
    // One move leaves a group and joins another: the reason goes on the one joined.
    if (move.action === "removed" && change.to_level !== "none") {
      notes.set(move.id, `Moved to ${levelLabel(change.to_level)}.`);
      continue;
    }
    const moved = `${levelLabel(change.from_level)} to ${levelLabel(change.to_level)}`;
    const rising = rank(change.to_level) > rank(change.from_level);
    let why: string;
    if (/^manual setting removed/.test(change.cause)) why = "an administrator removed a manual setting";
    else if (/^(set at least|pinned|manual)/.test(change.cause)) why = "set by an administrator";
    else if (/^cleared by/.test(change.cause)) why = "reviewed and cleared by an administrator";
    else if (!rising) why = change.cause === "password changed" ? "you changed your password" : "earlier signs have faded or been resolved";
    else {
      const at = Date.parse(change.at);
      const live = events.results.filter((e) => Date.parse(e.at) <= at && (!e.resolved_at || Date.parse(e.resolved_at) > at)).map((e) => ({ ...e, resolved_at: null }));
      const reasons = [...new Set(assess(live, s, at, null, false).reasons.map((x) => PERSON_REASONS[x.signal as SignalKey]).filter(Boolean))].slice(0, 3);
      why = reasons.length ? reasons.join("; ") : "signs of unusual activity";
    }
    notes.set(move.id, `Risk ${rising ? "rose" : "went"} from ${moved}: ${why}.`);
  }
  return notes;
}

export interface AtRiskRow {
  user_id: number;
  upn: string;
  display_name: string | null;
  level: RiskLevel;
  score: number;
  reasons: RiskReason[];
  updated_at: string | null;
  manual: string | null;
}

export async function usersAtRisk(env: Env, limit = 500): Promise<AtRiskRow[]> {
  const { results } = await env.DB.prepare(
    `SELECT u.id AS user_id, u.upn, u.display_name, u.risk_level AS level, u.risk_score AS score, u.risk_reasons AS reasons, u.risk_updated_at AS updated_at,
            CASE WHEN m.user_id IS NULL THEN NULL ELSE m.mode || ':' || m.level END AS manual
       FROM users u LEFT JOIN risk_manual m ON m.user_id = u.id
      WHERE u.risk_level != 'none'
      ORDER BY CASE u.risk_level WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, u.risk_score DESC LIMIT ?`
  ).bind(limit).all<Omit<AtRiskRow, "reasons"> & { reasons: string }>();
  return results.map((r) => {
    let reasons: RiskReason[] = [];
    try {
      reasons = JSON.parse(r.reasons) as RiskReason[];
    } catch {
      reasons = [];
    }
    return { ...r, reasons };
  });
}
