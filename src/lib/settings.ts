import type { Env } from "../env.js";
import type { Brand } from "./brands.js";
import { generateTempPassword, hashPassword } from "./password.js";
import { DEFAULT_LOCALE, formatList, isSupportedLocale, SUPPORTED_LOCALES, t, type Locale, type MessageKey } from "./i18n.js";
import { createScimTarget, listScimTargets, updateScimTarget, validateScimEndpoint, type ScimScope } from "./scim-targets.js";
import { sealMaybe, unsealMaybe } from "./sealed.js";

export { validateScimEndpoint };
export type { ScimScope };

export interface PasswordPolicy {
  minLength: number;
  requireUppercase: boolean;
  requireLowercase: boolean;
  requireNumber: boolean;
  requireSymbol: boolean;
  /** Days before a password must be changed at sign-in; 0 = passwords never expire. */
  maxAgeDays: number;
}

const DEFAULT_POLICY: PasswordPolicy = {
  minLength: 8,
  requireUppercase: false,
  requireLowercase: false,
  requireNumber: false,
  requireSymbol: false,
  maxAgeDays: 0,
};

export async function getSetting(env: Env, key: string): Promise<string | null> {
  const row = await env.DB.prepare("SELECT value FROM idp_settings WHERE key = ?").bind(key).first<{
    value: string;
  }>();
  return row?.value ?? null;
}

export async function setSetting(env: Env, key: string, value: string): Promise<void> {
  await env.DB.prepare(
    "INSERT INTO idp_settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at"
  )
    .bind(key, value, new Date().toISOString())
    .run();
}

export interface ScimConfig {
  endpoint: string;
  secret: string;
}

/**
 * The legacy single-target SCIM helpers, now thin wrappers over the first
 * `scim_targets` row (see lib/scim-targets.ts). `POST /api/v1/scim/config` and
 * older tests still speak this shape; the console manages every target.
 */
async function defaultScimTarget(env: Env) {
  const targets = await listScimTargets(env);
  return targets.sort((a, b) => a.id - b.id)[0];
}

export async function getScimConfig(env: Env): Promise<ScimConfig> {
  const t = await defaultScimTarget(env);
  return { endpoint: t?.endpoint ?? "", secret: t?.secret ?? "" };
}

export async function setScimConfig(env: Env, config: ScimConfig): Promise<void> {
  const endpoint = config.endpoint.trim().replace(/\/$/, "");
  if (endpoint) {
    const problem = validateScimEndpoint(endpoint);
    if (problem) throw new Error(problem);
  }
  const t = await defaultScimTarget(env);
  if (!t) {
    if (endpoint) {
      await createScimTarget(env, {
        name: "Default",
        endpoint,
        secret: config.secret.trim(),
        scope: { mode: "all", groupIds: [] },
        ...SCIM_TUNING_DEFAULTS,
        enabled: true,
      });
    }
    return;
  }
  // Blank secret keeps the stored one; clearing the endpoint drops the
  // credential with it (both inside updateScimTarget).
  await updateScimTarget(env, t.id, { endpoint, secret: config.secret.trim() });
}

export async function getScimScope(env: Env): Promise<ScimScope> {
  return (await defaultScimTarget(env))?.scope ?? { mode: "all", groupIds: [] };
}

/** The raw scope write - callers wanting the pushed set re-evaluated use applyScimScope instead. */
export async function setScimScope(env: Env, scope: ScimScope): Promise<void> {
  const t = await defaultScimTarget(env);
  if (t) await updateScimTarget(env, t.id, { scope });
}

/**
 * How hard the outbound SCIM client is allowed to push. Different receivers
 * have different limits - Cloudflare Access's endpoint is Durable-Object
 * backed and rejects the big, fast pushes a naive sync produces, so every
 * dimension is a setting, tuned per target system.
 */
export interface ScimTuning {
  /** Minimum milliseconds between outbound requests. 0 = back to back. */
  paceMs: number;
  /** Member references per group PATCH body. */
  membersPerRequest: number;
  /** Users pushed per sync invocation (the sync is re-called until complete). */
  syncBatchSize: number;
}

const SCIM_TUNING_DEFAULTS: ScimTuning = { paceMs: 200, membersPerRequest: 50, syncBatchSize: 50 };

export async function getScimTuning(env: Env): Promise<ScimTuning> {
  const t = await defaultScimTarget(env);
  return t ? { paceMs: t.paceMs, membersPerRequest: t.membersPerRequest, syncBatchSize: t.syncBatchSize } : { ...SCIM_TUNING_DEFAULTS };
}

export async function setScimTuning(env: Env, tuning: ScimTuning): Promise<void> {
  const t = await defaultScimTarget(env);
  if (t) await updateScimTarget(env, t.id, { paceMs: tuning.paceMs, membersPerRequest: tuning.membersPerRequest, syncBatchSize: tuning.syncBatchSize });
}

export type NewUserPasswordMode = "default" | "random";

export async function getNewUserPasswordMode(env: Env): Promise<NewUserPasswordMode> {
  return (await getSetting(env, "new_user_password_mode")) === "default" ? "default" : "random";
}

export async function setNewUserPasswordMode(env: Env, mode: NewUserPasswordMode): Promise<void> {
  await setSetting(env, "new_user_password_mode", mode);
}

/** Whether the default authentication policy requires a second factor (see auth-policy.ts). */
export async function isMfaRequired(env: Env): Promise<boolean> {
  return (await env.DB.prepare("SELECT requirement FROM auth_policies WHERE is_default = 1 LIMIT 1").first<{ requirement: string }>())?.requirement === "mfa";
}

/** The legacy instance-wide switch: makes the first policy with that requirement the default. */
export async function setMfaRequired(env: Env, required: boolean): Promise<void> {
  await setSetting(env, "require_mfa", required ? "true" : "false");
  const target = await env.DB.prepare("SELECT id FROM auth_policies WHERE requirement = ? ORDER BY priority, id LIMIT 1").bind(required ? "mfa" : "password").first<{ id: number }>();
  if (target) await env.DB.prepare("UPDATE auth_policies SET is_default = CASE WHEN id = ? THEN 1 ELSE 0 END").bind(target.id).run();
}

export const AUDIT_RETENTION_DEFAULT_DAYS = 365;
export const AUDIT_RETENTION_MIN_DAYS = 30;
export const AUDIT_RETENTION_MAX_DAYS = 3650;

/** How long audit-log entries are kept before the scheduled cleanup deletes them. */
export async function getAuditRetentionDays(env: Env): Promise<number> {
  const raw = Number(await getSetting(env, "audit_retention_days"));
  return Number.isFinite(raw) && raw > 0 ? raw : AUDIT_RETENTION_DEFAULT_DAYS;
}

export async function setAuditRetentionDays(env: Env, days: number): Promise<number> {
  const clamped = Math.min(AUDIT_RETENTION_MAX_DAYS, Math.max(AUDIT_RETENTION_MIN_DAYS, Math.round(days)));
  await setSetting(env, "audit_retention_days", String(clamped));
  return clamped;
}

export async function isSetupCompleted(env: Env): Promise<boolean> {
  return (await getSetting(env, "setup_completed")) === "true";
}

/**
 * Marks first-run setup complete, and fixes the issuer: the one in effect for
 * this request (the pinned ISSUER_URL, or the origin setup was run from) is
 * stored unless one already is, and from then on it is what lib/issuer.ts
 * resolves to whatever hostname a request arrives on. Written once, never
 * overwritten - an issuer that changes breaks every relying party.
 */
export async function markSetupCompleted(env: Env): Promise<void> {
  const now = new Date().toISOString();
  await env.DB.batch([
    env.DB.prepare(
      "INSERT INTO idp_settings (key, value, updated_at) VALUES ('setup_completed', 'true', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at"
    ).bind(now),
    ...(env.ISSUER_URL ? [env.DB.prepare("INSERT INTO idp_settings (key, value, updated_at) VALUES ('issuer_url', ?, ?) ON CONFLICT(key) DO NOTHING").bind(env.ISSUER_URL, now)] : []),
  ]);
}

/**
 * The shared password new accounts get when `new_user_password_mode` is
 * 'default'. Empty unless an operator sets one - FlareID deliberately ships no
 * default credential, so "unset" has to be a state the callers handle rather
 * than a string baked in here.
 */
export async function getDefaultPassword(env: Env): Promise<string> {
  // Sealed at rest like the other recoverable credentials (sealed.ts);
  // unsealMaybe reads a plaintext value written before sealing reached it.
  return (await unsealMaybe(env, await getSetting(env, "default_password"))) ?? "";
}

export async function setDefaultPassword(env: Env, password: string): Promise<void> {
  await setSetting(env, "default_password", await sealMaybe(env, password));
}

/**
 * The password to give a newly created account, and whether it was generated.
 *
 * One place rather than two, because the admin UI and the provisioning API have
 * to agree - and because both have to cope with 'default' mode being selected
 * while no default password is actually set, which is the state a fresh
 * install is in. Generating one is the safe answer there; creating an account
 * with an empty password is not.
 */
export async function resolveNewAccountPassword(env: Env): Promise<{ password: string; generated: boolean }> {
  if ((await getNewUserPasswordMode(env)) === "default") {
    const configured = await getDefaultPassword(env);
    if (configured) return { password: configured, generated: false };
  }
  return { password: generateTempPassword(await getPasswordPolicy(env)), generated: true };
}

/**
 * Sets every user's password to the configured default password. Refuses when
 * no default is set, rather than setting every password in the directory to
 * the empty string.
 *
 * The password is hashed once and the same hash written to every row. A
 * per-user salt would protect nothing here - every account is being given the
 * same, admin-known password - and at ~100 ms of CPU per scrypt hash, hashing
 * per user would run a large directory past the Worker CPU limit.
 */
export async function applyDefaultPasswordToAllUsers(env: Env): Promise<number> {
  const password = await getDefaultPassword(env);
  if (!password) return 0;
  const { hash, salt, iterations } = await hashPassword(password, env);
  const result = await env.DB.prepare("UPDATE users SET password_hash = ?, password_salt = ?, password_iterations = ?, updated_at = ?, password_changed_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')")
    .bind(hash, salt, iterations, new Date().toISOString())
    .run();
  return Number(result.meta.changes ?? 0);
}

export async function setPasswordPolicy(env: Env, policy: PasswordPolicy): Promise<void> {
  await setSetting(env, "password_policy", JSON.stringify(policy));
}

export async function getPasswordPolicy(env: Env): Promise<PasswordPolicy> {
  const raw = await getSetting(env, "password_policy");
  if (!raw) return DEFAULT_POLICY;
  try {
    return { ...DEFAULT_POLICY, ...JSON.parse(raw) };
  } catch {
    return DEFAULT_POLICY;
  }
}

/**
 * Whether new passwords are checked against Have I Been Pwned's breached
 * password corpus (breached-passwords.ts). On unless switched off, so a fresh
 * install starts with it on.
 */
export async function isBreachedPasswordCheckEnabled(env: Env): Promise<boolean> {
  return (await getSetting(env, "breached_password_check")) !== "false";
}

export async function setBreachedPasswordCheckEnabled(env: Env, enabled: boolean): Promise<void> {
  await setSetting(env, "breached_password_check", enabled ? "true" : "false");
}

/**
 * Cloudflare Turnstile on the sign-in and recovery forms (turnstile.ts).
 * `mode` "on" only takes effect with both keys present. The secret is
 * write-only: readers outside this module and turnstile.ts get `secretSet`.
 * A TURNSTILE_SECRET_KEY Worker secret, when set, wins over the stored one.
 */
export type TurnstileMode = "off" | "on";

export interface TurnstileConfig {
  mode: TurnstileMode;
  siteKey: string;
  secret: string;
  secretFromEnv: boolean;
}

export async function getTurnstileConfig(env: Env): Promise<TurnstileConfig> {
  const { results } = await env.DB.prepare("SELECT key, value FROM idp_settings WHERE key IN ('turnstile_mode', 'turnstile_site_key', 'turnstile_secret')").all<{ key: string; value: string }>();
  const get = (k: string) => results.find((r) => r.key === k)?.value ?? "";
  const fromEnv = (env.TURNSTILE_SECRET_KEY ?? "").trim();
  // Sealed at rest; a pre-sealing plaintext row still reads back (lazy migration).
  const storedSecret = (await unsealMaybe(env, get("turnstile_secret"))) ?? "";
  return { mode: get("turnstile_mode") === "on" ? "on" : "off", siteKey: get("turnstile_site_key"), secret: fromEnv || storedSecret, secretFromEnv: Boolean(fromEnv) };
}

/** Fields not given keep their value; an empty secret keeps the saved one. */
export async function setTurnstileConfig(env: Env, input: { mode?: TurnstileMode; siteKey?: string; secret?: string }): Promise<void> {
  const writes: Promise<void>[] = [];
  if (input.mode !== undefined) writes.push(setSetting(env, "turnstile_mode", input.mode));
  if (input.siteKey !== undefined) writes.push(setSetting(env, "turnstile_site_key", input.siteKey.trim()));
  if (input.secret) writes.push(setSetting(env, "turnstile_secret", await sealMaybe(env, input.secret.trim())));
  await Promise.all(writes);
}

/** The site key to render the widget with, or null when Turnstile is not in force. */
export function activeTurnstileSiteKey(config: TurnstileConfig): string | null {
  return config.mode === "on" && config.siteKey && config.secret ? config.siteKey : null;
}

/** Admin-configurable display name, shown everywhere the UI previously hardcoded "FlareID"/env.APP_NAME. */
export async function getAppName(env: Env): Promise<string> {
  return (await getSetting(env, "app_name")) || env.APP_NAME;
}

export async function setAppName(env: Env, name: string): Promise<void> {
  await setSetting(env, "app_name", name);
}

export const DEFAULT_LOGIN_SUBTITLE = "Sign in to continue.";

/** The line under the product name on the sign-in page, editable in Branding. */
export async function getLoginSubtitle(env: Env): Promise<string> {
  return (await getSetting(env, "login_subtitle")) ?? DEFAULT_LOGIN_SUBTITLE;
}

export async function setLoginSubtitle(env: Env, subtitle: string): Promise<void> {
  await setSetting(env, "login_subtitle", subtitle.trim());
}

export interface LoginGradient {
  from: string;
  to: string;
}

export const DEFAULT_LOGIN_GRADIENT: LoginGradient = { from: "#f7b733", to: "#f6821f" };

/** The only colour syntax accepted: these values are interpolated into the sign-in page's <style>. */
export function isHexColor(value: unknown): value is string {
  return typeof value === "string" && /^#[0-9a-fA-F]{6}$/.test(value);
}

export async function getLoginGradient(env: Env): Promise<LoginGradient> {
  const [from, to] = await Promise.all([getSetting(env, "login_gradient_from"), getSetting(env, "login_gradient_to")]);
  // A value stored before validation existed falls back rather than reaching the page.
  return { from: isHexColor(from) ? from : DEFAULT_LOGIN_GRADIENT.from, to: isHexColor(to) ? to : DEFAULT_LOGIN_GRADIENT.to };
}

/** Throws unless both are #rrggbb: a colour like `red;}</style><script>` would otherwise break out of the stylesheet. */
export async function setLoginGradient(env: Env, gradient: LoginGradient): Promise<void> {
  if (!isHexColor(gradient.from) || !isHexColor(gradient.to)) throw new RangeError("Gradient colours must be #rrggbb hex values.");
  await Promise.all([
    setSetting(env, "login_gradient_from", gradient.from),
    setSetting(env, "login_gradient_to", gradient.to),
  ]);
}

/**
 * The decorative symbols that drift away from the cursor on the sign-in pages.
 * On by default. `characters` empty means the built-in symbol set (picked at
 * random); otherwise its characters are cycled in order, so a company name
 * spells itself out behind the pointer.
 */
export interface CursorTrail {
  enabled: boolean;
  characters: string;
}

export const CURSOR_TRAIL_MAX_CHARACTERS = 64;

export async function getCursorTrail(env: Env): Promise<CursorTrail> {
  const [enabled, characters] = await Promise.all([getSetting(env, "login_cursor_trail"), getSetting(env, "login_cursor_characters")]);
  return { enabled: enabled !== "false", characters: characters ?? "" };
}

export async function setCursorTrail(env: Env, trail: CursorTrail): Promise<CursorTrail> {
  const clean = { enabled: trail.enabled, characters: trail.characters.trim().slice(0, CURSOR_TRAIL_MAX_CHARACTERS) };
  await Promise.all([
    setSetting(env, "login_cursor_trail", clean.enabled ? "true" : "false"),
    setSetting(env, "login_cursor_characters", clean.characters),
  ]);
  return clean;
}

/**
 * The language of the sign-in pages when nothing about the request picks one
 * (no ?lang=, no language cookie, no ui_locales, no supported Accept-Language).
 * An instance setting, under Branding; English unless changed.
 */
export async function getDefaultLanguage(env: Env): Promise<Locale> {
  const value = await getSetting(env, "default_language");
  return value && isSupportedLocale(value) ? value : DEFAULT_LOCALE;
}

/** Throws a RangeError for a language FlareID has no translation for. */
export async function setDefaultLanguage(env: Env, code: string): Promise<void> {
  if (!isSupportedLocale(code)) throw new RangeError(`Unknown language "${code}". Available: ${SUPPORTED_LOCALES.join(", ")}.`);
  await setSetting(env, "default_language", code);
}

/**
 * Timezone the console displays dates in. Empty (the default) means each
 * visitor's own browser timezone; "UTC" or an IANA zone name pins every
 * console page to that zone. The browser still supplies the locale - this
 * only fixes the zone.
 */
export async function getConsoleTimezone(env: Env): Promise<string> {
  return (await getSetting(env, "console_timezone")) ?? "";
}

/** Throws a RangeError for a name Intl refuses - typos included. */
export async function setConsoleTimezone(env: Env, tz: string): Promise<void> {
  const value = tz.trim();
  if (value && value !== "UTC") {
    try {
      new Intl.DateTimeFormat("en", { timeZone: value });
    } catch {
      throw new RangeError(`Unknown timezone "${value}". Use an IANA name like Europe/London or America/New_York, "UTC", or leave empty for each browser's own zone.`);
    }
  }
  await setSetting(env, "console_timezone", value);
}

/** Everything the sign-in, MFA and sign-in error pages need to look like the brand in force (brands.ts). */
export interface LoginAppearance {
  appName: string;
  gradient: LoginGradient;
  subtitle: string;
  /** The uploaded logo's path, or null for FlareID's own mark. */
  logoUrl: string | null;
  /** The brand's custom stylesheet, or null (none, or switched off with ?nocustom=1). */
  cssUrl: string | null;
  cursorTrail: CursorTrail;
  /** Whether "Forgot your password?" is offered: email is configured (see email.ts). */
  recoveryEnabled: boolean;
  /** The Turnstile site key when bot protection is on (the sign-in and recovery forms render the widget), else null. */
  turnstileSiteKey: string | null;
  /** The language the page is rendered in (negotiated per request: see requestLocale in login-views.ts). */
  locale: Locale;
  /** Enabled upstream identity providers - the "Sign in with ..." buttons under the form. */
  federationIdps: { id: number; name: string }[];
  /**
   * The relying party that sent this sign-in (OIDC flows only): its registered
   * name plus RFC 7591 display metadata - logo, and links to its home, policy
   * and terms-of-service documents - rendered on the page so people can see
   * which app they are authenticating to.
   */
  client?: { name: string; logoUri: string | null; policyUri: string | null; tosUri: string | null; clientUri: string | null };
}

/** The appearance for a brand; resolve the brand with brandFor (brands.ts) or loginAppearance (login-views.ts). */
export async function getLoginAppearance(env: Env, brand: Brand, opts: { customCss?: boolean; locale?: Locale } = {}): Promise<LoginAppearance> {
  const [cursorTrail, fromAddress, emailSwitch, turnstile, federationIdps] = await Promise.all([
    getCursorTrail(env),
    getSetting(env, "email_from_address"),
    getSetting(env, "email_enabled"),
    getTurnstileConfig(env),
    // Tolerated: a deployment whose migrations predate upstream_idps still signs in.
    env.DB.prepare("SELECT id, name FROM upstream_idps WHERE enabled = 1 ORDER BY name").all<{ id: number; name: string }>().then((r) => r.results).catch(() => []),
  ]);
  // Same rule as isEmailConfigured() in email.ts, inlined: email.ts imports this module.
  return {
    appName: brand.appName,
    gradient: brand.gradient,
    subtitle: brand.subtitle,
    logoUrl: brand.logoUrl,
    cssUrl: opts.customCss === false ? null : brand.cssUrl,
    cursorTrail,
    recoveryEnabled: Boolean(env.EMAIL) && Boolean(fromAddress) && emailSwitch !== "false",
    turnstileSiteKey: activeTurnstileSiteKey(turnstile),
    locale: opts.locale && isSupportedLocale(opts.locale) ? opts.locale : DEFAULT_LOCALE,
    federationIdps,
  };
}

/**
 * How long a browser session lasts. `maxHours` is the absolute lifetime from
 * sign-in; `idleMinutes` ends a session that has not been used for that long
 * (0 turns the idle limit off). Both apply to existing sessions as soon as
 * they are changed, because they are checked on every request.
 */
export interface SessionPolicy {
  maxHours: number;
  idleMinutes: number;
}

export const SESSION_DEFAULTS: SessionPolicy = { maxHours: 12, idleMinutes: 0 };
export const SESSION_MAX_HOURS_RANGE = { min: 1, max: 720 } as const;
export const SESSION_IDLE_MINUTES_RANGE = { min: 5, max: 10080 } as const;

/** Clamps raw values into range; shared with sessions.ts, which reads both settings in the same query as the session. */
export function normalizeSessionPolicy(maxHours: unknown, idleMinutes: unknown): SessionPolicy {
  const max = Number(maxHours);
  const idle = Number(idleMinutes);
  return {
    maxHours:
      Number.isFinite(max) && max > 0
        ? Math.min(SESSION_MAX_HOURS_RANGE.max, Math.max(SESSION_MAX_HOURS_RANGE.min, Math.round(max)))
        : SESSION_DEFAULTS.maxHours,
    idleMinutes:
      Number.isFinite(idle) && idle > 0
        ? Math.min(SESSION_IDLE_MINUTES_RANGE.max, Math.max(SESSION_IDLE_MINUTES_RANGE.min, Math.round(idle)))
        : 0,
  };
}

export async function getSessionPolicy(env: Env): Promise<SessionPolicy> {
  const [maxHours, idleMinutes] = await Promise.all([getSetting(env, "session_max_hours"), getSetting(env, "session_idle_minutes")]);
  return normalizeSessionPolicy(maxHours, idleMinutes);
}

export async function setSessionPolicy(env: Env, policy: SessionPolicy): Promise<SessionPolicy> {
  const clean = normalizeSessionPolicy(policy.maxHours, policy.idleMinutes);
  await Promise.all([
    setSetting(env, "session_max_hours", String(clean.maxHours)),
    setSetting(env, "session_idle_minutes", String(clean.idleMinutes)),
  ]);
  return clean;
}

/**
 * The instance-wide algorithm deny list (IIP-ALG08): SAML algorithm URIs or
 * short tokens (e.g. the aes256-cbc XML Encryption URI, or just "sha1") that
 * the IdP must refuse to configure on a service provider and must never emit.
 * Stored in idp_settings as a JSON array of strings; an empty list denies
 * nothing. Matching is done by lib/saml/service-providers.ts (URI, fragment
 * and token spellings all count).
 */
export const DISABLED_ALGORITHMS_KEY = "disabled_algorithms";
export const DISABLED_ALGORITHMS_MAX = 100;
const DISABLED_ALGORITHM_MAX_LENGTH = 200;

export async function getDisabledAlgorithms(env: Env): Promise<string[]> {
  const raw = await getSetting(env, DISABLED_ALGORITHMS_KEY);
  if (!raw) return [];
  try {
    const parsed: unknown = JSON.parse(raw);
    // A malformed stored value denies nothing rather than breaking SSO reads.
    return Array.isArray(parsed) ? parsed.filter((v): v is string => typeof v === "string" && v.trim() !== "") : [];
  } catch {
    return [];
  }
}

/**
 * Write-path normalization shared by the console textarea (one entry per
 * line) and the API array: trims, drops blanks, dedupes. Throws a RangeError
 * on a non-string or oversized entry.
 */
export function normalizeDisabledAlgorithms(input: unknown[]): string[] {
  const out: string[] = [];
  for (const entry of input) {
    if (typeof entry !== "string") throw new RangeError('Every disabled algorithm must be a string - a URI like "http://www.w3.org/2001/04/xmlenc#aes256-cbc" or a token like "sha1".');
    const v = entry.trim();
    if (!v) continue;
    if (v.length > DISABLED_ALGORITHM_MAX_LENGTH) throw new RangeError(`An algorithm name is at most ${DISABLED_ALGORITHM_MAX_LENGTH} characters.`);
    if (!out.includes(v)) out.push(v);
  }
  if (out.length > DISABLED_ALGORITHMS_MAX) throw new RangeError(`At most ${DISABLED_ALGORITHMS_MAX} algorithms can be disabled.`);
  return out;
}

/** Stores an already-normalized list (see normalizeDisabledAlgorithms). */
export async function setDisabledAlgorithms(env: Env, algorithms: string[]): Promise<void> {
  await setSetting(env, DISABLED_ALGORITHMS_KEY, JSON.stringify(algorithms));
}

/** "At least 12 characters, with an uppercase letter and a number." - the policy as a sentence, shown next to password fields. */
export function passwordPolicySummary(policy: PasswordPolicy, locale: Locale = DEFAULT_LOCALE): string {
  const needs = (
    [
      policy.requireUppercase && "password.policy.uppercase",
      policy.requireLowercase && "password.policy.lowercase",
      policy.requireNumber && "password.policy.number",
      policy.requireSymbol && "password.policy.symbol",
    ].filter(Boolean) as MessageKey[]
  ).map((key) => t(locale, key));
  return needs.length
    ? t(locale, "password.policy.lengthWith", { min: policy.minLength, requirements: formatList(locale, needs) })
    : t(locale, "password.policy.length", { min: policy.minLength });
}

/** The first rule of the policy the password breaks, or null. */
export function passwordRuleBroken(password: string, policy: PasswordPolicy): "length" | "uppercase" | "lowercase" | "number" | "symbol" | null {
  if (password.length < policy.minLength) return "length";
  if (policy.requireUppercase && !/[A-Z]/.test(password)) return "uppercase";
  if (policy.requireLowercase && !/[a-z]/.test(password)) return "lowercase";
  if (policy.requireNumber && !/[0-9]/.test(password)) return "number";
  if (policy.requireSymbol && !/[^A-Za-z0-9]/.test(password)) return "symbol";
  return null;
}

/** Why the password breaks the policy, as a sentence in the locale (English for the API and console), or null. */
export function validatePassword(password: string, policy: PasswordPolicy, locale: Locale = DEFAULT_LOCALE): string | null {
  const rule = passwordRuleBroken(password, policy);
  return rule ? t(locale, `password.error.${rule}`, { min: policy.minLength }) : null;
}
