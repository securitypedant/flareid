import type { Env } from "../env.js";
import { ServiceError } from "../services/context.js";
import { getUserGroupNames } from "./db.js";
import { isEmailConfigured } from "./email.js";
import { getSmsConfig, smsConfigured } from "./sms.js";
import { getSetting, setSetting } from "./settings.js";

/**
 * Authentication policies and factors.
 *
 * A policy says what a person must present: "password" (a password, or a
 * passkey) or "mfa" (a password plus a second factor, or a passkey, which is
 * multi-factor on its own). Policies are assigned to groups; the matching one
 * with the lowest priority number wins, otherwise the default applies.
 *
 * Factors are the second-factor methods the instance offers: authenticator
 * app (TOTP, with backup codes), passkeys, email one-time codes and security
 * questions. The list is the extension point for further methods.
 */

export type Requirement = "password" | "mfa";

export interface AuthPolicyRow {
  id: number;
  name: string;
  description: string;
  requirement: Requirement;
  priority: number;
  is_default: number;
  created_at: string;
  /** When set, sign-in needs a verified WARP device certificate (request.cf.tlsClientAuth). */
  device_cert: number;
  /** Max tolerated Cloudflare ZT risk level: '' (no check), 'low' or 'medium'. */
  max_risk: string;
}

export const FACTORS = [
  { key: "totp", label: "Authenticator app", description: "Six-digit codes from an app such as 1Password, Google Authenticator or Authy.", available: true },
  { key: "passkey", label: "Passkeys", description: "WebAuthn credentials on a device or security key. Multi-factor on their own, and can replace the password.", available: true },
  { key: "backup_codes", label: "Backup codes", description: "Single-use codes for when the usual method isn't available. Issued when a second factor is set up; each one signs you in once.", available: true },
  { key: "email_otp", label: "Email one-time code", description: "A six-digit code sent to the user's email address, using the Sign-in code email template. Needs email to be configured.", available: true },
  {
    key: "sms_otp",
    label: "SMS one-time code",
    description:
      "A six-digit code texted to the user's verified phone number. Needs an SMS provider (Integrations -> SMS). Phone numbers can be hijacked by SIM swap, so it never counts as an administrator's second factor.",
    available: true,
  },
  {
    key: "security_questions",
    label: "Security questions",
    description:
      "Answers to questions the user picks from your list. The weakest factor: answers can often be guessed or found out, so combine it with the others rather than relying on it, and it never stands in for the step-up re-authentication Super Admins need for sensitive console actions.",
    available: true,
  },
] as const;
export type FactorKey = "totp" | "passkey" | "backup_codes" | "email_otp" | "sms_otp" | "security_questions";
export const FACTOR_KEYS: readonly FactorKey[] = ["totp", "passkey", "backup_codes", "email_otp", "sms_otp", "security_questions"];

export function isFactorKey(key: string): key is FactorKey {
  return (FACTOR_KEYS as readonly string[]).includes(key);
}

/** Factors that are off on a fresh install until an administrator switches them on. */
const OFF_BY_DEFAULT: readonly FactorKey[] = ["email_otp", "sms_otp", "security_questions"];

/**
 * The administrator's switch for a factor. TOTP and passkeys are on unless
 * switched off; email codes (which depend on email being configured) and
 * security questions (the weakest factor) are off until switched on.
 */
export async function isFactorEnabled(env: Env, key: FactorKey): Promise<boolean> {
  const value = await getSetting(env, `factor_${key}_enabled`);
  return OFF_BY_DEFAULT.includes(key) ? value === "true" : value !== "false";
}
export async function setFactorEnabled(env: Env, key: FactorKey, on: boolean): Promise<void> {
  await setSetting(env, `factor_${key}_enabled`, on ? "true" : "false");
}

/** Whether a factor actually works right now: switched on, and (for email codes) email can be sent. */
export async function isFactorUsable(env: Env, key: FactorKey): Promise<boolean> {
  if (!(await isFactorEnabled(env, key))) return false;
  if (key === "email_otp") return isEmailConfigured(env);
  if (key === "sms_otp") return smsConfigured(await getSmsConfig(env));
  return true;
}

/** Short names for a factor a person has enrolled (lists, status lines). */
export const FACTOR_SHORT_LABELS: Record<FactorKey, string> = { totp: "Authenticator app", passkey: "Passkey", backup_codes: "Backup codes", email_otp: "Email codes", sms_otp: "SMS codes", security_questions: "Security questions" };

/**
 * What "has a second factor" means wherever it is counted, filtered or shown:
 * an authenticator app, at least one passkey, email codes or security
 * questions, enrolled (whether the factor is switched on right now is the
 * sign-in's business, not the directory's). SQL for a users row named `alias`.
 */
export const hasPasskeySql = (alias: string) => `EXISTS (SELECT 1 FROM webauthn_credentials w WHERE w.user_id = ${alias}.id)`;
export const hasBackupCodesSql = (alias: string) => `EXISTS (SELECT 1 FROM mfa_backup_codes b WHERE b.user_id = ${alias}.id AND b.used_at IS NULL)`;
// Matches hasSecondFactor's enrolment test: a backup-code set alone is not a
// second factor (it is issued alongside one and stays usable at sign-in).
export const anySecondFactorSql = (alias: string) =>
  `(${alias}.mfa_enabled = 1 OR ${alias}.email_otp_enabled = 1 OR ${alias}.sms_otp_enabled = 1 OR ${alias}.security_questions_enabled = 1 OR ${hasPasskeySql(alias)})`;

/** The factors a user row has enrolled, in FACTOR_KEYS order; `has_passkey` comes from hasPasskeySql. */
export function enrolledFactors(u: { mfa_enabled: number | boolean; email_otp_enabled: number | boolean; sms_otp_enabled?: number | boolean; security_questions_enabled: number | boolean; has_passkey: number | boolean; has_backup_codes: number | boolean }): FactorKey[] {
  const on: Record<FactorKey, boolean> = { totp: Boolean(u.mfa_enabled), passkey: Boolean(u.has_passkey), backup_codes: Boolean(u.has_backup_codes), email_otp: Boolean(u.email_otp_enabled), sms_otp: Boolean(u.sms_otp_enabled), security_questions: Boolean(u.security_questions_enabled) };
  return FACTOR_KEYS.filter((k) => on[k]);
}

/** How many users have each factor enrolled (passkeys and backup codes: users with at least one). */
export async function factorEnrolmentCounts(env: Env): Promise<Record<string, number>> {
  const [totp, passkey, backup, email, sms, kba] = await env.DB.batch([
    env.DB.prepare("SELECT COUNT(*) AS n FROM users WHERE mfa_enabled = 1"),
    env.DB.prepare("SELECT COUNT(DISTINCT user_id) AS n FROM webauthn_credentials"),
    env.DB.prepare("SELECT COUNT(DISTINCT user_id) AS n FROM mfa_backup_codes WHERE used_at IS NULL"),
    env.DB.prepare("SELECT COUNT(*) AS n FROM users WHERE email_otp_enabled = 1"),
    env.DB.prepare("SELECT COUNT(*) AS n FROM users WHERE sms_otp_enabled = 1"),
    env.DB.prepare("SELECT COUNT(*) AS n FROM users WHERE security_questions_enabled = 1"),
  ]);
  const n = (r: D1Result | undefined) => (r!.results[0] as { n: number }).n;
  return { totp: n(totp), passkey: n(passkey), backup_codes: n(backup), email_otp: n(email), sms_otp: n(sms), security_questions: n(kba) };
}

/** Users with any second factor (anySecondFactorSql), and with each one, in one pass over users. */
export async function secondFactorCounts(env: Env): Promise<{ any: number } & Record<FactorKey, number>> {
  const row = await env.DB.prepare(
    `SELECT COALESCE(SUM(${anySecondFactorSql("u")}), 0) AS any_factor,
            COALESCE(SUM(u.mfa_enabled = 1), 0) AS totp,
            COALESCE(SUM(${hasPasskeySql("u")}), 0) AS passkey,
            COALESCE(SUM(u.email_otp_enabled = 1), 0) AS email_otp,
            COALESCE(SUM(u.sms_otp_enabled = 1), 0) AS sms_otp,
            COALESCE(SUM(u.security_questions_enabled = 1), 0) AS security_questions,
            COALESCE(SUM(${hasBackupCodesSql("u")}), 0) AS backup_codes
       FROM users u`
  ).first<{ any_factor: number; totp: number; passkey: number; email_otp: number; sms_otp: number; security_questions: number; backup_codes: number }>();
  return { any: row?.any_factor ?? 0, totp: row?.totp ?? 0, passkey: row?.passkey ?? 0, backup_codes: row?.backup_codes ?? 0, email_otp: row?.email_otp ?? 0, sms_otp: row?.sms_otp ?? 0, security_questions: row?.security_questions ?? 0 };
}

export async function listPolicies(env: Env): Promise<(AuthPolicyRow & { groups: { id: number; name: string }[]; apps: { kind: "oidc" | "saml"; id: number; name: string }[] })[]> {
  const { results } = await env.DB.prepare("SELECT * FROM auth_policies ORDER BY is_default DESC, priority, name").all<AuthPolicyRow>();
  const [{ results: links }, { results: appLinks }] = await Promise.all([
    env.DB.prepare("SELECT apg.policy_id, g.id, g.name FROM auth_policy_groups apg JOIN groups g ON g.id = apg.group_id ORDER BY g.name").all<{ policy_id: number; id: number; name: string }>(),
    env.DB.prepare(
      `SELECT policy_id, 'oidc' AS kind, id, name FROM oauth_clients WHERE policy_id IS NOT NULL
       UNION ALL SELECT policy_id, 'saml' AS kind, id, name FROM saml_service_providers WHERE policy_id IS NOT NULL ORDER BY name`
    ).all<{ policy_id: number; kind: "oidc" | "saml"; id: number; name: string }>(),
  ]);
  return results.map((p) => ({
    ...p,
    groups: links.filter((l) => l.policy_id === p.id).map((l) => ({ id: l.id, name: l.name })),
    apps: appLinks.filter((l) => l.policy_id === p.id).map((l) => ({ kind: l.kind, id: l.id, name: l.name })),
  }));
}

/** The policy that applies to a user. */
export async function policyForUser(env: Env, userId: number): Promise<AuthPolicyRow | null> {
  const names = await getUserGroupNames(env, userId);
  if (names.length) {
    const { results } = await env.DB.prepare(
      `SELECT ap.* FROM auth_policies ap JOIN auth_policy_groups apg ON apg.policy_id = ap.id JOIN groups g ON g.id = apg.group_id
        WHERE g.name IN (SELECT value FROM json_each(?)) ORDER BY ap.priority, ap.id LIMIT 1`
    )
      .bind(JSON.stringify(names))
      .all<AuthPolicyRow>();
    if (results[0]) return results[0];
  }
  return env.DB.prepare("SELECT * FROM auth_policies WHERE is_default = 1 LIMIT 1").first<AuthPolicyRow>();
}

/**
 * Why a person gets the policy they get, for the console's policy test: every
 * policy one of their groups carries, in the order they are tried, with the
 * groups that brought each one; the first is applied, and with none it is the
 * default. Mirrors policyForUser.
 */
export async function explainPolicyFor(env: Env, userId: number): Promise<{ applied: AuthPolicyRow | null; byDefault: boolean; candidates: { policy: AuthPolicyRow; groups: string[] }[]; groups: string[] }> {
  const names = await getUserGroupNames(env, userId);
  const candidates: { policy: AuthPolicyRow; groups: string[] }[] = [];
  if (names.length) {
    const { results } = await env.DB.prepare(
      `SELECT ap.*, g.name AS group_name FROM auth_policies ap JOIN auth_policy_groups apg ON apg.policy_id = ap.id JOIN groups g ON g.id = apg.group_id
        WHERE g.name IN (SELECT value FROM json_each(?)) ORDER BY ap.priority, ap.id, g.name`
    )
      .bind(JSON.stringify(names))
      .all<AuthPolicyRow & { group_name: string }>();
    for (const { group_name, ...policy } of results) {
      const found = candidates.find((x) => x.policy.id === policy.id);
      if (found) found.groups.push(group_name);
      else candidates.push({ policy, groups: [group_name] });
    }
  }
  const applied = candidates[0]?.policy ?? (await env.DB.prepare("SELECT * FROM auth_policies WHERE is_default = 1 LIMIT 1").first<AuthPolicyRow>());
  return { applied: applied ?? null, byDefault: candidates.length === 0, candidates, groups: names };
}

/**
 * Whether this user must use a second factor: their policy decides, for
 * administrators as for everyone else. Secure by default - a fresh install
 * puts Super Admins in "Password and a second factor" (migration 0022) - but
 * an instance may relax it (see lib/admin-mfa.ts).
 */
export async function mfaRequiredFor(env: Env, userId: number): Promise<boolean> {
  if ((await policyForUser(env, userId))?.requirement === "mfa") return true;
  // "Require MFA" set on the account itself, whatever the policy says.
  if ((await env.DB.prepare("SELECT mfa_required FROM users WHERE id = ?").bind(userId).first<{ mfa_required: number }>())?.mfa_required) return true;
  // A risk level can ask for a second factor every time (lib/risk.ts levels policy).
  const { riskPolicyFor } = await import("./risk.js");
  return (await riskPolicyFor(env, userId)).policy?.signIn === "mfa";
}

/** Holds any admin role (beyond the self-service default). */
export async function isAdministrator(env: Env, userId: number): Promise<boolean> {
  const { accessFor } = await import("./admin-roles.js");
  return (await accessFor(env, userId)).isAdmin;
}

/** The second factors strong enough for administrators when their policy needs one: everything but security questions and backup codes (not enrolable). */
export const ADMIN_FACTORS: readonly FactorKey[] = ["totp", "passkey", "email_otp"];

/**
 * Whether the user has a second factor enrolled that the instance currently
 * accepts. Backup codes don't count: they're an emergency fallback issued
 * after a real factor enrols, not an enrolment of their own - a user holding
 * only codes still owes their policy a real factor (though the codes keep
 * working at sign-in as the second step).
 */
export async function hasSecondFactor(env: Env, user: SecondFactorUser, opts: { admin?: boolean } = {}): Promise<boolean> {
  if (user.mfa_enabled && (await isFactorEnabled(env, "totp"))) return true;
  if (user.email_otp_enabled && (await isFactorUsable(env, "email_otp"))) return true;
  // SMS codes (SIM swap) and security questions are too weak to be an administrator's only second factor.
  if (!opts.admin && user.sms_otp_enabled && (await isFactorUsable(env, "sms_otp"))) return true;
  if (!opts.admin && user.security_questions_enabled && (await isFactorUsable(env, "security_questions"))) return true;
  return (await userHasPasskey(env, user.id)) && (await isFactorEnabled(env, "passkey"));
}

/** What the second-factor checks need to know about a user. */
export interface SecondFactorUser {
  id: number;
  mfa_enabled: number;
  email_otp_enabled: number;
  sms_otp_enabled?: number;
  security_questions_enabled: number;
}

export async function userHasPasskey(env: Env, userId: number): Promise<boolean> {
  return Boolean(await env.DB.prepare("SELECT 1 FROM webauthn_credentials WHERE user_id = ? LIMIT 1").bind(userId).first());
}

/** The legacy instance-wide switch, kept for /api/v1/setup: picks the default policy by requirement. */
export async function setDefaultRequirement(env: Env, requirement: Requirement): Promise<void> {
  const target = await env.DB.prepare("SELECT id FROM auth_policies WHERE requirement = ? ORDER BY priority, id LIMIT 1").bind(requirement).first<{ id: number }>();
  if (!target) return;
  await env.DB.batch([
    env.DB.prepare("UPDATE auth_policies SET is_default = CASE WHEN id = ? THEN 1 ELSE 0 END").bind(target.id),
  ]);
}

export async function defaultRequirement(env: Env): Promise<Requirement> {
  return ((await env.DB.prepare("SELECT requirement FROM auth_policies WHERE is_default = 1 LIMIT 1").first<{ requirement: Requirement }>())?.requirement ?? "password");
}

/**
 * What a session's sign-in still owes the user's policy:
 *  - "ok": nothing (policy needs only a password, or the session used a second factor or passkey);
 *  - "enrol": the policy needs a second factor and the user has none - send them to set one up;
 *  - "login": they have one but this session did not use it - they must sign in again.
 *
 * Administrators follow their policy too; when it needs a second factor,
 * security questions do not count for them (a session that used them is not
 * enough, and having them enrolled is not "having a second factor").
 */
export async function secondFactorGate(env: Env, user: SecondFactorUser, amr: string[]): Promise<"ok" | "enrol" | "login"> {
  if (amr.includes("hwk") || amr.includes("mfa_remembered_device")) return "ok";
  if (amr.includes("mfa") && !amr.includes("kba")) return "ok";
  if (!(await mfaRequiredFor(env, user.id))) return "ok";
  const admin = await isAdministrator(env, user.id);
  // A session that answered security questions is enough for everyone but an administrator.
  if (amr.includes("mfa") && !admin) return "ok";
  return (await hasSecondFactor(env, user, { admin })) ? "login" : "enrol";
}

/**
 * A policy id written to an app must name a real policy: a stale or typo'd id
 * would leave every posture check reading "no policy", indistinguishable from
 * a cleared binding. 0/null clears; anything else must exist.
 */
export async function assertPolicyExists(env: Env, id: number | null | undefined): Promise<void> {
  if (!id) return;
  if (!(await env.DB.prepare("SELECT 1 FROM auth_policies WHERE id = ?").bind(id).first())) {
    throw new ServiceError(400, `Authentication policy ${id} does not exist.`);
  }
}
