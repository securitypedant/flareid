import type { Env } from "../env.js";
import { logAudit } from "./audit.js";
import { revokeAllSessionsForUser, revokeTokensForUser } from "./sessions.js";
import type { UserRow } from "./types.js";

/**
 * Account lifetime: any account can be active until a set time (a contractor's
 * six weeks, a leaver's last few days). When that time passes the account goes
 * inactive and everything it holds ends.
 *
 * The end time is enforced where a person is looked up (so access stops at
 * that moment), and swept hourly so accounts nobody touches are tidied too.
 */

export const LIFETIME_PRESETS: { key: string; label: string; hours: number }[] = [
  { key: "6h", label: "6 hours", hours: 6 },
  { key: "24h", label: "24 hours", hours: 24 },
  { key: "3d", label: "3 days", hours: 72 },
  { key: "7d", label: "7 days", hours: 168 },
];

/** A posted choice into an end time: a preset, "custom" with a date-time, or "" / "none" for no end. Throws on a time that is not in the future. */
export function activeUntilFromChoice(choice: string, custom: string, now = Date.now()): string | null {
  if (!choice || choice === "none") return null;
  const preset = LIFETIME_PRESETS.find((p) => p.key === choice);
  if (preset) return new Date(now + preset.hours * 3_600_000).toISOString();
  const at = Date.parse(custom);
  if (!Number.isFinite(at)) throw new Error("Choose the date and time the account should stop being active.");
  if (at <= now) throw new Error("The end time has to be in the future.");
  return new Date(at).toISOString();
}

export function isPastActiveUntil(user: Pick<UserRow, "status" | "active_until">, now = Date.now()): boolean {
  return user.status === "active" && Boolean(user.active_until) && Date.parse(user.active_until!) <= now;
}

/**
 * Ends an account whose time is up: inactive, no end time left, any stand
 * against its source dropped, sessions and tokens gone. Safe to call twice -
 * the update only matches the row it was decided on.
 */
export async function expireAccount(env: Env, user: UserRow): Promise<UserRow> {
  const now = new Date().toISOString();
  const res = await env.DB.prepare("UPDATE users SET status = 'disabled', active_until = NULL, status_override = 0, updated_at = ? WHERE id = ? AND status = 'active' AND active_until = ?")
    .bind(now, user.id, user.active_until)
    .run();
  if (Number(res.meta.changes ?? 0) > 0) {
    await revokeAllSessionsForUser(env, user.id);
    await revokeTokensForUser(env, user.id);
    await logAudit(env, null, "user.active_period_ended", user.upn, { active_until: user.active_until });
    // Downstream systems are told, as for any deactivation (best effort).
    try {
      const { deactivateUserScim } = await import("./scim-client.js");
      const { isScimConfigured } = await import("./scim-targets.js");
      if (await isScimConfigured(env)) await deactivateUserScim(env, { ...user, status: "disabled" });
    } catch (e) {
      console.warn("account-lifetime: downstream deactivation failed", e instanceof Error ? e.message : e);
    }
  }
  return { ...user, status: "disabled", active_until: null, status_override: 0 };
}

/** The row as it stands now: ended first, if its time is up. */
export async function withLifetimeApplied<T extends UserRow | null>(env: Env, user: T): Promise<T> {
  return user && isPastActiveUntil(user) ? ((await expireAccount(env, user)) as T) : user;
}

/** The hourly sweep: every account whose time passed without anyone looking it up. */
export async function expireDueAccounts(env: Env, limit = 200): Promise<number> {
  const { results } = await env.DB.prepare("SELECT * FROM users WHERE status = 'active' AND active_until IS NOT NULL AND active_until <= ? LIMIT ?")
    .bind(new Date().toISOString(), limit)
    .all<UserRow>();
  for (const u of results) await expireAccount(env, u);
  return results.length;
}
