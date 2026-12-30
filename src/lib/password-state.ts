import type { Env } from "../env.js";
import { getPasswordPolicy } from "./settings.js";
import type { UserRow } from "./types.js";

/** SQL that stamps a password write; appended to the SET list wherever a password is stored. */
export const PASSWORD_CHANGED_NOW = "password_changed_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')";

type PasswordAge = Pick<UserRow, "must_change_password" | "password_never_expires" | "password_changed_at">;

/**
 * Why this person has to choose a new password before going any further:
 *  - "required": an administrator ticked "must change password at next sign-in";
 *  - "expired": the password is older than the policy's maximum age, and the
 *    account is not marked "password never expires".
 * Null when nothing is owed.
 */
export async function passwordChangeDue(env: Env, user: PasswordAge): Promise<"required" | "expired" | null> {
  if (user.must_change_password) return "required";
  if (user.password_never_expires || !user.password_changed_at) return null;
  const { maxAgeDays } = await getPasswordPolicy(env);
  if (!maxAgeDays) return null;
  return Date.now() - Date.parse(user.password_changed_at) > maxAgeDays * 86_400_000 ? "expired" : null;
}

/**
 * Whether a session with this amr is held until the password is changed. An
 * administrator's "must change" always holds; an expired password only holds a
 * sign-in that used the password (a passkey or upstream sign-in never typed it).
 */
export async function passwordChangeHolds(env: Env, user: PasswordAge, amr: string[]): Promise<boolean> {
  const due = await passwordChangeDue(env, user);
  return due === "required" || (due === "expired" && amr.includes("pwd"));
}

/** Where a session that owes a password change is parked. */
export const PASSWORD_CHANGE_PATH = "/account/password/required";
