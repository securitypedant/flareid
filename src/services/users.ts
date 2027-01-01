import { withLifetimeApplied } from "../lib/account-lifetime.js";
import { diffList, diffRows, withChanges } from "../lib/audit-diff.js";
import { resolveCredentialRisk } from "../lib/risk.js";
import type { Env } from "../env.js";
import { sendInvitation, sendPasswordReset } from "../lib/account-email.js";
import { revokeAccountTokens } from "../lib/account-tokens.js";
import { deleteBackupCodes, hasUnusedBackupCodes } from "../lib/backup-codes.js";
import { clearAnswersStatements } from "../lib/security-questions.js";
import { domainExists } from "../lib/domains.js";
import { recipientFor } from "../lib/email.js";
import { hashPassword } from "../lib/password.js";
import { conformUserAttributes, defaultSchemaId, getSchemaAttributes, splitUserAttributes, userAttributeValue } from "../lib/schemas.js";
import { masteringKeyFor } from "../lib/scim-mapping.js";
import { isSourceOwned, masteredFieldsFor, SCIM_USERS_SYSTEM, syncScimUsersGroup } from "../lib/scim-sources.js";
import { drainScimDeprovisionQueue, scimDeprovisionStatements } from "../lib/scim-client.js";
import { deleteUserStatements, revokeAllSessionsForUser, revokeTokensForUser } from "../lib/sessions.js";
import { emitAndDrain, SSF_EVENTS } from "../lib/ssf.js";
import { getPasswordPolicy, resolveNewAccountPassword, validatePassword } from "../lib/settings.js";
import { breachedPasswordError } from "../lib/breached-passwords.js";
import { removePasskey } from "../lib/passkeys.js";
import { deleteTrustedDevicesForUser } from "../lib/trusted-devices.js";
import { assertEmailsUsable, setUserEmails, UserEmailError, type UserEmailInput } from "../lib/user-emails.js";
import { assertPhonesUsable, setUserPhones, UserPhoneError, type UserPhoneInput } from "../lib/user-phones.js";
import { parseIdentifier, USERNAME_PATTERN } from "../lib/identifier.js";
import type { UserRow } from "../lib/types.js";
import { afterResponse, audit, BreachedPasswordError, ServiceError, type ServiceCtx } from "./context.js";
import { assertMayAssignGroups, assertMayTouchUser, assertNoAdminRoleGrant } from "./guards.js";
import { scimConfigured, syncGroupBestEffort, syncUserBestEffort } from "./scim-sync.js";

/**
 * Refuses a password an administrator chose for someone when it breaks the
 * policy or appears in known breaches. `allowBreached` accepts the latter
 * (never a policy failure); returns whether that was needed, for the audit log.
 */
async function checkChosenPassword(env: Env, password: string, allowBreached = false): Promise<{ breached: boolean }> {
  const policyError = validatePassword(password, await getPasswordPolicy(env));
  if (policyError) throw new ServiceError(400, policyError);
  const breached = await breachedPasswordError(env, password);
  if (breached && !allowBreached) throw new BreachedPasswordError(breached);
  return { breached: Boolean(breached) };
}

/** Either the shared default password, or a freshly generated one that respects the configured complexity policy - per the "New account password" setting. */
export async function generateAccountPassword(env: Env): Promise<string> {
  return (await resolveNewAccountPassword(env)).password;
}

export async function getUserById(env: Env, id: number): Promise<UserRow | null> {
  return withLifetimeApplied(env, await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(id).first<UserRow>());
}

/** Only static groups take explicit members - dynamic membership follows the rule. */
async function staticOnly(env: Env, groupIds: number[]): Promise<number[]> {
  const staticIds = new Set((await env.DB.prepare("SELECT id FROM groups WHERE rule = ''").all<{ id: number }>()).results.map((g) => g.id));
  return groupIds.filter((gid) => staticIds.has(gid));
}

// The identifier grammar (UPN / handle / phone) lives in lib/identifier.ts;
// USERNAME_PATTERN stays for the username+domain UPN shorthand every caller
// still speaks.
const TAKEN = (name: string) => `Sign-in name "${name}" is already taken by another account.`;

/**
 * Resolves the caller's naming inputs to the canonical upn + username. An
 * explicit `identifier` wins; otherwise username+domain is the UPN shorthand
 * (username alone - no domain - is the bare-name/handle form, which is also
 * how a zero-domain deployment names accounts). UPN-shaped names require a
 * managed domain; handles and phones need none.
 */
async function resolveNewIdentifier(env: Env, input: { identifier?: string; username: string; domain: string }): Promise<{ upn: string; username: string }> {
  const explicit = input.identifier?.trim();
  if (explicit) {
    const parsed = parseIdentifier(explicit);
    if (!parsed) throw new ServiceError(400, `"${explicit}" is not a valid sign-in name (a user@domain UPN, a bare name, or an +E.164 phone).`);
    if (parsed.kind === "upn") {
      const domain = parsed.normalized.split("@")[1]!;
      if (!(await domainExists(env, domain))) throw new ServiceError(400, `No domain "${domain}".`);
    }
    return { upn: parsed.normalized, username: parsed.username };
  }
  const username = input.username.trim().toLowerCase();
  const domain = input.domain.trim().toLowerCase();
  if (!domain) {
    // No domain given: the field is the identifier itself - a handle, or a
    // phone in +E.164 form.
    const parsed = parseIdentifier(username);
    if (!parsed) throw new ServiceError(400, `"${username}" is not a valid sign-in name.`);
    if (parsed.kind === "upn") {
      const d = parsed.normalized.split("@")[1]!;
      if (!(await domainExists(env, d))) throw new ServiceError(400, `No domain "${d}".`);
    }
    return { upn: parsed.normalized, username: parsed.username };
  }
  if (!username) throw new ServiceError(400, "username, domain, and first name are required");
  if (!USERNAME_PATTERN.test(username)) throw new ServiceError(400, `"${username}" is not a valid username.`);
  // The UPN is where recovery mail goes: its domain must be one the IdP manages.
  if (!(await domainExists(env, domain))) throw new ServiceError(400, `No domain "${domain}".`);
  return { upn: `${username}@${domain}`, username };
}

export interface NewUser {
  username: string;
  domain: string;
  /** The sign-in name verbatim - a UPN, a bare handle, or +E.164. Wins over username+domain. */
  identifier?: string;
  givenName: string;
  familyName: string;
  /** Shown name; blank or omitted = "First Last". */
  displayName?: string;
  /** 0/undefined = the default user schema. */
  schemaId?: number;
  /** Values for the schema's attributes, by attribute name. */
  attributes: Record<string, string>;
  groupIds: number[];
  /** A chosen password (checked against the policy); omitted = the "New account password" setting. */
  password?: string;
  /** Accept a chosen password that appears in known breaches. */
  allowBreached?: boolean;
  status?: "active" | "disabled";
  /** Contact address for email, when not the UPN. */
  email?: string;
  /** The full address list (work/home/aliases); `email` alone becomes a single work primary. */
  emails?: UserEmailInput[];
  /** Listed phone numbers (sign-in aliases); +E.164 each. */
  phones?: UserPhoneInput[];
}

/** `emails` wins when both are sent; `email` alone is a single work primary. */
function emailInputs(input: { email?: string | null; emails?: UserEmailInput[] }): UserEmailInput[] {
  if (input.emails) return input.emails;
  const email = String(input.email ?? "").trim().toLowerCase();
  return email ? [{ value: email }] : [];
}

/**
 * Creates one account. New accounts start inactive unless asked otherwise:
 * the console activates them from their page once they are ready.
 */
export async function createUser(ctx: ServiceCtx, input: NewUser): Promise<{ id: number; upn: string; password: string; chosen: boolean }> {
  const givenName = input.givenName.trim();
  const familyName = input.familyName.trim();
  if (!givenName) throw new ServiceError(400, "username, domain, and first name are required");
  const { upn, username } = await resolveNewIdentifier(ctx.env, input);
  const displayName = (input.displayName ?? "").trim().slice(0, 200) || `${givenName} ${familyName}`.trim();
  const schemaId = Number(input.schemaId) || (await defaultSchemaId(ctx.env, "user"));
  const schemaAttrs = schemaId ? await getSchemaAttributes(ctx.env, schemaId) : [];
  const attrValues = Object.fromEntries(schemaAttrs.map((a) => [a.name, String(input.attributes[a.name] ?? "").trim()]));
  const { columns, custom } = splitUserAttributes(schemaAttrs, attrValues);
  const groupIds = await staticOnly(ctx.env, input.groupIds);
  await assertMayAssignGroups(ctx, groupIds);

  // The canonical name alone is unique now: two users may share a local part,
  // but never an identifier. The name must also not collide with the contact
  // namespaces that resolve sign-in (an email alias or listed phone spelled
  // the same would name two accounts).
  if (await ctx.env.DB.prepare("SELECT id FROM users WHERE upn = ?").bind(upn).first()) throw new ServiceError(409, TAKEN(upn));
  if (await ctx.env.DB.prepare("SELECT 1 FROM user_emails WHERE email = ?").bind(upn).first()) throw new ServiceError(409, TAKEN(upn));
  if (await ctx.env.DB.prepare("SELECT 1 FROM user_phones WHERE phone = ?").bind(upn).first()) throw new ServiceError(409, TAKEN(upn));
  const emails = emailInputs(input);
  try {
    await assertPhonesUsable(ctx.env, null, input.phones ?? []);
  } catch (e) {
    if (e instanceof UserPhoneError) throw new ServiceError(400, e.message);
    throw e;
  }
  try {
    await assertEmailsUsable(ctx.env, null, emails);
  } catch (e) {
    if (e instanceof UserEmailError) throw new ServiceError(400, e.message);
    throw e;
  }
  const { breached } = input.password ? await checkChosenPassword(ctx.env, input.password, input.allowBreached) : { breached: false };

  await assertNoAdminRoleGrant(ctx, null, {
    id: 0,
    upn,
    username,
    display_name: displayName,
    given_name: givenName,
    family_name: familyName,
    password_hash: "",
    password_salt: "",
    password_iterations: 0,
    totp_secret: null,
    email: null,
    totp_last_counter: null,
    mfa_enabled: 0,
    email_otp_enabled: 0,
    sms_otp_enabled: 0,
    security_questions_enabled: 0,
    is_admin: 0,
    status: input.status === "active" ? "active" : "disabled",
    created_at: "",
    updated_at: "",
    scim_id: null,
    source_id: null,
    external_id: "",
    job_title: String(columns.job_title ?? ""),
    department: String(columns.department ?? ""),
    manager_external_id: (columns.manager_external_id as string | null) ?? null,
    employee_number: String(columns.employee_number ?? ""),
    hire_date: String(columns.hire_date ?? ""),
    employment_status: String(columns.employment_status ?? ""),
    employment_type: String(columns.employment_type ?? ""),
    location: String(columns.location ?? ""),
    schema_id: schemaId ?? null,
    custom_attributes: JSON.stringify(custom),
    must_change_password: 0,
    password_reset_blocked: 0,
    password_never_expires: 0,
    mfa_required: 0,
    password_changed_at: null,
    source_feed_id: null,
    source_fields: "[]",
    source_detached: 0,
    source_active: null,
    status_override: 0,
    active_until: null,
  });

  const password = input.password || (await generateAccountPassword(ctx.env));
  const { hash, salt, iterations } = await hashPassword(password, ctx.env);
  const now = new Date().toISOString();
  const result = await ctx.env.DB.prepare(
    `INSERT INTO users (upn, username, display_name, given_name, family_name, external_id, job_title, department, manager_external_id, employee_number, hire_date, employment_status, employment_type, location, password_hash, password_salt, password_iterations, status, schema_id, custom_attributes, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  )
    .bind(
      upn,
      username,
      displayName,
      givenName,
      familyName,
      crypto.randomUUID(),
      String(columns.job_title ?? ""),
      String(columns.department ?? ""),
      (columns.manager_external_id as string | null) ?? null,
      String(columns.employee_number ?? ""),
      String(columns.hire_date ?? ""),
      String(columns.employment_status ?? ""),
      String(columns.employment_type ?? ""),
      String(columns.location ?? ""),
      hash,
      salt,
      iterations,
      input.status === "active" ? "active" : "disabled",
      schemaId,
      JSON.stringify(custom),
      now,
      now
    )
    .run();

  const userId = Number(result.meta.last_row_id);
  // The address table is the record: it writes users.email itself.
  await setUserEmails(ctx.env, userId, emails);
  if (input.phones?.length) await setUserPhones(ctx.env, userId, input.phones);
  if (groupIds.length > 0) {
    await ctx.env.DB.batch(groupIds.map((gid) => ctx.env.DB.prepare("INSERT INTO group_members (group_id, user_id) VALUES (?, ?)").bind(gid, userId)));
  }

  await audit(ctx, "user.created", upn);
  await afterResponse(ctx, async (later) => {
    await syncUserBestEffort(later, userId, "push");
    for (const gid of groupIds) await syncGroupBestEffort(later, gid);
  });
  return { id: userId, upn, password, chosen: Boolean(input.password) };
}

/** A user's addresses or numbers as text ("rita@example.com (work, primary)"), for the log's before/after. */
async function contactList(env: Env, table: "user_emails" | "user_phones", column: "email" | "phone", userId: number): Promise<string[]> {
  const { results } = await env.DB.prepare(`SELECT ${column} AS v, type, is_primary FROM ${table} WHERE user_id = ? ORDER BY ${column}`).bind(userId).all<{ v: string; type: string; is_primary: number }>();
  return results.map((r) => `${r.v} (${r.type}${r.is_primary ? ", primary" : ""})`);
}

export interface UserProfile {
  username: string;
  domain: string;
  /** The sign-in name verbatim - a UPN, a bare handle, or +E.164. Wins over username+domain. */
  identifier?: string;
  givenName: string;
  familyName: string;
  /**
   * Shown name. "" resets it to "First Last"; omitted keeps a custom name and
   * otherwise follows the first and last name.
   */
  displayName?: string;
  schemaId?: number;
  /** The complete set of values for the schema: what it defines is saved, everything else is cleared. */
  attributes: Record<string, string>;
  /** The complete set of static groups. */
  groupIds: number[];
  /** Contact address for email; undefined leaves it alone, null/"" clears it (mail then goes to the UPN). */
  email?: string | null;
  /** The complete replacement address list; takes precedence over `email`. */
  emails?: UserEmailInput[];
  /** The complete replacement phone list (+E.164 each); undefined leaves it alone. */
  phones?: UserPhoneInput[];
}

/** Replaces a user's identity, attributes (conformed to the schema) and static groups. Status is setUserStatus's. */
export async function updateUserProfile(ctx: ServiceCtx, id: number, input: UserProfile): Promise<{ upn: string }> {
  const existing = await getUserById(ctx.env, id);
  if (!existing) throw new ServiceError(404, "Not found");
  await assertMayTouchUser(ctx, id);
  const [emailsBefore, phonesBefore] = await Promise.all([contactList(ctx.env, "user_emails", "email", id), contactList(ctx.env, "user_phones", "phone", id)]);
  // Mastered fields belong to the upstream provisioner: whatever the caller
  // sent (or left off a read-only form), the existing value survives. The API
  // layer rejects mastered fields outright.
  const mastered = new Set(await masteredFieldsFor(ctx.env, existing));
  let username: string;
  let upn: string;
  if (mastered.has("upn")) {
    username = existing.username;
    upn = existing.upn;
  } else {
    const resolved = await resolveNewIdentifier(ctx.env, input);
    username = resolved.username;
    upn = resolved.upn;
  }
  const givenName = mastered.has("given_name") ? existing.given_name : input.givenName.trim();
  const familyName = mastered.has("family_name") ? existing.family_name : input.familyName.trim();
  const derivedName = `${givenName} ${familyName}`.trim();
  // A name that was never customised keeps following the first and last name.
  const oldDerived = `${existing.given_name} ${existing.family_name}`.trim();
  const wasCustom = existing.display_name !== oldDerived;
  const sentName = input.displayName?.trim().slice(0, 200);
  // Sent back unchanged from a form that showed the default: still the default, so a rename carries through.
  const displayName = mastered.has("display_name")
    ? existing.display_name
    : sentName !== undefined
      ? !sentName || (!wasCustom && sentName === oldDerived) ? derivedName : sentName
      : wasCustom
        ? existing.display_name
        : derivedName;
  const status = existing.status; // changed only through setUserStatus
  const groupIds = await staticOnly(ctx.env, input.groupIds);
  await assertMayAssignGroups(ctx, groupIds);

  // Conform to the chosen schema: what it defines is saved, everything else is cleared.
  const schemaId = Number(input.schemaId) || (await defaultSchemaId(ctx.env, "user"));
  const schemaAttrs = schemaId ? await getSchemaAttributes(ctx.env, schemaId) : [];
  const attrValues = Object.fromEntries(schemaAttrs.map((a) => [a.name, String(input.attributes[a.name] ?? "").trim()]));
  if (mastered.size) {
    for (const a of schemaAttrs) {
      if (mastered.has(masteringKeyFor(a))) attrValues[a.name] = userAttributeValue(existing, a);
    }
  }
  const { columns, custom } = conformUserAttributes(schemaAttrs, attrValues);

  let managerExternalId = (columns.manager_external_id as string | null) ?? null;
  if (managerExternalId && managerExternalId === existing.external_id) managerExternalId = null; // can't manage yourself

  if (await ctx.env.DB.prepare("SELECT id FROM users WHERE upn = ? AND id != ?").bind(upn, id).first()) throw new ServiceError(409, TAKEN(upn));
  if (await ctx.env.DB.prepare("SELECT 1 FROM user_emails WHERE email = ? AND user_id != ?").bind(upn, id).first()) throw new ServiceError(409, TAKEN(upn));
  if (await ctx.env.DB.prepare("SELECT 1 FROM user_phones WHERE phone = ? AND user_id != ?").bind(upn, id).first()) throw new ServiceError(409, TAKEN(upn));

  let email = existing.email;
  let emails: UserEmailInput[] | undefined;
  if (mastered.has("emails")) {
    // The address list belongs to the provisioner; leave it entirely alone.
  } else if (input.emails !== undefined) {
    emails = input.emails;
    email = emails.length > 0 ? String((emails.find((e) => e.primary) ?? emails[0])!.value).trim().toLowerCase() : null;
  } else if (input.email !== undefined) {
    email = String(input.email ?? "").trim().toLowerCase() || null;
    emails = email ? [{ value: email }] : [];
  }
  if (emails !== undefined) {
    try {
      await assertEmailsUsable(ctx.env, id, emails);
    } catch (e) {
      if (e instanceof UserEmailError) throw new ServiceError(400, e.message);
      throw e;
    }
  }

  if (mastered.has("phones")) input = { ...input, phones: undefined };
  if (input.phones !== undefined) {
    try {
      await assertPhonesUsable(ctx.env, id, input.phones);
    } catch (e) {
      if (e instanceof UserPhoneError) throw new ServiceError(400, e.message);
      throw e;
    }
  }

  await assertNoAdminRoleGrant(ctx, existing, {
    ...existing,
    upn,
    username,
    display_name: displayName,
    given_name: givenName,
    family_name: familyName,
    job_title: String(columns.job_title ?? ""),
    department: String(columns.department ?? ""),
    manager_external_id: managerExternalId,
    employee_number: String(columns.employee_number ?? ""),
    hire_date: String(columns.hire_date ?? ""),
    employment_status: String(columns.employment_status ?? ""),
    employment_type: String(columns.employment_type ?? ""),
    location: String(columns.location ?? ""),
    schema_id: schemaId ?? null,
    custom_attributes: JSON.stringify(custom),
    email,
  });

  // A rename (or a new contact address) moves where recovery mail goes: links sent to the old one are void.
  if (existing.upn !== upn || existing.email !== email) await revokeAccountTokens(ctx.env, id);
  await ctx.env.DB.prepare(
    `UPDATE users SET upn = ?, username = ?, display_name = ?, given_name = ?, family_name = ?, job_title = ?, department = ?, manager_external_id = ?,
     employee_number = ?, hire_date = ?, employment_status = ?, employment_type = ?, location = ?, status = ?, schema_id = ?, custom_attributes = ?, email = ?, updated_at = ? WHERE id = ?`
  )
    .bind(
      upn,
      username,
      displayName,
      givenName,
      familyName,
      String(columns.job_title ?? ""),
      String(columns.department ?? ""),
      managerExternalId,
      String(columns.employee_number ?? ""),
      String(columns.hire_date ?? ""),
      String(columns.employment_status ?? ""),
      String(columns.employment_type ?? ""),
      String(columns.location ?? ""),
      status,
      schemaId,
      JSON.stringify(custom),
      email,
      new Date().toISOString(),
      id
    )
    .run();

  // The address table is the record; undefined leaves it untouched.
  if (emails !== undefined) await setUserEmails(ctx.env, id, emails);
  if (input.phones !== undefined) {
    await assertPhonesUsable(ctx.env, id, input.phones);
    await setUserPhones(ctx.env, id, input.phones);
  }

  const { results: previous } = await ctx.env.DB.prepare("SELECT group_id FROM group_members WHERE user_id = ?").bind(id).all<{ group_id: number }>();
  // Memberships a source placed, and the built-in SCIM groups, are not this
  // form's to remove: only what was assigned here is replaced.
  await ctx.env.DB.prepare("DELETE FROM group_members WHERE user_id = ? AND by_source = 0 AND group_id NOT IN (SELECT id FROM groups WHERE system = ? OR system LIKE 'scim:source:%')").bind(id, SCIM_USERS_SYSTEM).run();
  if (groupIds.length > 0) {
    await ctx.env.DB.batch(groupIds.map((gid) => ctx.env.DB.prepare("INSERT OR IGNORE INTO group_members (group_id, user_id) VALUES (?, ?)").bind(gid, id)));
  }

  // What changed: every field that differs, plus addresses, numbers and groups added or removed.
  const afterRow = await getUserById(ctx.env, id);
  const [emailsAfter, phonesAfter] = await Promise.all([contactList(ctx.env, "user_emails", "email", id), contactList(ctx.env, "user_phones", "phone", id)]);
  const groupNames = async (ids: number[]) =>
    ids.length ? (await ctx.env.DB.prepare("SELECT name FROM groups WHERE id IN (SELECT value FROM json_each(?)) ORDER BY name").bind(JSON.stringify(ids)).all<{ name: string }>()).results.map((g) => g.name) : [];
  await audit(
    ctx,
    "user.updated",
    upn,
    withChanges(
      undefined,
      diffRows({ ...existing }, { ...(afterRow ?? existing) }, ["email"]),
      diffList("emails", emailsBefore, emailsAfter),
      diffList("phones", phonesBefore, phonesAfter),
      diffList("groups", await groupNames(previous.map((p) => p.group_id)), await groupNames(groupIds))
    )
  );
  await afterResponse(ctx, async (later) => {
    await syncUserBestEffort(later, id, status === "active" ? "push" : "deactivate");
    // Groups they left, groups they joined, and every dynamic group - an
    // attribute edit can move them in or out of any rule.
    const { results: dynamicRows } = await ctx.env.DB.prepare("SELECT id FROM groups WHERE rule != ''").all<{ id: number }>();
    const affected = new Set([...previous.map((p) => p.group_id), ...groupIds, ...dynamicRows.map((g) => g.id)]);
    for (const gid of affected) await syncGroupBestEffort(later, gid);
  });
  return { upn };
}

export interface SignInOptions {
  mustChangePassword?: boolean;
  passwordResetBlocked?: boolean;
  passwordNeverExpires?: boolean;
  mfaRequired?: boolean;
}

/** The per-account sign-in options (Security card); fields left out keep their value. */
export async function setUserSignInOptions(ctx: ServiceCtx, id: number, input: SignInOptions): Promise<void> {
  const user = await getUserById(ctx.env, id);
  if (!user) throw new ServiceError(404, "Not found");
  await assertMayTouchUser(ctx, id);
  const next = {
    must_change_password: input.mustChangePassword === undefined ? user.must_change_password : input.mustChangePassword ? 1 : 0,
    password_reset_blocked: input.passwordResetBlocked === undefined ? user.password_reset_blocked : input.passwordResetBlocked ? 1 : 0,
    password_never_expires: input.passwordNeverExpires === undefined ? user.password_never_expires : input.passwordNeverExpires ? 1 : 0,
    mfa_required: input.mfaRequired === undefined ? user.mfa_required : input.mfaRequired ? 1 : 0,
  };
  const changed = (Object.keys(next) as (keyof typeof next)[]).filter((k) => next[k] !== user[k]);
  if (!changed.length) return;
  await ctx.env.DB.prepare("UPDATE users SET must_change_password = ?, password_reset_blocked = ?, password_never_expires = ?, mfa_required = ?, updated_at = ? WHERE id = ?")
    .bind(next.must_change_password, next.password_reset_blocked, next.password_never_expires, next.mfa_required, new Date().toISOString(), id)
    .run();
  await audit(ctx, "user.signin_options_changed", user.upn, Object.fromEntries(changed.map((k) => [k, Boolean(next[k])])));
}

/**
 * The account switch. Deactivation takes effect now: sessions end and tokens
 * stop working. Activation can carry an end time (`activeUntil`): the account
 * then goes inactive by itself when it passes (lib/account-lifetime.ts).
 * Activating an account its source has deactivated is an administrator's
 * override: it stands until the end time, or until the source says "active"
 * again, whatever "inactive" the source keeps sending meanwhile.
 */
export async function setUserStatus(ctx: ServiceCtx, id: number, status: "active" | "disabled", opts: { activeUntil?: string | null } = {}): Promise<void> {
  const user = await getUserById(ctx.env, id);
  if (!user) throw new ServiceError(404, "Not found");
  if (id === ctx.selfId && status === "disabled") throw new ServiceError(400, "You cannot deactivate your own account.");
  if (id === ctx.selfId && opts.activeUntil) throw new ServiceError(400, "You cannot put an end time on your own account.");
  await assertMayTouchUser(ctx, id);
  // `status` is a rule field: a status change can put someone into a dynamic admin role group.
  await assertNoAdminRoleGrant(ctx, user, { ...user, status });
  const activeUntil = status === "active" ? (opts.activeUntil === undefined ? user.active_until : opts.activeUntil) : null;
  if (activeUntil && Date.parse(activeUntil) <= Date.now()) throw new ServiceError(400, "The end time has to be in the future.");
  const override = status === "active" && isSourceOwned(user) && user.source_active === 0 ? 1 : 0;
  await ctx.env.DB.prepare("UPDATE users SET status = ?, active_until = ?, status_override = ?, updated_at = ? WHERE id = ?")
    .bind(status, activeUntil, override, new Date().toISOString(), id)
    .run();
  // Deactivation should take effect now, not at the next sign-in - and not at
  // the next introspection or refresh grant either.
  if (status === "disabled") {
    await revokeAllSessionsForUser(ctx.env, id);
    await revokeTokensForUser(ctx.env, id);
  }
  const changedState = status !== user.status;
  await audit(
    ctx,
    changedState ? (status === "active" ? "user.activated" : "user.deactivated") : "user.active_period_changed",
    user.upn,
    status === "active" ? { active_until: activeUntil ?? "no end", ...(override ? { overrides_source: true } : {}) } : undefined
  );
  if (status === "disabled") {
    // CAEP out: receivers step the account down on their side too (lib/ssf.ts).
    await afterResponse(ctx, () => emitAndDrain(ctx.env, SSF_EVENTS["risc.account-disabled"], { format: "email", email: user.upn }));
  }
  await afterResponse(ctx, (later) => syncUserBestEffort(later, id, status === "active" ? "push" : "deactivate"));
}

/**
 * Detaches an account from its SCIM source (it becomes local: editable here,
 * and the source's writes to it are refused) or attaches it again.
 */
export async function setUserSourceDetached(ctx: ServiceCtx, id: number, detached: boolean): Promise<void> {
  const user = await getUserById(ctx.env, id);
  if (!user) throw new ServiceError(404, "Not found");
  await assertMayTouchUser(ctx, id);
  if (user.source_feed_id === null) throw new ServiceError(400, "This account does not come from a SCIM source.");
  if (Boolean(user.source_detached) === detached) return;
  await ctx.env.DB.prepare("UPDATE users SET source_detached = ?, status_override = 0, updated_at = ? WHERE id = ?").bind(detached ? 1 : 0, new Date().toISOString(), id).run();
  await syncScimUsersGroup(ctx.env, id);
  await audit(ctx, detached ? "user.source_detached" : "user.source_attached", user.upn);
}

/** Sets a chosen password (policy-checked) or generates one. A reset is a compromise response: every session and token ends. */
export async function resetUserPassword(ctx: ServiceCtx, id: number, chosen: string, opts: { allowBreached?: boolean } = {}): Promise<{ password: string; user: UserRow }> {
  const user = await getUserById(ctx.env, id);
  if (!user) throw new ServiceError(404, "Not found");
  await assertMayTouchUser(ctx, id);
  const { breached } = chosen ? await checkChosenPassword(ctx.env, chosen, opts.allowBreached) : { breached: false };
  const password = chosen || (await generateAccountPassword(ctx.env));
  const { hash, salt, iterations } = await hashPassword(password, ctx.env);
  await ctx.env.DB.prepare("UPDATE users SET password_hash = ?, password_salt = ?, password_iterations = ?, updated_at = ?, password_changed_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE id = ?")
    .bind(hash, salt, iterations, new Date().toISOString(), id)
    .run();
  await resolveCredentialRisk(ctx.env, id, "password reset by an administrator");
  // Same compromise response as the self-service change: sessions, tokens
  // and passkeys all go - a passkey minted while the account was exposed
  // would otherwise keep authenticating without the new password. The rest of
  // the MFA state goes with it: a hijacked fresh session can enrol its own
  // authenticator and harvest the backup-code set, and none of that may
  // survive a password reset either.
  await ctx.env.DB.prepare("DELETE FROM webauthn_credentials WHERE user_id = ?").bind(id).run();
  await resetUserMfa(ctx, id);
  await revokeAllSessionsForUser(ctx.env, id);
  await revokeTokensForUser(ctx.env, id);
  await audit(ctx, "user.password_reset", user.upn, { chosen: Boolean(chosen), ...(breached ? { breached_password_allowed: true } : {}) });
  await afterResponse(ctx, () => emitAndDrain(ctx.env, SSF_EVENTS["caep.credential-change"], { format: "email", email: user.upn }));
  return { password, user };
}

/** Clears the authenticator, backup codes, email codes, security questions and remembered devices; they enrol again at next sign-in. */
export async function resetUserMfa(ctx: ServiceCtx, id: number): Promise<void> {
  await assertMayTouchUser(ctx, id);
  await ctx.env.DB.batch([
    ctx.env.DB.prepare(
      "UPDATE users SET totp_secret = NULL, mfa_enabled = 0, totp_last_counter = NULL, email_otp_enabled = 0, sms_otp_enabled = 0, security_questions_enabled = 0, updated_at = ? WHERE id = ?"
    ).bind(new Date().toISOString(), id),
    ctx.env.DB.prepare("DELETE FROM user_security_answers WHERE user_id = ?").bind(id),
  ]);
  await deleteBackupCodes(ctx.env, id);
  await deleteTrustedDevicesForUser(ctx.env, id);
  await audit(ctx, "user.mfa_reset", String(id));
}

export async function revokeUserSessions(ctx: ServiceCtx, id: number): Promise<number> {
  await assertMayTouchUser(ctx, id);
  const user = await getUserById(ctx.env, id);
  const count = await revokeAllSessionsForUser(ctx.env, id);
  await audit(ctx, "user.sessions_revoked_all", String(id), { count });
  if (count > 0 && user) await afterResponse(ctx, () => emitAndDrain(ctx.env, SSF_EVENTS["caep.session-revoked"], { format: "email", email: user.upn }));
  return count;
}

/** The OAuth apps a user currently holds tokens for. */
export async function connectedApps(env: Env, id: number): Promise<{ id: number; client_id: string; name: string; logo_uri: string | null }[]> {
  const { results } = await env.DB.prepare(
    `SELECT DISTINCT oc.id, oc.client_id, oc.name, oc.logo_uri FROM access_tokens at
     JOIN oauth_clients oc ON oc.client_id = at.client_id
     WHERE at.user_id = ? AND at.expires_at > ?
     UNION
     SELECT DISTINCT oc.id, oc.client_id, oc.name, oc.logo_uri FROM refresh_tokens rt
     JOIN oauth_clients oc ON oc.client_id = rt.client_id
     WHERE rt.user_id = ? AND rt.revoked_at IS NULL`
  )
    .bind(id, new Date().toISOString(), id)
    .all<{ id: number; client_id: string; name: string; logo_uri: string | null }>();
  return results;
}

/** Ends one app's access: its access tokens deleted, its refresh tokens revoked. False when there is no such client. */
export async function revokeUserAppAccess(ctx: ServiceCtx, id: number, clientDbId: number): Promise<boolean> {
  await assertMayTouchUser(ctx, id);
  const client = await ctx.env.DB.prepare("SELECT client_id, name FROM oauth_clients WHERE id = ?").bind(clientDbId).first<{ client_id: string; name: string }>();
  if (!client) return false;
  await ctx.env.DB.batch([
    ctx.env.DB.prepare("DELETE FROM access_tokens WHERE user_id = ? AND client_id = ?").bind(id, client.client_id),
    // An unredeemed authorization code dies with the grant it belongs to.
    ctx.env.DB.prepare("DELETE FROM auth_codes WHERE user_id = ? AND client_id = ?").bind(id, client.client_id),
    ctx.env.DB.prepare("UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND client_id = ?").bind(new Date().toISOString(), id, client.client_id),
  ]);
  await audit(ctx, "user.app_access_revoked", client.name, { userId: id });
  return true;
}

export async function deleteUser(ctx: ServiceCtx, id: number): Promise<UserRow> {
  const user = await getUserById(ctx.env, id);
  if (!user) throw new ServiceError(404, "Not found");
  if (id === ctx.selfId) throw new ServiceError(400, "You cannot delete your own account.");
  await assertMayTouchUser(ctx, id);

  // Local first, in one batch, and only then the remote delete. The other way
  // round, a local failure (a trusted_devices row the batch didn't cover, once)
  // left the user deleted downstream but alive here.
  await ctx.env.DB.batch([...(await scimDeprovisionStatements(ctx.env, "user", id, user.upn)), ...deleteUserStatements(ctx.env, id)]);

  await afterResponse(ctx, async (later) => {
    if (await scimConfigured(later.env)) {
      // A failure stays queued and is retried by every sync and the hourly cron.
      const result = await drainScimDeprovisionQueue(later.env);
      if (result.failed) await audit(later, "scim.user_sync_failed", user.upn, { action: "delete", queued: result.remaining });
    }
  });
  await audit(ctx, "user.deleted", user.upn);
  return user;
}

/** Invitation (choosing a password activates the account) or a password reset link, by email. */
export async function sendUserLink(ctx: ServiceCtx, user: UserRow, kind: "invite" | "reset"): Promise<{ ok: true } | { ok: false; error: string }> {
  await assertMayTouchUser(ctx, user.id);
  // An invitation activates the account; `status` is a rule field, so sending
  // one can be an admin grant the caller had no business making.
  if (kind === "invite") await assertNoAdminRoleGrant(ctx, user, { ...user, status: "active" });
  const result = kind === "invite" ? await sendInvitation(ctx.env, user) : await sendPasswordReset(ctx.env, user);
  await audit(ctx, kind === "invite" ? "user.invitation_sent" : "user.password_reset_link_sent", user.upn, {
    to: recipientFor(user),
    sent: result.ok,
    ...(result.ok ? {} : { error: result.error }),
  });
  return result.ok ? { ok: true } : { ok: false, error: result.error };
}

/** Removes one of a user's passkeys (a lost device); false when they have no such credential. */
export async function removeUserPasskey(ctx: ServiceCtx, user: UserRow, credentialId: string): Promise<boolean> {
  await assertMayTouchUser(ctx, user.id);
  const row = await ctx.env.DB.prepare("SELECT name FROM webauthn_credentials WHERE id = ? AND user_id = ?").bind(credentialId, user.id).first<{ name: string }>();
  if (!row) return false;
  await removePasskey(ctx.env, user.id, credentialId);
  await audit(ctx, "user.passkey_removed", user.upn, { name: row.name });
  return true;
}

export const REMOVABLE_FACTORS = ["totp", "email_otp", "sms_otp", "security_questions", "backup_codes"] as const;
export type RemovableFactor = (typeof REMOVABLE_FACTORS)[number];

/**
 * Removes one second factor and leaves the others, clearing what the person's
 * own Security page would. Returns whether there was anything to remove.
 * Passkeys are removed one at a time (removeUserPasskey).
 */
export async function removeUserFactor(ctx: ServiceCtx, user: UserRow, type: RemovableFactor, details?: Record<string, unknown>): Promise<boolean> {
  await assertMayTouchUser(ctx, user.id);
  const now = new Date().toISOString();
  const db = ctx.env.DB;
  let removed = false;
  let action = "";
  switch (type) {
    case "totp":
      removed = Boolean(user.mfa_enabled || user.totp_secret);
      await db.prepare("UPDATE users SET totp_secret = NULL, mfa_enabled = 0, totp_last_counter = NULL, updated_at = ? WHERE id = ?").bind(now, user.id).run();
      action = "user.mfa_disabled";
      break;
    case "email_otp":
      removed = Boolean(user.email_otp_enabled);
      await db.prepare("UPDATE users SET email_otp_enabled = 0, updated_at = ? WHERE id = ?").bind(now, user.id).run();
      action = "user.email_otp_disabled";
      break;
    case "sms_otp":
      removed = Boolean(user.sms_otp_enabled);
      await db.prepare("UPDATE users SET sms_otp_enabled = 0, updated_at = ? WHERE id = ?").bind(now, user.id).run();
      action = "user.sms_otp_disabled";
      break;
    case "security_questions":
      removed = Boolean(user.security_questions_enabled);
      await db.batch(clearAnswersStatements(ctx.env, user.id));
      action = "user.security_questions_disabled";
      break;
    case "backup_codes":
      removed = await hasUnusedBackupCodes(ctx.env, user.id);
      await deleteBackupCodes(ctx.env, user.id);
      action = "user.mfa_backup_codes_removed";
      break;
  }
  if (removed) await audit(ctx, action, user.upn, details);
  return removed;
}
