import { z } from "@hono/zod-openapi";
import type { Env } from "../env.js";
import { enrolledFactors, hasBackupCodesSql, hasPasskeySql, isFactorEnabled } from "../lib/auth-policy.js";
import { buildOtpAuthUri, generateBase32Secret } from "../lib/totp.js";
import { deleteBackupCodes, hasUnusedBackupCodes } from "../lib/backup-codes.js";
import { clearAnswersStatements } from "../lib/security-questions.js";
import { sealMaybe } from "../lib/sealed.js";
import { brandFor } from "../lib/brands.js";
import { getDefaultDomain } from "../lib/domains.js";
import { parseRule, userMatchesRule } from "../lib/groups.js";
import { listPasskeys } from "../lib/passkeys.js";
import { defaultSchemaId, findSchema, getSchemaAttributes, parseCustomAttributes, userAttributeValue } from "../lib/schemas.js";
import { masteredFieldsInBody } from "../lib/scim-mapping.js";
import { masteredFieldsFor } from "../lib/scim-sources.js";
import { listActiveSessionsForUser, revokeAllSessionsForUser } from "../lib/sessions.js";
import { listTrustedDevices, revokeTrustedDevice } from "../lib/trusted-devices.js";
import { deleteUserPhoto, getUserPhoto, MAX_PHOTO_BYTES, setUserPhoto, sniffImageType } from "../lib/photos.js";
import { auditActor } from "../lib/api-auth.js";
import { getReport, listOpenReports, resolveReport } from "../lib/account-reports.js";
import { logAudit } from "../lib/audit.js";
import type { GroupRow, UserRow } from "../lib/types.js";
import { listUserEmailsFor, type UserEmailInput } from "../lib/user-emails.js";
import { type UserPhoneInput } from "../lib/user-phones.js";
import { parseIdentifier, resolveLoginIdentifier } from "../lib/identifier.js";
import { apiCtx, ServiceError } from "../services/context.js";
import {
  connectedApps,
  createUser,
  deleteUser,
  removeUserPasskey,
  resetUserMfa,
  resetUserPassword,
  revokeUserAppAccess,
  revokeUserSessions,
  REMOVABLE_FACTORS,
  removeUserFactor,
  setUserSignInOptions,
  setUserSourceDetached,
  type RemovableFactor,
  setUserStatus,
  updateUserProfile,
} from "../services/users.js";
import { badRequest, defineRoute, notFound, param, readJson, readOptionalJson, type ApiContext } from "./openapi.js";
import { StringMap, UserSchema } from "./schemas.js";

/**
 * Users, one at a time - the console's user page as API calls. Bulk work
 * stays POST /api/v1/directory/import. Users are addressed by username, which
 * is unique across every domain.
 */

/**
 * The user rows the API returns, with an explicit column list (password_hash,
 * password_salt and totp_secret live in this table and must never leave it),
 * their groups - dynamic ones resolved against the same page - and attributes.
 */
export async function selectUsers(env: Env, opts: { id?: number; username?: string; q?: string; limit: number; offset: number }) {
  const conds: string[] = [];
  const binds: (string | number)[] = [];
  if (opts.id !== undefined) { conds.push("u.id = ?"); binds.push(opts.id); }
  if (opts.username !== undefined) { conds.push("u.username = ?"); binds.push(opts.username); }
  if (opts.q) {
    conds.push("(lower(u.display_name) LIKE ? ESCAPE '\\' OR lower(u.upn) LIKE ? ESCAPE '\\' OR u.username LIKE ? ESCAPE '\\' OR lower(u.email) LIKE ? ESCAPE '\\')");
    const like = `%${opts.q.replace(/[%_\\]/g, (m) => `\\${m}`)}%`;
    binds.push(like, like, like, like);
  }
  const where = conds.length ? `WHERE ${conds.join(" AND ")}` : "";
  const { results } = await env.DB.prepare(
    `SELECT u.id, u.upn, u.username, u.email, u.display_name, u.given_name, u.family_name, u.external_id, u.status,
            u.mfa_enabled, u.email_otp_enabled, u.sms_otp_enabled, u.security_questions_enabled, u.job_title, u.department, u.employee_number, u.hire_date, u.employment_status,
            u.employment_type, u.location, u.manager_external_id, u.schema_id, u.custom_attributes, u.created_at, u.updated_at,
            u.must_change_password, u.password_reset_blocked, u.password_never_expires, u.mfa_required, u.password_changed_at,
            u.active_until, u.source_detached, (SELECT name FROM scim_sources ss WHERE ss.id = u.source_feed_id) AS source,
            (SELECT upn FROM users m WHERE m.external_id = u.manager_external_id) AS manager_upn,
            (SELECT name FROM schemas s WHERE s.id = u.schema_id) AS schema_name,
            ${hasPasskeySql("u")} AS has_passkey,
            ${hasBackupCodesSql("u")} AS has_backup_codes,
            (SELECT GROUP_CONCAT(g.name, char(10)) FROM group_members gm JOIN groups g ON g.id = gm.group_id WHERE gm.user_id = u.id) AS group_names
       FROM users u ${where} ORDER BY u.id LIMIT ? OFFSET ?`
  )
    .bind(...binds, opts.limit, opts.offset)
    .all<Record<string, unknown> & { source_detached: number; must_change_password: number; password_reset_blocked: number; password_never_expires: number; mfa_required: number; group_names: string | null; mfa_enabled: number; email_otp_enabled: number; sms_otp_enabled: number; security_questions_enabled: number; has_passkey: number; has_backup_codes: number; custom_attributes: string }>();

  // Dynamic groups don't live in group_members, so resolve them once per
  // request and fold them into each user's groups.
  const { results: ruleGroups } = await env.DB.prepare("SELECT * FROM groups WHERE rule != ''").all<GroupRow>();
  const { results: pageUsers } = await env.DB.prepare(`SELECT * FROM users u ${where} ORDER BY id LIMIT ? OFFSET ?`).bind(...binds, opts.limit, opts.offset).all<UserRow>();
  const dynamicById = new Map(pageUsers.map((u) => [u.id, ruleGroups.filter((g) => { const r = parseRule(g.rule); return r !== null && userMatchesRule(u, r); }).map((g) => g.name)]));

  const emailsById = await listUserEmailsFor(env, results.map((u) => Number(u.id)));

  return results.map(({ group_names, mfa_enabled, email_otp_enabled, sms_otp_enabled, security_questions_enabled, has_passkey, has_backup_codes, custom_attributes, id, must_change_password, password_reset_blocked, password_never_expires, mfa_required, source_detached, ...user }) => ({
    ...user,
    source_detached: source_detached === 1,
    must_change_password: must_change_password === 1,
    password_reset_blocked: password_reset_blocked === 1,
    password_never_expires: password_never_expires === 1,
    mfa_required: mfa_required === 1,
    mfa_enabled: mfa_enabled === 1,
    email_otp_enabled: email_otp_enabled === 1,
    sms_otp_enabled: sms_otp_enabled === 1,
    security_questions_enabled: security_questions_enabled === 1,
    second_factors: enrolledFactors({ mfa_enabled, email_otp_enabled, sms_otp_enabled, security_questions_enabled, has_passkey, has_backup_codes }),
    attributes: parseCustomAttributes(custom_attributes),
    emails: (emailsById.get(Number(id)) ?? []).map((e) => ({ value: e.email, type: e.type, primary: e.is_primary === 1 })),
    groups: [...new Set([...(group_names ? group_names.split("\n") : []), ...(dynamicById.get(Number(id)) ?? [])])],
  }));
}

/**
 * The {username} path parameter takes any sign-in name: an exact upn (a UPN,
 * a handle, or a phone) wins, else a bare local part only when it names
 * exactly one account - the login resolver's own rule, so an ambiguous bare
 * name is a 404, never the wrong user.
 */
async function userByUsername(c: ApiContext): Promise<UserRow | null> {
  // deliveryOnly: an admin-scoped lookup is not a credential prompt - it may
  // find an account by a verified alias even when alias sign-in is off.
  return (await resolveLoginIdentifier(c.env, param(c, "username"), { deliveryOnly: true })).user;
}

const noUser = (c: ApiContext) => notFound(c, `No user "${param(c, "username").toLowerCase()}".`);

/** Static group names to ids; an unknown or dynamic group is an error, not a silent skip. */
async function staticGroupIds(env: Env, names: string[]): Promise<number[]> {
  if (names.length === 0) return [];
  const { results } = await env.DB.prepare("SELECT id, name, rule FROM groups WHERE name IN (SELECT value FROM json_each(?))").bind(JSON.stringify(names)).all<{ id: number; name: string; rule: string }>();
  for (const name of names) {
    const g = results.find((r) => r.name === name);
    if (!g) throw new ServiceError(400, `No group named "${name}".`);
    if (g.rule) throw new ServiceError(400, `"${name}" is a dynamic group; its members follow its rule.`);
  }
  return results.map((r) => r.id);
}

async function schemaIdFor(env: Env, body: { schema_id?: number; schema?: string }): Promise<number | undefined> {
  if (body.schema_id !== undefined) return body.schema_id;
  if (body.schema === undefined) return undefined;
  const s = await findSchema(env, "user", body.schema);
  if (!s) throw new ServiceError(400, `No user schema named "${body.schema}".`);
  return s.id;
}

/** An attribute the target schema does not define would be silently dropped by conforming; say so instead. */
async function assertAttributesInSchema(env: Env, schemaId: number | undefined, attributes: Record<string, string> | undefined): Promise<void> {
  if (!attributes || Object.keys(attributes).length === 0) return;
  const id = schemaId ?? (await defaultSchemaId(env, "user"));
  const names = new Set((id ? await getSchemaAttributes(env, id) : []).map((a) => a.name));
  const unknown = Object.keys(attributes).filter((n) => !names.has(n));
  if (unknown.length) throw new ServiceError(400, `Not attributes of the user's schema: ${unknown.join(", ")}. Choose a schema that defines them (schema or schema_id).`);
}

/** Mastered fields belong to the upstream provisioner: sending one over the admin API is a mistake, not a no-op. */
async function assertNoMasteredFields(env: Env, body: { username?: unknown; domain?: unknown; given_name?: unknown; family_name?: unknown; email?: unknown; emails?: unknown; attributes?: Record<string, unknown> }, owner?: Parameters<typeof masteredFieldsFor>[1]): Promise<void> {
  const mastered = new Set(await masteredFieldsFor(env, owner ?? null));
  if (!mastered.size) return;
  const bad = masteredFieldsInBody(mastered, body);
  if (bad.length) throw new ServiceError(400, `${bad.map((f) => `"${f}"`).join(", ")} ${bad.length === 1 ? "is" : "are"} mastered by inbound provisioning - change ${bad.length === 1 ? "it" : "them"} over SCIM instead.`);
}

/** The per-account sign-in options, as the API spells them. */
interface SignInFlags {
  must_change_password?: boolean;
  password_reset_blocked?: boolean;
  password_never_expires?: boolean;
  mfa_required?: boolean;
}
const hasSignInFlags = (b: SignInFlags) => [b.must_change_password, b.password_reset_blocked, b.password_never_expires, b.mfa_required].some((v) => v !== undefined);
const signInFlags = (b: SignInFlags) => ({ mustChangePassword: b.must_change_password, passwordResetBlocked: b.password_reset_blocked, passwordNeverExpires: b.password_never_expires, mfaRequired: b.mfa_required });

const UserWrite = {
  given_name: z.string().optional(),
  family_name: z.string().optional(),
  display_name: z.string().optional().openapi({ description: "The shown name. Omitted, it follows the first and last name (unless already customised); an empty string resets it to them." }),
  must_change_password: z.boolean().optional().openapi({ description: "They choose a new password at the next sign-in; clears itself once they do." }),
  password_reset_blocked: z.boolean().optional().openapi({ description: "The self-service forgot-password link sends them nothing." }),
  password_never_expires: z.boolean().optional().openapi({ description: "Exempt from the password policy's maxAgeDays." }),
  mfa_required: z.boolean().optional().openapi({ description: "A second factor is required at sign-in whatever their authentication policy says." }),
  active_until: z.string().nullable().optional().openapi({ description: "When the account goes inactive on its own (ISO 8601, in the future); null removes the end time. Setting it activates the account." }),
  source_detached: z.boolean().optional().openapi({ description: "Detach the account from its inbound SCIM source (it becomes local, and the source's writes to it are refused) or attach it again." }),
  email: z.string().nullable().optional().openapi({ description: "Where email for the account goes, when not the UPN; null or empty clears it." }),
  emails: z
    .array(z.object({ value: z.string(), type: z.string().optional(), primary: z.boolean().optional() }))
    .optional()
    .openapi({ description: "The complete contact-address list (work/home/aliases), replacing what is there; the marked or first entry is the primary that `email` claims and mail goes to. Takes precedence over `email`." }),
  schema_id: z.number().int().optional(),
  schema: z.string().optional().openapi({ description: "The user schema, by name (alternative to schema_id)." }),
  attributes: StringMap.optional().openapi({ description: "Schema attribute values by name. On PATCH, merged into the current values." }),
  groups: z.array(z.string()).optional().openapi({ description: "Static groups, by name. On PATCH, the complete set." }),
  status: z.enum(["active", "disabled"]).optional(),
};

defineRoute(
  {
    method: "post",
    path: "/api/v1/users",
    tag: "Users",
    permission: "users:write",
    summary: "Create a user",
    description:
      "New accounts are inactive unless `status` is `active`. Without `password`, the new-account password setting applies and the generated password is returned once. Giving someone an admin role group needs `*`.",
    body: z.object({ ...UserWrite, username: z.string().optional(), domain: z.string().optional().openapi({ description: "Defaults to the default domain." }), identifier: z.string().optional().openapi({ description: "The sign-in name verbatim - a user@domain UPN, a bare handle, or +E.164 phone. Wins over username+domain." }), given_name: z.string(), password: z.string().optional(), allow_breached_password: z.boolean().optional().openapi({ description: "Accept a password that appears in known breaches, which is otherwise a 400. The password policy still applies. Recorded in the audit log." }) }),
    status: 201,
    errors: [409],
    response: z.object({ ok: z.literal(true), upn: z.string(), username: z.string(), password: z.string().optional() }),
  },
  async (c) => {
    const body = await readJson<{ username?: string; domain?: string; identifier?: string; given_name: string; family_name?: string; display_name?: string; email?: string | null; emails?: UserEmailInput[]; phones?: UserPhoneInput[]; schema_id?: number; schema?: string; attributes?: Record<string, string>; groups?: string[]; password?: string; allow_breached_password?: boolean; status?: "active" | "disabled" } & SignInFlags>(c);
    if (!body.identifier && !body.username) return c.json(badRequest("Give `identifier` (any sign-in name) or `username` (+`domain` for a UPN)."), 400);
    const schemaId = await schemaIdFor(c.env, body);
    await assertAttributesInSchema(c.env, schemaId, body.attributes);
    await assertNoMasteredFields(c.env, body);
    const created = await createUser(apiCtx(c), {
      username: body.username ?? "",
      domain: body.domain ?? (await getDefaultDomain(c.env)),
      identifier: body.identifier,
      givenName: body.given_name,
      familyName: body.family_name ?? "",
      displayName: body.display_name,
      schemaId,
      attributes: body.attributes ?? {},
      groupIds: await staticGroupIds(c.env, body.groups ?? []),
      password: body.password,
      allowBreached: body.allow_breached_password === true,
      status: body.status,
      email: body.email ?? undefined,
      emails: body.emails,
      phones: body.phones,
    });
    if (hasSignInFlags(body)) await setUserSignInOptions(apiCtx(c), created.id, signInFlags(body));
    // Returned once, and only when generated - a caller that chose one has it.
    return c.json({ ok: true, upn: created.upn, username: parseIdentifier(created.upn)?.username ?? created.upn, ...(created.chosen ? {} : { password: created.password }) }, 201);
  }
);

defineRoute(
  { method: "get", path: "/api/v1/users/{username}", tag: "Users", permission: "users:read", summary: "Get a user", errors: [404], response: UserSchema },
  async (c) => {
    const found = await userByUsername(c);
    if (!found) return noUser(c);
    const [user] = await selectUsers(c.env, { id: found.id, limit: 1, offset: 0 });
    return c.json(user);
  }
);

defineRoute(
  {
    method: "patch",
    path: "/api/v1/users/{username}",
    tag: "Users",
    permission: "users:write",
    summary: "Update a user",
    description:
      "Fields not supplied keep their values. Moving to another schema keeps attributes with the same name and clears the rest. `status: disabled` signs them out everywhere and ends their tokens. An administrator's account needs `*`.",
    body: z.object({ username: z.string().optional(), domain: z.string().optional(), identifier: z.string().optional(), ...UserWrite }),
    errors: [404, 409],
    response: UserSchema,
  },
  async (c) => {
    const user = await userByUsername(c);
    if (!user) return noUser(c);
    const body = await readJson<{ username?: string; domain?: string; identifier?: string; given_name?: string; family_name?: string; display_name?: string; email?: string | null; emails?: UserEmailInput[]; phones?: UserPhoneInput[]; schema_id?: number; schema?: string; attributes?: Record<string, string>; groups?: string[]; status?: "active" | "disabled"; active_until?: string | null; source_detached?: boolean } & SignInFlags>(c);
    const ctx = apiCtx(c);
    const { status, must_change_password: _m, password_reset_blocked: _b, password_never_expires: _n, mfa_required: _r, active_until: activeUntil, source_detached: sourceDetached, ...profileFields } = body;
    if (hasSignInFlags(body)) await setUserSignInOptions(ctx, user.id, signInFlags(body));
    if (sourceDetached !== undefined) await setUserSourceDetached(ctx, user.id, Boolean(sourceDetached));
    // An end time is an activation: it is applied unless the same request deactivates.
    if (activeUntil !== undefined && status !== "disabled") {
      const at = activeUntil === null ? null : new Date(activeUntil);
      if (at && Number.isNaN(at.getTime())) return c.json(badRequest("active_until must be an ISO 8601 date and time, or null."), 400);
      await setUserStatus(ctx, user.id, "active", { activeUntil: at ? at.toISOString() : null });
    }
    if (Object.values(profileFields).some((v) => v !== undefined)) {
      // A full desired state for the shared update: the current values, with
      // what was supplied laid over them.
      const at = user.upn.lastIndexOf("@");
      const schemaId = (await schemaIdFor(c.env, body)) ?? user.schema_id ?? (await defaultSchemaId(c.env, "user")) ?? undefined;
      await assertAttributesInSchema(c.env, schemaId, body.attributes);
      await assertNoMasteredFields(c.env, body, user);
      const current = Object.fromEntries((await getSchemaAttributes(c.env, Number(schemaId))).map((a) => [a.name, userAttributeValue(user, a)]));
      const { results: memberships } = await c.env.DB.prepare("SELECT gm.group_id FROM group_members gm JOIN groups g ON g.id = gm.group_id WHERE gm.user_id = ? AND g.rule = ''").bind(user.id).all<{ group_id: number }>();
      await updateUserProfile(ctx, user.id, {
        username: body.username ?? user.username,
        domain: body.domain ?? (at >= 0 ? user.upn.slice(at + 1) : ""),
        identifier: body.identifier,
        givenName: body.given_name ?? user.given_name,
        familyName: body.family_name ?? user.family_name,
        displayName: body.display_name,
        schemaId,
        attributes: { ...current, ...(body.attributes ?? {}) },
        groupIds: body.groups !== undefined ? await staticGroupIds(c.env, body.groups) : memberships.map((m) => m.group_id),
        email: body.email,
        emails: body.emails,
        phones: body.phones,
      });
    }
    if (status !== undefined && status !== user.status && !(status === "active" && activeUntil !== undefined)) await setUserStatus(ctx, user.id, status);
    const [updated] = await selectUsers(c.env, { id: user.id, limit: 1, offset: 0 });
    return c.json(updated);
  }
);

defineRoute(
  {
    method: "delete",
    path: "/api/v1/users/{username}",
    tag: "Users",
    permission: "users:write",
    summary: "Delete a user",
    description: "Removes the account, its memberships, sessions and tokens, and deprovisions it over SCIM. An administrator's account needs `*`.",
    errors: [404],
  },
  async (c) => {
    const user = await userByUsername(c);
    if (!user) return noUser(c);
    await deleteUser(apiCtx(c), user.id);
    return c.json({ ok: true });
  }
);

defineRoute(
  {
    method: "post",
    path: "/api/v1/users/{username}/reset-password",
    tag: "Users",
    permission: "users:write",
    summary: "Set or generate a password",
    description: "A supplied password must meet the policy; without one, a password is generated and returned once. Every session and token ends.",
    body: z.object({ password: z.string().optional(), allow_breached_password: z.boolean().optional().openapi({ description: "Accept a password that appears in known breaches, which is otherwise a 400. The password policy still applies. Recorded in the audit log." }) }),
    errors: [404],
    response: z.object({ ok: z.literal(true), password: z.string().optional() }),
  },
  async (c) => {
    const user = await userByUsername(c);
    if (!user) return noUser(c);
    const body = await readOptionalJson<{ password?: string; allow_breached_password?: boolean }>(c);
    const chosen = String(body.password ?? "");
    const { password } = await resetUserPassword(apiCtx(c), user.id, chosen, { allowBreached: body.allow_breached_password === true });
    return c.json({ ok: true, ...(chosen ? {} : { password }) });
  }
);

defineRoute(
  {
    method: "post",
    path: "/api/v1/users/{username}/reset-mfa",
    tag: "Users",
    permission: "users:write",
    summary: "Reset multi-factor authentication",
    description: "Clears the authenticator, backup codes, email one-time codes, security questions and remembered devices; they enrol again at next sign-in. Passkeys are kept (remove them with the passkeys operations).",
    errors: [404],
  },
  async (c) => {
    const user = await userByUsername(c);
    if (!user) return noUser(c);
    await resetUserMfa(apiCtx(c), user.id);
    return c.json({ ok: true });
  }
);

// ---------------------------------------------------------------------------
// Enrolled factors, and a server-generated authenticator (TOTP) for automation
// ---------------------------------------------------------------------------

export const FactorSchema = z
  .object({
    type: z.enum(["totp", "passkey", "backup_codes", "email_otp", "sms_otp", "security_questions"]),
    label: z.string().openapi({ description: "Passkey name, or what the factor is; never secret material." }),
    created_at: z.string().nullable().openapi({ description: "When it was enrolled, where FlareID records it (passkeys); null otherwise." }),
  })
  .openapi("EnrolledFactor");

const FACTOR_LABELS = { totp: "Authenticator app", backup_codes: "Backup codes", email_otp: "Email codes", sms_otp: "SMS codes", security_questions: "Security questions" } as const;

/** A person's enrolled second factors, without secret material (also GET /api/v1/me/factors). */
export async function listFactors(env: Env, user: UserRow): Promise<z.infer<typeof FactorSchema>[]> {
  const backup = await env.DB.prepare("SELECT COUNT(*) AS n FROM mfa_backup_codes WHERE user_id = ? AND used_at IS NULL").bind(user.id).first<{ n: number }>();
  const passkeys = await listPasskeys(env, user.id);
  const factors: z.infer<typeof FactorSchema>[] = [];
  if (user.mfa_enabled && user.totp_secret) factors.push({ type: "totp", label: FACTOR_LABELS.totp, created_at: null });
  for (const p of passkeys) factors.push({ type: "passkey", label: p.name ?? "Passkey", created_at: p.created_at ?? null });
  if ((backup?.n ?? 0) > 0) factors.push({ type: "backup_codes", label: `${FACTOR_LABELS.backup_codes} (${backup!.n} left)`, created_at: null });
  if (user.email_otp_enabled) factors.push({ type: "email_otp", label: FACTOR_LABELS.email_otp, created_at: null });
  if (user.sms_otp_enabled) factors.push({ type: "sms_otp", label: FACTOR_LABELS.sms_otp, created_at: null });
  if (user.security_questions_enabled) factors.push({ type: "security_questions", label: FACTOR_LABELS.security_questions, created_at: null });
  return factors;
}

defineRoute(
  {
    method: "get",
    path: "/api/v1/users/{username}/factors",
    tag: "Users",
    permission: "users:read",
    summary: "List enrolled second factors",
    description: "What the person can present as a second factor - one row per passkey - for checking an automated install. No secret material.",
    errors: [404],
    response: z.object({ factors: z.array(FactorSchema) }),
  },
  async (c) => {
    const user = await userByUsername(c);
    if (!user) return noUser(c);
    return c.json({ factors: await listFactors(c.env, user) });
  }
);

defineRoute(
  {
    method: "post",
    path: "/api/v1/users/{username}/factors/totp",
    tag: "Users",
    permission: "admin",
    summary: "Provision an authenticator app (TOTP) with a generated secret",
    description:
      "FlareID generates the secret (HMAC-SHA1, 6 digits, 30 seconds - what every authenticator app does) and returns it once, with a ready-made `otpauth://` URI for a QR code. The factor is stored exactly as a self-enrolled one, so it satisfies a policy that requires a second factor. If the person already has one, it is replaced: the old secret stops working and the new one is returned. Their sessions are signed out, as after any credential change.",
    errors: [404],
    status: 201,
    response: z.object({ factor_id: z.literal("totp"), secret: z.string(), otpauth_uri: z.string(), rotated: z.boolean() }),
  },
  async (c) => {
    const user = await userByUsername(c);
    if (!user) return noUser(c);
    if (!(await isFactorEnabled(c.env, "totp"))) return c.json(badRequest("The authenticator app factor is switched off (Security -> Factors, or PUT /api/v1/security/factors/totp)."), 400);
    const rotated = Boolean(user.mfa_enabled && user.totp_secret);
    const secret = generateBase32Secret();
    // As /account/mfa/setup writes it - sealed, enabled - except the replay
    // guard starts empty: no code has been used against this secret yet.
    await c.env.DB.prepare("UPDATE users SET totp_secret = ?, mfa_enabled = 1, totp_last_counter = NULL, updated_at = ? WHERE id = ?")
      .bind(await sealMaybe(c.env, secret), new Date().toISOString(), user.id)
      .run();
    // A new credential: every existing session predates it. Nothing is marked
    // as having presented it - the next sign-in has to.
    await revokeAllSessionsForUser(c.env, user.id);
    await logAudit(c.env, auditActor(c.get("apiActor")), "user.mfa_enabled", user.upn, { via: "api", rotated }, c.req.raw);
    const issuer = (await brandFor(c.env, { upn: user.upn })).appName;
    return c.json({ factor_id: "totp" as const, secret, otpauth_uri: buildOtpAuthUri({ secret, upn: user.upn, issuer }), rotated }, 201);
  }
);

defineRoute(
  {
    method: "delete",
    path: "/api/v1/users/{username}/factors/{type}",
    tag: "Users",
    permission: "admin",
    summary: "Remove one second factor",
    description:
      "Removes just that factor and leaves the others, clearing what the person's own Security page would: `totp` (the authenticator app), `email_otp`, `sms_otp`, `security_questions` (their answers too) or `backup_codes` (every unused code). Passkeys have their own operations. If a policy still requires a second factor and none is left, they enrol one at next sign-in. To clear everything at once, use reset-mfa.",
    params: z.object({ username: z.string(), type: z.enum(REMOVABLE_FACTORS) }),
    errors: [404],
    response: z.object({ ok: z.literal(true), removed: z.boolean() }),
  },
  async (c) => {
    const user = await userByUsername(c);
    if (!user) return noUser(c);
    const type = param(c, "type") as RemovableFactor;
    if (!REMOVABLE_FACTORS.includes(type)) return c.json(badRequest(`type must be one of ${REMOVABLE_FACTORS.join(", ")}.`), 400);
    const removed = await removeUserFactor(apiCtx(c), user, type, { via: "api" });
    return c.json({ ok: true as const, removed });
  }
);

const SessionSchema = z.object({ created_at: z.string(), last_seen_at: z.string(), ip: z.string().nullable(), user_agent: z.string().nullable() }).openapi("Session");

defineRoute(
  { method: "get", path: "/api/v1/users/{username}/sessions", tag: "Users", permission: "users:read", summary: "List active sessions", errors: [404], response: z.object({ sessions: z.array(SessionSchema) }) },
  async (c) => {
    const user = await userByUsername(c);
    if (!user) return noUser(c);
    // Never the session id: it is what the cookie carries.
    const sessions = (await listActiveSessionsForUser(c.env, user.id)).map((s) => ({ created_at: s.created_at, last_seen_at: s.last_seen_at, ip: s.ip, user_agent: s.user_agent }));
    return c.json({ sessions });
  }
);

defineRoute(
  { method: "delete", path: "/api/v1/users/{username}/sessions", tag: "Users", permission: "users:write", summary: "Sign out everywhere", errors: [404], response: z.object({ ok: z.literal(true), revoked: z.number() }) },
  async (c) => {
    const user = await userByUsername(c);
    if (!user) return noUser(c);
    return c.json({ ok: true, revoked: await revokeUserSessions(apiCtx(c), user.id) });
  }
);

defineRoute(
  {
    method: "get",
    path: "/api/v1/users/{username}/passkeys",
    tag: "Users",
    permission: "users:read",
    summary: "List passkeys",
    errors: [404],
    response: z.object({ passkeys: z.array(z.object({ credential_id: z.string(), name: z.string(), backed_up: z.boolean(), created_at: z.string(), last_used_at: z.string().nullable() })) }),
  },
  async (c) => {
    const user = await userByUsername(c);
    if (!user) return noUser(c);
    // Public keys stay in the database: nothing a caller needs, and nothing to leak.
    const passkeys = (await listPasskeys(c.env, user.id)).map((p) => ({ credential_id: p.id, name: p.name, backed_up: p.backed_up === 1, created_at: p.created_at, last_used_at: p.last_used_at }));
    return c.json({ passkeys });
  }
);

defineRoute(
  { method: "delete", path: "/api/v1/users/{username}/passkeys/{credential_id}", tag: "Users", permission: "users:write", summary: "Remove a passkey", errors: [404] },
  async (c) => {
    const user = await userByUsername(c);
    if (!user) return noUser(c);
    if (!(await removeUserPasskey(apiCtx(c), user, param(c, "credential_id")))) return notFound(c, "No such passkey for this user.");
    return c.json({ ok: true });
  }
);

defineRoute(
  {
    method: "get",
    path: "/api/v1/users/{username}/apps",
    tag: "Users",
    permission: "users:read",
    summary: "List the OIDC apps holding tokens for a user",
    errors: [404],
    response: z.object({ apps: z.array(z.object({ client_id: z.string(), name: z.string() })) }),
  },
  async (c) => {
    const user = await userByUsername(c);
    if (!user) return noUser(c);
    return c.json({ apps: (await connectedApps(c.env, user.id)).map((a) => ({ client_id: a.client_id, name: a.name })) });
  }
);

defineRoute(
  { method: "delete", path: "/api/v1/users/{username}/apps/{client_id}", tag: "Users", permission: "users:write", summary: "Revoke an app's access", description: "Its access tokens are deleted and refresh tokens revoked; they sign in to it again.", errors: [404] },
  async (c) => {
    const user = await userByUsername(c);
    if (!user) return noUser(c);
    const client = await c.env.DB.prepare("SELECT id FROM oauth_clients WHERE client_id = ?").bind(param(c, "client_id")).first<{ id: number }>();
    if (!client) return notFound(c, `No OIDC client "${param(c, "client_id")}".`);
    await revokeUserAppAccess(apiCtx(c), user.id, client.id);
    return c.json({ ok: true });
  }
);

// ---------------------------------------------------------------------------
// Profile photo
// ---------------------------------------------------------------------------

const photoToB64 = (buf: Uint8Array) => {
  let s = "";
  for (let i = 0; i < buf.length; i += 0x8000) s += String.fromCharCode(...buf.subarray(i, i + 0x8000));
  return btoa(s);
};

defineRoute(
  {
    method: "get",
    path: "/api/v1/users/{username}/devices",
    tag: "Users",
    permission: "users:read",
    summary: "List remembered (trusted) devices",
    description: "`id` is the hash of the device cookie - enough to revoke one, useless for signing in.",
    errors: [404],
    response: z.object({ devices: z.array(z.object({ id: z.string(), user_agent: z.string().nullable(), ip: z.string().nullable(), created_at: z.string(), last_used_at: z.string(), expires_at: z.string() })) }),
  },
  async (c) => {
    const user = await userByUsername(c);
    if (!user) return noUser(c);
    const devices = (await listTrustedDevices(c.env, user.id)).map((d) => ({ id: d.id, user_agent: d.user_agent, ip: d.ip, created_at: d.created_at, last_used_at: d.last_used_at, expires_at: d.expires_at }));
    return c.json({ devices });
  }
);

defineRoute(
  { method: "delete", path: "/api/v1/users/{username}/devices/{id}", tag: "Users", permission: "users:write", summary: "Forget a remembered device", errors: [404] },
  async (c) => {
    const user = await userByUsername(c);
    if (!user) return noUser(c);
    await revokeTrustedDevice(c.env, user.id, param(c, "id"));
    return c.json({ ok: true });
  }
);

defineRoute(
  {
    method: "get",
    path: "/api/v1/users/{username}/photo",
    tag: "Users",
    permission: "users:read",
    summary: "Get the profile photo",
    description: "The stored image as base64 - the same bytes the console's /account/photo route serves browsers.",
    errors: [404],
    response: z.object({ content_type: z.string(), photo: z.string().openapi({ description: "Base64 image data." }) }),
  },
  async (c) => {
    const user = await userByUsername(c);
    if (!user) return noUser(c);
    const photo = await getUserPhoto(c.env, user.id);
    if (!photo) return notFound(c, `"${user.username}" has no photo.`);
    return c.json({ content_type: photo.content_type, photo: photoToB64(photo.data) });
  }
);

defineRoute(
  {
    method: "put",
    path: "/api/v1/users/{username}/photo",
    tag: "Users",
    permission: "users:write",
    summary: "Set the profile photo",
    description: "Base64 PNG, JPEG, WebP or GIF, at most 1 MB decoded. Refused while `photo` is mastered by inbound provisioning.",
    body: z.object({ photo: z.string() }),
    errors: [404],
  },
  async (c) => {
    const user = await userByUsername(c);
    if (!user) return noUser(c);
    if ((await masteredFieldsFor(c.env, user)).includes("photo")) throw new ServiceError(400, '"photo" is mastered by inbound provisioning - change it over SCIM instead.');
    const body = await readJson<{ photo?: string }>(c);
    let buf: Uint8Array;
    try {
      buf = Uint8Array.from(atob(String(body.photo ?? "")), (ch) => ch.charCodeAt(0));
    } catch {
      throw new ServiceError(400, "photo must be base64 image data.");
    }
    if (buf.byteLength === 0) throw new ServiceError(400, "photo must be base64 image data.");
    if (buf.byteLength > MAX_PHOTO_BYTES) throw new ServiceError(400, "Photos are limited to 1 MB.");
    const type = sniffImageType(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength) as ArrayBuffer);
    if (!type) throw new ServiceError(400, "That doesn't look like a PNG, JPG, WebP or GIF image.");
    await setUserPhoto(c.env, user.id, buf, type);
    await logAudit(c.env, auditActor(c.get("apiActor")), "user.photo_updated", user.upn, undefined, c.req.raw);
    return c.json({ ok: true });
  }
);

defineRoute(
  {
    method: "delete",
    path: "/api/v1/users/{username}/photo",
    tag: "Users",
    permission: "users:write",
    summary: "Remove the profile photo",
    description: "Refused while `photo` is mastered by inbound provisioning.",
    errors: [404],
  },
  async (c) => {
    const user = await userByUsername(c);
    if (!user) return noUser(c);
    if ((await masteredFieldsFor(c.env, user)).includes("photo")) throw new ServiceError(400, '"photo" is mastered by inbound provisioning - change it over SCIM instead.');
    await deleteUserPhoto(c.env, user.id);
    await logAudit(c.env, auditActor(c.get("apiActor")), "user.photo_removed", user.upn, undefined, c.req.raw);
    return c.json({ ok: true });
  }
);

// ---------- "This wasn't me" reports (account-reports.ts) ----------

const AccountReportSchema = z
  .object({
    id: z.number(),
    username: z.string(),
    display_name: z.string(),
    kind: z.enum(["session", "device"]).openapi({ description: "What the person reported: a signed-in session or a remembered device. It was revoked when reported." }),
    ip: z.string().nullable(),
    user_agent: z.string().nullable(),
    reported_at: z.string(),
  })
  .openapi("AccountReport");

defineRoute(
  {
    method: "get",
    path: "/api/v1/account-reports",
    tag: "Users",
    permission: "users:read",
    summary: "List open account reports",
    description: "Sessions and remembered devices people flagged as not theirs on their Security page, still waiting for an administrator to review.",
    response: z.object({ reports: z.array(AccountReportSchema) }),
  },
  async (c) =>
    c.json({
      reports: (await listOpenReports(c.env, 500)).map((r) => ({ id: r.id, username: r.upn, display_name: r.display_name, kind: r.kind, ip: r.ip, user_agent: r.user_agent, reported_at: r.created_at })),
    })
);

defineRoute(
  {
    method: "post",
    path: "/api/v1/account-reports/{id}/resolve",
    tag: "Users",
    permission: "users:write",
    summary: "Mark an account report reviewed",
    params: z.object({ id: z.string() }),
    errors: [404],
    response: z.object({ ok: z.literal(true) }),
  },
  async (c) => {
    const report = await getReport(c.env, Number(param(c, "id")));
    // API keys aren't people: resolved_by stays empty, the audit row names the key.
    if (!report || !(await resolveReport(c.env, report.id, null))) return notFound(c, "No open report with that id.");
    const target = await c.env.DB.prepare("SELECT upn FROM users WHERE id = ?").bind(report.user_id).first<{ upn: string }>();
    await logAudit(c.env, auditActor(c.get("apiActor")), "user.report_resolved", target?.upn, { kind: report.kind }, c.req.raw);
    return c.json({ ok: true as const });
  }
);
