import type { Env } from "../env.js";
import { createApiKey, revokeApiKey } from "./api-keys.js";
import { LEGACY_SCOPES } from "./permissions.js";
import { getMasteredFields } from "./scim-mapping.js";
import type { GroupRow, UserRow } from "./types.js";

/**
 * Inbound SCIM sources: the upstream systems (Okta, Workday...) that provision
 * into FlareID. Each has a name and its own API key, so an account or group is
 * owned by the source that wrote it:
 *  - the fields a source writes on an account are read-only here;
 *  - a group a source pushes, and the members it placed, are the source's;
 *  - an administrator can detach either, after which the source's writes to
 *    it are refused until it is attached again.
 */
export interface ScimSourceRow {
  id: number;
  name: string;
  key_id: number | null;
  created_at: string;
  created_by: string | null;
  /** JSON list of this source's own correlation keys; null = it uses the keys for any source. */
  correlation_keys?: string | null;
}

export interface ScimSourceSummary extends ScimSourceRow {
  key_prefix: string | null;
  key_last_used_at: string | null;
  key_revoked_at: string | null;
  users: number;
  groups: number;
}

/** The built-in group every source-owned account is in, so one authentication policy can cover them all. */
export const SCIM_USERS_GROUP = "SCIM-provisioned users";
export const SCIM_USERS_SYSTEM = "scim:provisioned";

export async function listScimSources(env: Env): Promise<ScimSourceSummary[]> {
  const { results } = await env.DB.prepare(
    `SELECT s.*, k.prefix AS key_prefix, k.last_used_at AS key_last_used_at, k.revoked_at AS key_revoked_at,
            (SELECT COUNT(*) FROM users u WHERE u.source_feed_id = s.id) AS users,
            (SELECT COUNT(*) FROM groups g WHERE g.source_feed_id = s.id) AS groups
       FROM scim_sources s LEFT JOIN api_keys k ON k.id = s.key_id ORDER BY s.name, s.id`
  ).all<ScimSourceSummary>();
  return results;
}

export function getScimSource(env: Env, id: number): Promise<ScimSourceRow | null> {
  return env.DB.prepare("SELECT * FROM scim_sources WHERE id = ?").bind(id).first<ScimSourceRow>();
}

/**
 * The source a key writes as. A key made on the SCIM Server tab already has
 * one; any other key allowed to write the directory gets one named after it
 * the first time it is used, so every inbound write has an owner.
 */
export async function sourceForKey(env: Env, keyId: number, keyName: string): Promise<ScimSourceRow> {
  const found = await env.DB.prepare("SELECT * FROM scim_sources WHERE key_id = ?").bind(keyId).first<ScimSourceRow>();
  if (found) return found;
  await env.DB.prepare("INSERT INTO scim_sources (name, key_id, created_at, created_by) VALUES (?, ?, ?, NULL) ON CONFLICT(key_id) DO NOTHING")
    .bind(keyName.slice(0, 80) || "SCIM feed", keyId, new Date().toISOString())
    .run();
  return (await env.DB.prepare("SELECT * FROM scim_sources WHERE key_id = ?").bind(keyId).first<ScimSourceRow>())!;
}

/** What a feed needs: users and groups, nothing else, and never an administrator (the key lacks "*"). */
export const SCIM_FEED_SCOPES = [...(LEGACY_SCOPES["directory:write"] ?? [])];

async function mintFeedKey(env: Env, name: string, createdBy: string) {
  return createApiKey(env, { name: `SCIM source: ${name}`, scopes: SCIM_FEED_SCOPES, createdBy });
}

/** A named source with a fresh token, returned once. */
export async function createScimSource(env: Env, name: string, createdBy: string): Promise<{ source: ScimSourceRow; token: string }> {
  const clean = name.trim().slice(0, 80);
  if (!clean) throw new Error("Give the source a name, such as Okta or Workday.");
  if (await env.DB.prepare("SELECT 1 FROM scim_sources WHERE lower(name) = lower(?)").bind(clean).first()) throw new Error(`There is already a source called "${clean}".`);
  const key = await mintFeedKey(env, clean, createdBy);
  const row = await env.DB.prepare("INSERT INTO scim_sources (name, key_id, created_at, created_by) VALUES (?, ?, ?, ?) RETURNING *")
    .bind(clean, key.id, new Date().toISOString(), createdBy)
    .first<ScimSourceRow>();
  return { source: row!, token: key.token };
}

/** Replaces a source's token: the old key stops working now. */
export async function rotateScimSourceToken(env: Env, id: number, by: string): Promise<{ source: ScimSourceRow; token: string } | null> {
  const source = await getScimSource(env, id);
  if (!source) return null;
  if (source.key_id) await revokeApiKey(env, source.key_id);
  const key = await mintFeedKey(env, source.name, by);
  await env.DB.prepare("UPDATE scim_sources SET key_id = ? WHERE id = ?").bind(key.id, id).run();
  return { source: { ...source, key_id: key.id }, token: key.token };
}

/**
 * Removes a source: its token stops working, and everything it owned becomes
 * local - editable here, with nothing left to refuse.
 */
export async function deleteScimSource(env: Env, id: number): Promise<ScimSourceRow | null> {
  const source = await getScimSource(env, id);
  if (!source) return null;
  if (source.key_id) await revokeApiKey(env, source.key_id);
  const { results: owned } = await env.DB.prepare("SELECT id FROM users WHERE source_feed_id = ?").bind(id).all<{ id: number }>();
  await env.DB.batch([
    env.DB.prepare("DELETE FROM mappings WHERE channel = 'scim-in' AND owner = ?").bind(String(id)),
    env.DB.prepare("UPDATE users SET source_feed_id = NULL, source_fields = '[]', source_detached = 0, source_active = NULL, status_override = 0 WHERE source_feed_id = ?").bind(id),
    env.DB.prepare("UPDATE group_members SET by_source = 0 WHERE group_id IN (SELECT id FROM groups WHERE source_feed_id = ?)").bind(id),
    env.DB.prepare("UPDATE groups SET source_feed_id = NULL, source_detached = 0 WHERE source_feed_id = ?").bind(id),
    env.DB.prepare("DELETE FROM scim_sources WHERE id = ?").bind(id),
  ]);
  // Its own group goes with it (members, and any policy attached, cascade).
  await env.DB.prepare("DELETE FROM groups WHERE system = ?").bind(sourceGroupSystem(id)).run();
  for (const u of owned) await syncScimUsersGroup(env, u.id);
  return source;
}

// ---------------------------------------------------------------- ownership

type Owned = Pick<UserRow, "source_feed_id" | "source_detached">;

/** Owned by a source right now: it has one, and has not been detached. */
export function isSourceOwned(row: Owned | Pick<GroupRow, "source_feed_id" | "source_detached">): boolean {
  return row.source_feed_id !== null && row.source_feed_id !== undefined && !row.source_detached;
}

export function sourceFieldsOf(user: Pick<UserRow, "source_fields">): string[] {
  try {
    const parsed: unknown = JSON.parse(user.source_fields || "[]");
    return Array.isArray(parsed) ? parsed.map(String) : [];
  } catch {
    return [];
  }
}

/**
 * The fields that are read-only on this account: what its source has written
 * (while the source owns it), plus the instance-wide mastering list where one
 * is still set through the API.
 */
export async function masteredFieldsFor(env: Env, user: Pick<UserRow, "source_feed_id" | "source_detached" | "source_fields"> | null): Promise<string[]> {
  const global = await getMasteredFields(env);
  if (!user || !isSourceOwned(user)) return global;
  // The sign-in name is how the source identifies the account, so it is the
  // source's whether or not a write has carried it yet (an adopted account).
  return [...new Set([...global, "upn", ...sourceFieldsOf(user)])];
}

/** users columns a source can write, as the mastering key each is known by. */
const COLUMN_FIELD: Record<string, string> = {
  upn: "upn",
  given_name: "given_name",
  family_name: "family_name",
  display_name: "display_name",
  job_title: "job_title",
  department: "department",
  employee_number: "employee_number",
  hire_date: "hire_date",
  employment_status: "employment_status",
  employment_type: "employment_type",
  location: "location",
  manager_external_id: "manager",
};

/** The mastering keys an inbound write touched: its columns, its lists, and each custom attribute it changed. */
export function writtenFields(
  cols: Record<string, string | null>,
  lists: { emails?: unknown; phones?: unknown; photo?: unknown },
  customBefore?: string | null
): string[] {
  const out = new Set<string>();
  for (const k of Object.keys(cols)) if (COLUMN_FIELD[k]) out.add(COLUMN_FIELD[k]!);
  if (lists.emails !== undefined) out.add("emails");
  if (lists.phones !== undefined) out.add("phones");
  if (lists.photo !== undefined) out.add("photo");
  if (typeof cols.custom_attributes === "string") {
    const parse = (v: string | null | undefined) => {
      try {
        return JSON.parse(v || "{}") as Record<string, unknown>;
      } catch {
        return {};
      }
    };
    const before = parse(customBefore), after = parse(cols.custom_attributes);
    for (const k of new Set([...Object.keys(before), ...Object.keys(after)])) if (JSON.stringify(before[k] ?? null) !== JSON.stringify(after[k] ?? null)) out.add(`custom.${k}`);
  }
  return [...out];
}

// ------------------------------------------------ the SCIM-provisioned group

/** The built-in group's id, created the first time it is needed. */
export async function ensureScimUsersGroup(env: Env): Promise<number> {
  const found = await env.DB.prepare("SELECT id FROM groups WHERE system = ?").bind(SCIM_USERS_SYSTEM).first<{ id: number }>();
  if (found) return found.id;
  await env.DB.prepare("INSERT INTO groups (name, description, system, builtin) VALUES (?, ?, ?, 1) ON CONFLICT(name) DO NOTHING")
    .bind(SCIM_USERS_GROUP, "Everyone provisioned by an inbound SCIM source. Membership follows the sources; attach an authentication policy to cover them all.", SCIM_USERS_SYSTEM)
    .run();
  const row = await env.DB.prepare("SELECT id FROM groups WHERE system = ?").bind(SCIM_USERS_SYSTEM).first<{ id: number }>();
  if (!row) throw new Error(`The name "${SCIM_USERS_GROUP}" is held by another group - rename or delete it first.`);
  return row.id;
}

/** Puts the account in the built-in group while a source owns it, and takes it out when none does. */
export async function syncScimUsersGroup(env: Env, userId: number): Promise<void> {
  const user = await env.DB.prepare("SELECT source_feed_id, source_detached FROM users WHERE id = ?").bind(userId).first<Owned>();
  if (!user) return;
  const groupId = await ensureScimUsersGroup(env);
  const owned = isSourceOwned(user);
  if (owned) await env.DB.prepare("INSERT OR IGNORE INTO group_members (group_id, user_id) VALUES (?, ?)").bind(groupId, userId).run();
  else await env.DB.prepare("DELETE FROM group_members WHERE group_id = ? AND user_id = ?").bind(groupId, userId).run();
  // And the same for its own source's group: in that one, out of every other source's.
  const own = owned ? sourceGroupSystem(user.source_feed_id!) : "";
  await env.DB.prepare("DELETE FROM group_members WHERE user_id = ? AND group_id IN (SELECT id FROM groups WHERE system LIKE 'scim:source:%' AND system != ?)").bind(userId, own).run();
  if (owned) {
    const source = await getScimSource(env, user.source_feed_id!);
    if (source) await env.DB.prepare("INSERT OR IGNORE INTO group_members (group_id, user_id) VALUES (?, ?)").bind(await ensureSourceGroup(env, source), userId).run();
  }
}

// ------------------------------------------------------ one group per source

/** The `system` marker of the built-in group holding one source's accounts. */
export const sourceGroupSystem = (sourceId: number) => `scim:source:${sourceId}`;

/**
 * The built-in group of everyone one source owns, created (and filled) the
 * first time it is needed. An authentication policy attached to it is that
 * source's sign-in policy.
 */
export async function ensureSourceGroup(env: Env, source: Pick<ScimSourceRow, "id" | "name">): Promise<number> {
  const system = sourceGroupSystem(source.id);
  const found = await env.DB.prepare("SELECT id FROM groups WHERE system = ?").bind(system).first<{ id: number }>();
  if (found) return found.id;
  const description = `Everyone provisioned by the SCIM source ${source.name}. Membership follows the source; its sign-in policy is set on the SCIM page.`;
  // The plain name, or one that cannot collide when a group already has it.
  for (const name of [`SCIM source: ${source.name}`, `SCIM source: ${source.name} (${source.id})`]) {
    await env.DB.prepare("INSERT INTO groups (name, description, system, builtin) VALUES (?, ?, ?, 1) ON CONFLICT(name) DO NOTHING").bind(name, description, system).run();
    const row = await env.DB.prepare("SELECT id FROM groups WHERE system = ?").bind(system).first<{ id: number }>();
    if (row) {
      await env.DB.prepare("INSERT OR IGNORE INTO group_members (group_id, user_id) SELECT ?, id FROM users WHERE source_feed_id = ? AND source_detached = 0").bind(row.id, source.id).run();
      return row.id;
    }
  }
  throw new Error(`A group for the source "${source.name}" could not be created.`);
}

/** Each source's sign-in policy: source id -> authentication policy id. */
export async function sourcePolicies(env: Env): Promise<Map<number, number>> {
  const { results } = await env.DB.prepare(
    "SELECT g.system, MIN(pg.policy_id) AS policy_id FROM groups g JOIN auth_policy_groups pg ON pg.group_id = g.id WHERE g.system LIKE 'scim:source:%' GROUP BY g.id"
  ).all<{ system: string; policy_id: number }>();
  return new Map(results.map((r) => [Number(r.system.slice("scim:source:".length)), r.policy_id]));
}

/** Sets (or, with null, clears) the authentication policy that covers one source's accounts. */
export async function setSourcePolicy(env: Env, source: Pick<ScimSourceRow, "id" | "name">, policyId: number | null): Promise<void> {
  const groupId = await ensureSourceGroup(env, source);
  await env.DB.batch([
    env.DB.prepare("DELETE FROM auth_policy_groups WHERE group_id = ?").bind(groupId),
    ...(policyId ? [env.DB.prepare("INSERT OR IGNORE INTO auth_policy_groups (policy_id, group_id) VALUES (?, ?)").bind(policyId, groupId)] : []),
  ]);
}
