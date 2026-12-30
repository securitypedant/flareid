import type { Env } from "../env.js";
import type { AuditLogRow } from "./types.js";

/**
 * Every log entry about one person, newest first: entries that name them as
 * the target (by any sign-in name, or by id on the user.* actions that record
 * the id) and entries they caused as the actor. The user page's Logs tab.
 */
export async function userEvents(env: Env, user: { id: number; upn: string; username: string }, opts: { q?: string; limit: number; offset: number }): Promise<{ rows: AuditLogRow[]; total: number }> {
  const [{ results: emails }, { results: phones }] = await Promise.all([
    env.DB.prepare("SELECT email AS v FROM user_emails WHERE user_id = ?").bind(user.id).all<{ v: string }>(),
    env.DB.prepare("SELECT phone AS v FROM user_phones WHERE user_id = ?").bind(user.id).all<{ v: string }>(),
  ]);
  const names = JSON.stringify([...new Set([user.upn, user.username, ...emails.map((e) => e.v), ...phones.map((p) => p.v)].filter(Boolean))]);
  return searchEvents(
    env,
    `SELECT * FROM audit_log WHERE target IN (SELECT value FROM json_each(?))
     UNION SELECT * FROM audit_log WHERE target = ? AND action LIKE 'user.%'
     UNION SELECT * FROM audit_log WHERE actor_user_id = ?`,
    [names, String(user.id), user.id],
    opts
  );
}

/**
 * Every log entry about one group: entries that name it as the target (by
 * name, or by id on the group.* actions that record the id). The group page's
 * Log tab.
 */
export async function groupEvents(env: Env, group: { id: number; name: string }, opts: { q?: string; limit: number; offset: number }): Promise<{ rows: AuditLogRow[]; total: number }> {
  return searchEvents(
    env,
    `SELECT * FROM audit_log WHERE target = ? AND (action LIKE 'group.%' OR action LIKE 'access.%' OR action LIKE 'cfone.%' OR action LIKE 'scim.%')
     UNION SELECT * FROM audit_log WHERE target = ? AND action LIKE 'group.%'
     UNION SELECT * FROM audit_log WHERE action LIKE 'group.%' AND json_valid(details) AND (json_extract(details, '$.group') = ? OR json_extract(details, '$.group_id') = ?)`,
    [group.name, String(group.id), group.name, group.id],
    opts
  );
}

/** One page of a set of log entries, newest first, optionally narrowed by a search over action, actor, target, IP and details. */
async function searchEvents(env: Env, source: string, binds: (string | number)[], opts: { q?: string; limit: number; offset: number }): Promise<{ rows: AuditLogRow[]; total: number }> {
  const q = (opts.q ?? "").trim().toLowerCase();
  const like = `%${q.replace(/[%_\\]/g, (m) => `\\${m}`)}%`;
  const where = q ? `WHERE lower(action) LIKE ? ESCAPE '\\' OR lower(coalesce(actor_upn, 'system')) LIKE ? ESCAPE '\\' OR lower(coalesce(target, '')) LIKE ? ESCAPE '\\' OR coalesce(ip, '') LIKE ? ESCAPE '\\' OR lower(coalesce(details, '')) LIKE ? ESCAPE '\\'` : "";
  const filter = q ? [like, like, like, like, like] : [];
  const [page, count] = await Promise.all([
    env.DB.prepare(`SELECT * FROM (${source}) ${where} ORDER BY id DESC LIMIT ? OFFSET ?`).bind(...binds, ...filter, opts.limit, opts.offset).all<AuditLogRow>(),
    env.DB.prepare(`SELECT COUNT(*) AS n FROM (${source}) ${where}`).bind(...binds, ...filter).first<{ n: number }>(),
  ]);
  return { rows: page.results, total: count?.n ?? 0 };
}

/** The log actions written when an upstream system provisions in over /scim/v2, or when an inbound source is managed. Every other scim.* action is FlareID pushing out as a client. */
export const SCIM_SERVER_ACTIONS = [
  "scim.user_created",
  "scim.user_replaced",
  "scim.user_patched",
  "scim.user_deleted",
  "scim.user_correlated",
  "scim.group_created",
  "scim.group_replaced",
  "scim.group_patched",
  "scim.group_deleted",
  "scim.source_added",
  "scim.source_token_replaced",
  "scim.source_removed",
  "scim.source_policy_changed",
  "scim.provisioned_policy_changed",
];

export const isScimServerAction = (action: string) => SCIM_SERVER_ACTIONS.includes(action);

/**
 * SCIM activity in both directions, newest first: what sources wrote in
 * (server) and what FlareID pushed out (client). Narrowed by direction, by
 * one inbound source, and by a search. The SCIM page's Log tab.
 *
 * A source's entries are those tagged with its id, those written by its
 * token (entries from before tagging carry only the token's name), and the
 * entries about managing the source itself.
 */
export async function scimEvents(
  env: Env,
  opts: { q?: string; direction?: "client" | "server" | ""; source?: { id: number; name: string; keyName: string | null } | null; limit: number; offset: number }
): Promise<{ rows: AuditLogRow[]; total: number }> {
  const serverList = SCIM_SERVER_ACTIONS.map((a) => `'${a}'`).join(", ");
  const conds = ["action LIKE 'scim.%'"];
  const binds: (string | number)[] = [];
  const direction = opts.source ? "server" : opts.direction;
  if (direction === "server") conds.push(`action IN (${serverList})`);
  if (direction === "client") conds.push(`action NOT IN (${serverList})`);
  if (opts.source) {
    conds.push(
      `((json_valid(details) AND json_extract(details, '$.source_id') = ?) OR actor_upn IN (?, ?) OR (action LIKE 'scim.source_%' AND target = ?))`
    );
    binds.push(opts.source.id, `api-key:${opts.source.keyName ?? ""}`, `api-key:SCIM source: ${opts.source.name}`, opts.source.name);
  }
  return searchEvents(env, `SELECT * FROM audit_log WHERE ${conds.join(" AND ")}`, binds, opts);
}
