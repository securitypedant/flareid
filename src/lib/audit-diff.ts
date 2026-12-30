import type { Env } from "../env.js";

/**
 * "What changed" for the log: an update's entry carries
 * `changes: { field: { from, to } }` so the history reads as more than
 * "updated". Credential material never appears - those columns are left out,
 * and only whether they changed is recorded where that matters.
 */
export type Changes = Record<string, { from: unknown; to: unknown }>;

/** Columns that hold secrets, or that change on every write and say nothing. */
const SKIP = /password|secret|hash|salt|token|totp|private|sealed|^updated_at$|^scim_id$|^id$/i;
const MAX_VALUE = 300;

function tidy(v: unknown): unknown {
  if (typeof v === "string" && v.length > MAX_VALUE) return `${v.slice(0, MAX_VALUE)}... (${v.length} characters)`;
  return v ?? null;
}

function asObject(v: unknown): Record<string, unknown> | null {
  if (typeof v !== "string" || !v.startsWith("{")) return null;
  try {
    const parsed = JSON.parse(v) as unknown;
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

/**
 * The fields that differ between two versions of a row. A column holding a
 * JSON object (custom_attributes, attribute_map) is compared key by key, as
 * `column.key`, so one changed attribute doesn't show as two whole documents.
 */
export function diffRows(before: Record<string, unknown>, after: Record<string, unknown>, skip: string[] = []): Changes {
  const changes: Changes = {};
  for (const key of new Set([...Object.keys(before), ...Object.keys(after)])) {
    if (SKIP.test(key) || skip.includes(key)) continue;
    const a = before[key], b = after[key];
    if ((a ?? null) === (b ?? null)) continue;
    const ao = asObject(a), bo = asObject(b);
    if (ao && bo) {
      for (const k of new Set([...Object.keys(ao), ...Object.keys(bo)])) {
        if (SKIP.test(k)) continue;
        if (JSON.stringify(ao[k] ?? null) !== JSON.stringify(bo[k] ?? null)) changes[`${key}.${k}`] = { from: tidy(ao[k]), to: tidy(bo[k]) };
      }
      continue;
    }
    changes[key] = { from: tidy(a), to: tidy(b) };
  }
  return changes;
}

/** What was added to and removed from a list (addresses, members, groups), under `name`. */
export function diffList(name: string, before: string[], after: string[]): Changes {
  const was = new Set(before), is = new Set(after);
  const added = after.filter((v) => !was.has(v)), removed = before.filter((v) => !is.has(v));
  if (!added.length && !removed.length) return {};
  const cap = (list: string[]) => (list.length > 25 ? [...list.slice(0, 25), `... and ${list.length - 25} more`] : list);
  return { [name]: { from: removed.length ? { removed: cap(removed) } : null, to: added.length ? { added: cap(added) } : null } };
}

type Table = "users" | "groups" | "oauth_clients" | "saml_service_providers";

/**
 * Snapshots a row before an update; the returned function reads it again and
 * gives the differences. For updates written as plain SQL, where there is no
 * "before" object in hand.
 */
export async function trackRow(env: Env, table: Table, id: number, skip: string[] = []): Promise<() => Promise<Changes>> {
  const read = () => env.DB.prepare(`SELECT * FROM ${table} WHERE id = ?`).bind(id).first<Record<string, unknown>>();
  const before = await read();
  return async () => diffRows(before ?? {}, (await read()) ?? {}, skip);
}

/** `details` with `changes` added when there are any. */
export function withChanges(details: Record<string, unknown> | undefined, ...changes: Changes[]): Record<string, unknown> | undefined {
  const merged = Object.assign({}, ...changes) as Changes;
  if (!Object.keys(merged).length) return details;
  return { ...(details ?? {}), changes: merged };
}

/** One change as text for the console: "description: (empty) -> Field staff". */
export function describeChange(field: string, c: { from: unknown; to: unknown }): { field: string; from: string; to: string } {
  const show = (v: unknown) => (v === null || v === undefined || v === "" ? "(empty)" : typeof v === "object" ? JSON.stringify(v) : String(v));
  return { field, from: show(c.from), to: show(c.to) };
}
