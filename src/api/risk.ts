import { z } from "@hono/zod-openapi";
import { apiCtx, ServiceError } from "../services/context.js";
import { assertMayTouchUser } from "../services/guards.js";
import { auditActor } from "../lib/api-auth.js";
import { logAudit } from "../lib/audit.js";
import { resolveLoginIdentifier } from "../lib/identifier.js";
import {
  clearRisk,
  getRiskSettings,
  isRiskLevel,
  normalizeRiskSettings,
  previewRiskSettings,
  removeManualRisk,
  riskSourceStatus,
  saveRiskSettings,
  setManualRisk,
  SIGNALS,
  simulateScenario,
  superAdminsLockedOut,
  sweepRisk,
  userRiskHistory,
  userRiskView,
  usersAtRisk,
  type ScenarioStep,
} from "../lib/risk.js";
import { defineRoute, notFound, param, readJson, type ApiContext } from "./openapi.js";

/**
 * The user risk engine (lib/risk.ts): its settings, a preview and a scenario
 * tester for tuning them, who is at risk, and each person's risk - read,
 * history, set by hand (a floor or a pin) and clear.
 */

const Level = z.enum(["none", "low", "medium", "high"]);
const Settings = z.record(z.string(), z.unknown()).openapi("RiskSettings", { description: "The engine's settings document: halfLifeHours, thresholds {low, medium, high}, holdHigh, retentionDays, hostingAsns, cfMap, signals {key: {enabled, points, sticky, floor, ...parameters}}, levels {low|medium|high: {signIn, revokeSessions, requestAccess, console, personalTokens}}. Omitted fields keep their current value." });
const Reason = z.object({ signal: z.string(), label: z.string(), points: z.number(), sticky: z.boolean(), floor: Level, detail: z.string(), at: z.string() });
const Manual = z.object({ mode: z.enum(["floor", "pin"]), level: Level, reason: z.string(), set_by: z.string(), set_at: z.string(), expires_at: z.string().nullable() });
const UserRisk = z
  .object({ level: Level, score: z.number(), held: z.boolean().openapi({ description: "High is being held: points fading away will not lower it until it is cleared or the cause is fixed." }), grace_until: z.string().nullable(), updated_at: z.string().nullable(), reasons: z.array(Reason), manual: Manual.nullable() })
  .openapi("UserRisk");

async function riskUser(c: ApiContext) {
  return (await resolveLoginIdentifier(c.env, param(c, "username"), { deliveryOnly: true })).user;
}

/** Nobody sets or clears their own risk - an attacker on an admin account must not wipe its own history. */
function assertNotSelf(c: ApiContext, userId: number) {
  const actor = c.get("apiActor");
  if (actor && "userId" in actor && actor.userId === userId) throw new ServiceError(403, "You can't change your own risk - another administrator has to.");
}

defineRoute(
  { method: "get", path: "/api/v1/security/risk", tag: "Risk", permission: "security:read", summary: "Read the risk engine's settings", description: "The settings document, plus the catalogue of signals (what each measures, its source and its parameters).", response: z.object({ settings: Settings, signals: z.array(z.object({ key: z.string(), label: z.string(), description: z.string(), source: z.string(), params: z.array(z.object({ key: z.string(), label: z.string(), min: z.number(), max: z.number() })) })), sources: z.record(z.string(), z.object({ at: z.string(), ok: z.boolean(), message: z.string() }).nullable()).describe("The last read of each Cloudflare source (IP reputation, Access denials, Gateway blocks), or null before the first.") }) },
  async (c) => c.json({ settings: (await getRiskSettings(c.env)) as unknown as Record<string, unknown>, signals: SIGNALS.map((s) => ({ key: s.key, label: s.label, description: s.description, source: s.source, params: s.params })), sources: await riskSourceStatus(c.env) })
);

defineRoute(
  {
    method: "put",
    path: "/api/v1/security/risk",
    tag: "Risk",
    permission: "security:write",
    summary: "Change the risk engine's settings",
    description:
      "Merged over the current settings, then everyone with live risk is recalculated. Refused with 409 when the new settings would shut every Super Admin out of the console (their current level blocks sign-in or the console) unless `confirm_lockout` is true - recovery would then need the break-glass reset.",
    body: z.object({ settings: Settings, confirm_lockout: z.boolean().optional() }),
    errors: [409],
    response: z.object({ ok: z.literal(true), settings: Settings }),
  },
  async (c) => {
    const body = await readJson<{ settings?: Record<string, unknown>; confirm_lockout?: boolean }>(c);
    const current = await getRiskSettings(c.env);
    const next = normalizeRiskSettings({ ...current, ...(body.settings ?? {}) });
    const lock = await superAdminsLockedOut(c.env, next);
    if (lock.total > 0 && lock.locked.length === lock.total && body.confirm_lockout !== true) {
      return c.json({ error: "lockout", message: `These settings would shut every Super Admin out (${lock.locked.join(", ")}). Send confirm_lockout: true to save anyway - recovery is then the break-glass reset.`, locked: lock.locked }, 409);
    }
    const saved = await saveRiskSettings(c.env, next);
    await logAudit(c.env, auditActor(c.get("apiActor")), "security.risk_settings_changed", "risk-engine", { thresholds: saved.thresholds, half_life_hours: saved.halfLifeHours }, c.req.raw);
    c.executionCtx.waitUntil(sweepRisk(c.env).catch(() => undefined));
    return c.json({ ok: true as const, settings: saved as unknown as Record<string, unknown> });
  }
);

defineRoute(
  { method: "post", path: "/api/v1/security/risk/preview", tag: "Risk", permission: "security:read", summary: "Preview risk settings", description: "How many people each level would hold under these settings (merged over the current ones), against how many it holds now, and who would move. Nothing is saved.", body: z.object({ settings: Settings }), response: z.object({ counts: z.record(z.string(), z.number()), current: z.record(z.string(), z.number()), changes: z.array(z.object({ upn: z.string(), from: Level, to: Level })) }) },
  async (c) => {
    const body = await readJson<{ settings?: Record<string, unknown> }>(c);
    return c.json(await previewRiskSettings(c.env, { ...(await getRiskSettings(c.env)), ...(body.settings ?? {}) }));
  }
);

defineRoute(
  {
    method: "post",
    path: "/api/v1/security/risk/simulate",
    tag: "Risk",
    permission: "security:read",
    summary: "Test a pattern against the risk settings",
    description: "The scenario tester: a list of signals (each `hoursAgo` before now) scored under the current settings, or `settings` merged over them. Returns the score, level and reasons now, and how they fade over the next 48 hours.",
    body: z.object({ settings: Settings.optional(), steps: z.array(z.object({ signal: z.string(), hours_ago: z.number().min(0).max(24 * 90).optional() })) }),
    response: z.object({ now: z.object({ score: z.number(), level: Level, reasons: z.array(Reason) }), timeline: z.array(z.object({ hours: z.number(), score: z.number(), level: Level })) }),
  },
  async (c) => {
    const body = await readJson<{ settings?: Record<string, unknown>; steps?: { signal: string; hours_ago?: number }[] }>(c);
    const steps: ScenarioStep[] = (body.steps ?? []).map((st) => ({ signal: st.signal as ScenarioStep["signal"], hoursAgo: Number(st.hours_ago ?? 0) }));
    const r = simulateScenario({ ...(await getRiskSettings(c.env)), ...(body.settings ?? {}) }, steps);
    return c.json({ now: { score: r.now.score, level: r.now.level, reasons: r.now.reasons }, timeline: r.timeline });
  }
);

defineRoute(
  { method: "get", path: "/api/v1/security/risk/users", tag: "Risk", permission: "users:read", summary: "List people at risk", description: "Everyone the engine rates Low or above, highest first, with their top reasons and any manual setting (`floor:high`, `pin:low`...).", response: z.object({ users: z.array(z.object({ user_id: z.number(), upn: z.string(), display_name: z.string().nullable(), level: Level, score: z.number(), reasons: z.array(Reason), updated_at: z.string().nullable(), manual: z.string().nullable() })) }) },
  async (c) => c.json({ users: await usersAtRisk(c.env) })
);

defineRoute(
  { method: "get", path: "/api/v1/users/{username}/risk", tag: "Risk", permission: "users:read", summary: "Read a person's risk", description: "Their level and score, the reasons behind it, whether High is being held, any manual setting and any break-glass grace period.", errors: [404], response: UserRisk },
  async (c) => {
    const user = await riskUser(c);
    if (!user) return notFound(c, `No user "${param(c, "username").toLowerCase()}".`);
    return c.json((await userRiskView(c.env, user.id))!);
  }
);

defineRoute(
  { method: "get", path: "/api/v1/users/{username}/risk/history", tag: "Risk", permission: "users:read", summary: "A person's risk history", description: "Newest first: every signal that fired (points, sticky, floor, when and by what it was resolved) and every change of level (what caused it and who).", errors: [404], response: z.object({ history: z.array(z.record(z.string(), z.unknown())) }) },
  async (c) => {
    const user = await riskUser(c);
    if (!user) return notFound(c, `No user "${param(c, "username").toLowerCase()}".`);
    return c.json({ history: (await userRiskHistory(c.env, user.id, 200)) as unknown as Record<string, unknown>[] });
  }
);

defineRoute(
  {
    method: "put",
    path: "/api/v1/users/{username}/risk",
    tag: "Risk",
    permission: "security:write",
    summary: "Set a person's risk by hand",
    description: "`floor`: at least this level, signals can still raise it. `pin`: exactly this level, the engine's result ignored (a known test account, or holding someone at High during an investigation). Optional `expires_at`. Not on your own account. Audited, and kept in the person's risk history.",
    body: z.object({ mode: z.enum(["floor", "pin"]), level: Level, reason: z.string().min(1), expires_at: z.string().nullable().optional() }),
    errors: [403, 404],
    response: UserRisk,
  },
  async (c) => {
    const user = await riskUser(c);
    if (!user) return notFound(c, `No user "${param(c, "username").toLowerCase()}".`);
    assertNotSelf(c, user.id);
    await assertMayTouchUser(apiCtx(c), user.id);
    const body = await readJson<{ mode: "floor" | "pin"; level: string; reason: string; expires_at?: string | null }>(c);
    if (!isRiskLevel(body.level)) throw new ServiceError(400, "level must be none, low, medium or high.");
    const expires = body.expires_at ? new Date(body.expires_at) : null;
    if (expires && (Number.isNaN(expires.getTime()) || expires.getTime() <= Date.now())) throw new ServiceError(400, "expires_at must be a future date-time.");
    await setManualRisk(c.env, user.id, { mode: body.mode === "pin" ? "pin" : "floor", level: body.level, reason: String(body.reason).trim(), expiresAt: expires?.toISOString() ?? null }, auditActor(c.get("apiActor")).upn, { request: c.req.raw, defer: (p) => c.executionCtx.waitUntil(p) });
    return c.json((await userRiskView(c.env, user.id))!);
  }
);

defineRoute(
  { method: "delete", path: "/api/v1/users/{username}/risk", tag: "Risk", permission: "security:write", summary: "Remove a manual risk setting", description: "Removes the floor or pin; the signals and any held High stay. Not on your own account.", errors: [403, 404], response: UserRisk },
  async (c) => {
    const user = await riskUser(c);
    if (!user) return notFound(c, `No user "${param(c, "username").toLowerCase()}".`);
    assertNotSelf(c, user.id);
    await assertMayTouchUser(apiCtx(c), user.id);
    await removeManualRisk(c.env, user.id, auditActor(c.get("apiActor")).upn, { request: c.req.raw, defer: (p) => c.executionCtx.waitUntil(p) });
    return c.json((await userRiskView(c.env, user.id))!);
  }
);

defineRoute(
  { method: "post", path: "/api/v1/users/{username}/risk/clear", tag: "Risk", permission: "security:write", summary: "Clear a person's risk", description: "After a review: resolves every live signal, removes any manual setting and releases a held High. Not on your own account. Audited with the reason.", body: z.object({ reason: z.string().min(1) }), errors: [403, 404], response: UserRisk },
  async (c) => {
    const user = await riskUser(c);
    if (!user) return notFound(c, `No user "${param(c, "username").toLowerCase()}".`);
    assertNotSelf(c, user.id);
    await assertMayTouchUser(apiCtx(c), user.id);
    const body = await readJson<{ reason: string }>(c);
    await clearRisk(c.env, user.id, auditActor(c.get("apiActor")).upn, String(body.reason ?? "").trim(), { request: c.req.raw, defer: (p) => c.executionCtx.waitUntil(p) });
    return c.json((await userRiskView(c.env, user.id))!);
  }
);
