import { beforeEach, describe, expect, it } from "vitest";
import { SELF, env } from "cloudflare:test";
import { apiCall, BASE, BOOTSTRAP, bootstrapInstance, resetDatabase } from "./helpers.js";
import { createSession } from "../src/lib/sessions.js";
import { cfOneClearCaches } from "../src/lib/cfone.js";
import { addSignal, assess, assessSignIn, DEFAULT_RISK_SETTINGS, normalizeRiskSettings, recordSignal, riskClearCaches, simulateScenario } from "../src/lib/risk.js";

beforeEach(async () => {
  await resetDatabase();
  cfOneClearCaches();
  riskClearCaches();
});

const FORM = { "Content-Type": "application/x-www-form-urlencoded", Origin: BASE };
const H = 3_600_000;

async function seed(apiKey: string, username: string): Promise<number> {
  await apiCall("/api/v1/users", { token: apiKey, body: { username, given_name: username, password: "user-password-123", status: "active" } });
  return (await env.DB.prepare("SELECT id FROM users WHERE username = ?").bind(username).first<{ id: number }>())!.id;
}
const levelOf = async (id: number) => (await env.DB.prepare("SELECT risk_level FROM users WHERE id = ?").bind(id).first<{ risk_level: string }>())!.risk_level;
async function flowId(): Promise<string> {
  return /name="flow_id" value="([^"]+)"/.exec(await (await SELF.fetch(`${BASE}/login`)).text())![1]!;
}
async function login(upn: string, password = "user-password-123") {
  return SELF.fetch(`${BASE}/login`, { method: "POST", headers: { ...FORM, "CF-Connecting-IP": "198.51.100.7" }, body: new URLSearchParams({ flow_id: await flowId(), upn, password }).toString(), redirect: "manual" });
}

describe("scoring", () => {
  const s = DEFAULT_RISK_SETTINGS;
  const ev = (signal: string, points: number, hoursAgo: number, extra: Partial<{ sticky: number; floor: string }> = {}) => ({ signal, points, sticky: 0, floor: "none", detail: "", at: new Date(Date.now() - hoursAgo * H).toISOString(), resolved_at: null, ...extra });

  it("decays points with the half-life, keeps sticky points, and maps the score to a level", () => {
    expect(assess([ev("new_country", 10, 0)], s, Date.now(), null, false).level).toBe("low");
    expect(assess([ev("failed_password", 40, 24)], s, Date.now(), null, false).score).toBeCloseTo(20, 0);
    expect(assess([ev("failed_mfa", 35, 240, { sticky: 1 }), ev("success_after_failures", 25, 240, { sticky: 1 })], s, Date.now(), null, false).level).toBe("medium");
    expect(assess([ev("impossible_travel", 40, 0), ev("failed_mfa", 35, 0, { sticky: 1 })], s, Date.now(), null, false).level).toBe("high");
    expect(assess([ev("new_device", 5, 24 * 30)], s, Date.now(), null, false).level).toBe("none");
  });

  it("applies floors, the High hold, and manual floors and pins", () => {
    expect(assess([ev("account_report", 30, 0, { sticky: 1, floor: "high" })], s, Date.now(), null, false).level).toBe("high");
    expect(assess([], s, Date.now(), null, true).level).toBe("high");
    expect(assess([], normalizeRiskSettings({ ...s, holdHigh: false }), Date.now(), null, true).level).toBe("none");
    const manual = (mode: "floor" | "pin", level: "low" | "high") => ({ mode, level, reason: "", set_by: "", set_at: "", expires_at: null });
    expect(assess([ev("new_country", 10, 0)], s, Date.now(), manual("floor", "high"), false).level).toBe("high");
    expect(assess([ev("impossible_travel", 80, 0)], s, Date.now(), manual("pin", "low"), false).level).toBe("low");
  });

  it("the scenario tester shows decay, and High held once reached", () => {
    const r = simulateScenario(DEFAULT_RISK_SETTINGS, [{ signal: "impossible_travel", hoursAgo: 0 }, { signal: "anonymizer", hoursAgo: 0 }]);
    expect(r.now.level).toBe("high");
    expect(r.timeline.at(-1)!.level).toBe("high");
    const r2 = simulateScenario({ ...DEFAULT_RISK_SETTINGS, holdHigh: false }, [{ signal: "impossible_travel", hoursAgo: 0 }, { signal: "anonymizer", hoursAgo: 0 }]);
    expect(r2.timeline.at(-1)!.level).not.toBe("high");
  });
});

describe("signals from sign-in", () => {
  it("a new country and impossible travel come from the request's location", async () => {
    const { apiKey } = await bootstrapInstance();
    const id = await seed(apiKey, "ada");
    const at = (cf: Record<string, unknown>, ua = "UA-1") => new Request(BASE, { headers: { "User-Agent": ua, "CF-Connecting-IP": `203.0.113.${Math.floor(Math.random() * 200)}` }, cf } as RequestInit);
    await assessSignIn(env, id, at({ country: "GB", latitude: "51.5", longitude: "-0.12", asn: 2856 }));
    expect(await levelOf(id)).toBe("none");
    const a = await assessSignIn(env, id, at({ country: "SG", latitude: "1.35", longitude: "103.8", asn: 16509, asOrganization: "AMAZON-02" }, "UA-2"));
    const signals = a!.reasons.map((r) => r.signal).sort();
    expect(signals).toEqual(["hosting_network", "impossible_travel", "new_country", "new_device"]);
    expect(await levelOf(id)).toBe("high");
    const group = await env.DB.prepare("SELECT g.name FROM groups g JOIN group_members gm ON gm.group_id = g.id WHERE gm.user_id = ? AND g.system LIKE 'risk:%'").bind(id).first<{ name: string }>();
    expect(group?.name).toBe("User Risk: High");
  });

  it("failed passwords raise risk; High blocks sign-in; a password reset resolves it", async () => {
    const { apiKey } = await bootstrapInstance({ domain: "horizon.test" });
    const id = await seed(apiKey, "ada");
    for (let i = 0; i < 5; i++) await login("ada@horizon.test", "wrong-password");
    expect(await levelOf(id)).toBe("low");
    await addSignal(env, id, "failed_mfa", { detail: "test" });
    await recordSignal(env, id, "breached_password", { detail: "test" });
    expect(await levelOf(id)).toBe("high");

    await env.DB.prepare("DELETE FROM rate_limits").run();
    const blocked = await login("ada@horizon.test");
    expect(blocked.headers.get("Location")).toBeNull();
    expect(await env.DB.prepare("SELECT 1 FROM audit_log WHERE action = 'login.denied_user_risk'").first()).toBeTruthy();

    // An administrator's password reset fixes the credential signals and releases the hold.
    const reset = await apiCall("/api/v1/users/ada/reset-password", { token: apiKey, body: { password: "a-brand-new-password-9" } });
    expect([200, 201]).toContain(reset.status);
    expect(await levelOf(id)).not.toBe("high");
  });
});

describe("manual risk, history and the API", () => {
  it("sets, pins, clears and records history; nobody changes their own", async () => {
    const { apiKey } = await bootstrapInstance({ domain: "horizon.test" });
    const id = await seed(apiKey, "ada");
    const set = await apiCall("/api/v1/users/ada/risk", { token: apiKey, method: "PUT", body: { mode: "floor", level: "medium", reason: "Investigating" } });
    expect(set.status).toBe(200);
    expect(set.body).toMatchObject({ level: "medium", manual: { mode: "floor", level: "medium" } });
    const pin = await apiCall("/api/v1/users/ada/risk", { token: apiKey, method: "PUT", body: { mode: "pin", level: "low", reason: "Test account" } });
    expect(pin.body.level).toBe("low");
    const cleared = await apiCall("/api/v1/users/ada/risk/clear", { token: apiKey, body: { reason: "Reviewed" } });
    expect(cleared.body).toMatchObject({ level: "none", manual: null });
    const history = await apiCall("/api/v1/users/ada/risk/history", { token: apiKey, method: "GET" });
    expect(history.body.history.filter((h: { kind: string }) => h.kind === "level").map((h: { to: string }) => h.to)).toEqual(["none", "low", "medium"]);
    expect(await env.DB.prepare("SELECT COUNT(*) AS n FROM audit_log WHERE action IN ('user.risk_set', 'user.risk_cleared', 'user.risk_changed')").first<{ n: number }>()).toMatchObject({ n: 6 });

    // The console refuses an admin changing their own risk.
    const adminId = (await env.DB.prepare("SELECT id FROM users WHERE username = 'admin'").first<{ id: number }>())!.id;
    const cookie = (await createSession(env, adminId, ["pwd", "mfa"], new Request(BASE))).setCookie.split(";")[0]!;
    const self = await SELF.fetch(`${BASE}/admin/users/${adminId}/risk`, { method: "POST", headers: { ...FORM, Cookie: cookie }, body: "mode=floor&level=high&reason=x", redirect: "manual" });
    expect(self.status).toBe(403);
    expect(id).toBeGreaterThan(0);
  });

  it("refuses settings that would shut every Super Admin out unless confirmed", async () => {
    const { apiKey } = await bootstrapInstance();
    const adminId = (await env.DB.prepare("SELECT id FROM users WHERE username = 'admin'").first<{ id: number }>())!.id;
    await env.DB.prepare("UPDATE users SET risk_level = 'medium' WHERE id = ?").bind(adminId).run();
    const block = { levels: { medium: { signIn: "allow", console: "block", revokeSessions: false, requestAccess: true, personalTokens: true } } };
    expect((await apiCall("/api/v1/security/risk", { token: apiKey, method: "PUT", body: { settings: block } })).status).toBe(409);
    expect((await apiCall("/api/v1/security/risk", { token: apiKey, method: "PUT", body: { settings: block, confirm_lockout: true } })).status).toBe(200);
  });

  it("break-glass clears the admin's risk and gives a grace period", async () => {
    await bootstrapInstance();
    const adminId = (await env.DB.prepare("SELECT id FROM users WHERE username = 'admin'").first<{ id: number }>())!.id;
    await recordSignal(env, adminId, "account_report", { detail: "test" });
    expect(await levelOf(adminId)).toBe("high");
    const r = await apiCall("/api/v1/recovery/admin-reset", { token: BOOTSTRAP, body: { username: "admin" } });
    expect(r.status).toBe(200);
    expect(await levelOf(adminId)).toBe("none");
    const grace = await env.DB.prepare("SELECT risk_grace_until FROM users WHERE id = ?").bind(adminId).first<{ risk_grace_until: string }>();
    expect(Date.parse(grace!.risk_grace_until)).toBeGreaterThan(Date.now());
  });

  it("the console page renders, previews and tests a scenario", async () => {
    await bootstrapInstance();
    const adminId = (await env.DB.prepare("SELECT id FROM users WHERE username = 'admin'").first<{ id: number }>())!.id;
    const cookie = (await createSession(env, adminId, ["pwd", "mfa"], new Request(BASE))).setCookie.split(";")[0]!;
    const page = await (await SELF.fetch(`${BASE}/admin/security/risk`, { headers: { Cookie: cookie } })).text();
    expect(page).toContain("People at risk");
    expect(page).toContain("Scenario tester");
    const form = new URLSearchParams({ th_low: "1", th_medium: "40", th_high: "70", half_life: "24", retention: "90", hold_high: "1", sc_signal_0: "impossible_travel", sc_hours_0: "0", sc_signal_1: "failed_mfa", sc_hours_1: "0" });
    for (const k of ["impossible_travel", "failed_mfa"]) form.set(`sig_${k}_enabled`, "1");
    form.set("sig_impossible_travel_points", "40");
    form.set("sig_failed_mfa_points", "35");
    form.set("sig_failed_mfa_sticky", "1");
    const sim = await (await SELF.fetch(`${BASE}/admin/security/risk/simulate`, { method: "POST", headers: { ...FORM, Cookie: cookie }, body: form.toString() })).text();
    expect(sim).toContain("High risk");
  });

  it("access requests pause at Medium (the default levels policy)", async () => {
    const { apiKey } = await bootstrapInstance();
    const id = await seed(apiKey, "ada");
    const g = await apiCall("/api/v1/groups", { token: apiKey, body: { name: "Finance", requestable: true } });
    const { requestAccess } = await import("../src/lib/access.js");
    const ctx = { env, actor: { id, upn: "ada" }, privileged: false, selfId: id };
    await apiCall("/api/v1/users/ada/risk", { token: apiKey, method: "PUT", body: { mode: "floor", level: "medium", reason: "test" } });
    await expect(requestAccess(ctx, { type: "group", id: g.body.id }, "need it")).rejects.toThrow(/paused/);
    await apiCall("/api/v1/users/ada/risk", { token: apiKey, method: "DELETE" });
    await expect(requestAccess(ctx, { type: "group", id: g.body.id }, "need it")).resolves.toBeTruthy();
  });
});
