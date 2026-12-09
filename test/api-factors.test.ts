import { SELF, env } from "cloudflare:test";
import { beforeEach, describe, expect, it } from "vitest";
import { apiCall, BASE, bootstrapInstance, resetDatabase } from "./helpers.js";

const FORM = { "Content-Type": "application/x-www-form-urlencoded" };
const PASSWORD = "it-admin-password-123";

beforeEach(() => resetDatabase());

/** RFC 6238 TOTP (SHA-1, 6 digits, 30 s) - what the lab's static "authenticator" page computes. */
async function totp(base32: string, at = Date.now()): Promise<string> {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const ch of base32.replace(/=+$/, "")) bits += alphabet.indexOf(ch).toString(2).padStart(5, "0");
  const key = new Uint8Array(Math.floor(bits.length / 8)).map((_, i) => parseInt(bits.slice(i * 8, i * 8 + 8), 2));
  const counter = new Uint8Array(8);
  let t = Math.floor(at / 1000 / 30);
  for (let i = 7; i >= 0; i--) { counter[i] = t & 0xff; t = Math.floor(t / 256); }
  const k = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  const h = new Uint8Array(await crypto.subtle.sign("HMAC", k, counter));
  const o = h[h.length - 1]! & 0x0f;
  const bin = ((h[o]! & 0x7f) << 24) | (h[o + 1]! << 16) | (h[o + 2]! << 8) | h[o + 3]!;
  return String(bin % 1_000_000).padStart(6, "0");
}

async function login(upn: string, password: string) {
  const page = await (await SELF.fetch(`${BASE}/login`)).text();
  const flowId = /name="flow_id" value="([^"]+)"/.exec(page)![1]!;
  return SELF.fetch(`${BASE}/login`, { method: "POST", headers: FORM, redirect: "manual", body: new URLSearchParams({ flow_id: flowId, upn, password }).toString() });
}

async function lab() {
  const { apiKey } = await bootstrapInstance();
  await apiCall("/api/v1/directory/import", {
    token: apiKey,
    body: { mode: "merge", groups: [{ name: "IT Admins" }, { name: "Sales" }], users: [{ username: "itadmin", given_name: "Ita", password: PASSWORD, status: "active", groups: ["IT Admins"] }, { username: "seller", given_name: "Sel", password: PASSWORD, status: "active", groups: ["Sales"] }] },
  });
  return apiKey;
}

describe("authentication policies over the API", () => {
  it("creates and binds a policy, and a re-POST of the same name reconciles instead of failing", async () => {
    const apiKey = await lab();
    const created = await apiCall("/api/v1/security/policies", { token: apiKey, body: { name: "IT Admins need MFA", requirement: "mfa", priority: 10, groups: ["IT Admins"] } });
    expect(created.status).toBe(201);
    expect(created.body.groups).toEqual(["IT Admins"]);
    expect(created.body.group_ids).toHaveLength(1);

    const again = await apiCall("/api/v1/security/policies", { token: apiKey, body: { name: "IT Admins need MFA", groups: ["IT Admins", "Sales"] } });
    expect(again.status).toBe(200);
    expect(again.body.id).toBe(created.body.id);
    expect(again.body.requirement).toBe("mfa");
    expect([...again.body.groups].sort()).toEqual(["IT Admins", "Sales"]);
    const list = await apiCall("/api/v1/security/policies", { token: apiKey, method: "GET" });
    expect(list.body.policies.filter((p: { name: string }) => p.name === "IT Admins need MFA")).toHaveLength(1);
    const bad = await apiCall("/api/v1/security/policies", { token: apiKey, body: { name: "x", groups: ["No Such Group"] } });
    expect(bad.status).toBe(400);
  });
});

describe("POST /api/v1/users/{username}/factors/totp", () => {
  it("seeds a factor that satisfies an mfa policy at sign-in with a real code", async () => {
    const apiKey = await lab();
    await apiCall("/api/v1/security/policies", { token: apiKey, body: { name: "IT Admins need MFA", requirement: "mfa", priority: 10, groups: ["IT Admins"] } });
    const seeded = await apiCall("/api/v1/users/itadmin/factors/totp", { token: apiKey, method: "POST" });
    expect(seeded.status).toBe(201);
    expect(seeded.body.factor_id).toBe("totp");
    expect(seeded.body.secret).toMatch(/^[A-Z2-7]{32}$/);
    const uri = new URL(seeded.body.otpauth_uri);
    expect(uri.searchParams.get("secret")).toBe(seeded.body.secret);
    expect(uri.searchParams.get("algorithm")).toBe("SHA1");
    expect(decodeURIComponent(uri.pathname)).toContain("itadmin@example.com");
    // Stored as a self-enrolled one: sealed, not the plaintext.
    const row = await env.DB.prepare("SELECT totp_secret, mfa_enabled FROM users WHERE username = 'itadmin'").first<{ totp_secret: string; mfa_enabled: number }>();
    expect(row!.mfa_enabled).toBe(1);
    expect(row!.totp_secret).not.toBe(seeded.body.secret);

    const factors = await apiCall("/api/v1/users/itadmin/factors", { token: apiKey, method: "GET" });
    expect(factors.body.factors.map((f: { type: string }) => f.type)).toEqual(["totp"]);
    expect(JSON.stringify(factors.body)).not.toContain(seeded.body.secret);

    // Password alone: the code is asked for (not enrolment).
    const step = await login("itadmin@example.com", PASSWORD);
    const html = await step.text();
    expect(html).toContain('action="/login/mfa"');
    const mfaId = /name="mfa_id" value="([^"]+)"/.exec(html)![1]!;
    const done = await SELF.fetch(`${BASE}/login/mfa`, { method: "POST", headers: FORM, redirect: "manual", body: new URLSearchParams({ mfa_id: mfaId, code: await totp(seeded.body.secret) }).toString() });
    expect(done.status).toBe(302);
    expect(done.headers.get("Location")).not.toMatch(/mfa|login/);
    expect(done.headers.get("Set-Cookie") ?? "").toMatch(/session/i);
  });

  it("rotates on re-POST: the old secret stops working", async () => {
    const apiKey = await lab();
    const first = await apiCall("/api/v1/users/itadmin/factors/totp", { token: apiKey, method: "POST" });
    const second = await apiCall("/api/v1/users/itadmin/factors/totp", { token: apiKey, method: "POST" });
    expect(second.body.rotated).toBe(true);
    expect(second.body.secret).not.toBe(first.body.secret);
    const { matchTotpCounter } = await import("../src/lib/totp.js");
    const { unsealMaybe } = await import("../src/lib/sealed.js");
    const stored = await unsealMaybe(env, (await env.DB.prepare("SELECT totp_secret FROM users WHERE username = 'itadmin'").first<{ totp_secret: string }>())!.totp_secret);
    expect(stored).toBe(second.body.secret);
    expect(await matchTotpCounter(stored!, await totp(first.body.secret))).toBeNull();
  });

  it("removes it, refuses a key without admin, and refuses while the factor is switched off", async () => {
    const apiKey = await lab();
    await apiCall("/api/v1/users/itadmin/factors/totp", { token: apiKey, method: "POST" });
    const del = await apiCall("/api/v1/users/itadmin/factors/totp", { token: apiKey, method: "DELETE" });
    expect(del.body.removed).toBe(true);
    expect((await apiCall("/api/v1/users/itadmin/factors", { token: apiKey, method: "GET" })).body.factors).toEqual([]);

    const reader = await apiCall("/api/v1/api-keys", { token: apiKey, body: { name: "reader", scopes: ["users:read", "users:write"] } });
    expect((await apiCall("/api/v1/users/itadmin/factors/totp", { token: reader.body.token, method: "POST" })).status).toBe(403);
    expect((await apiCall("/api/v1/users/itadmin/factors", { token: reader.body.token, method: "GET" })).status).toBe(200);
    expect((await apiCall("/api/v1/security/policies", { token: reader.body.token, body: { name: "sneaky", requirement: "password" } })).status).toBe(403);

    expect((await apiCall("/api/v1/security/factors/totp", { token: apiKey, method: "PUT", body: { enabled: false } })).status).toBe(200);
    expect((await apiCall("/api/v1/users/itadmin/factors/totp", { token: apiKey, method: "POST" })).status).toBe(400);
  });
});
