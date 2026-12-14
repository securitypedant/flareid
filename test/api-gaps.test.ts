import { env } from "cloudflare:test";
import { beforeEach, describe, expect, it } from "vitest";
import { apiCall, bootstrapInstance, resetDatabase } from "./helpers.js";
import { sha256Hex } from "../src/lib/tokens.js";

beforeEach(() => resetDatabase());

async function withPerson(apiKey: string) {
  await apiCall("/api/v1/directory/import", {
    token: apiKey,
    body: { mode: "merge", groups: [{ name: "Sales" }, { name: "Requestable", description: "Ask for me" }], users: [{ username: "bob", given_name: "Bob", password: "user-password-123", status: "active", groups: ["Sales"] }] },
  });
  const bob = (await env.DB.prepare("SELECT id FROM users WHERE username = 'bob'").first<{ id: number }>())!.id;
  return bob;
}

async function oauthToken(userId: number, scope: string) {
  const token = `tok-${crypto.randomUUID()}`;
  await env.DB.prepare("INSERT INTO access_tokens (token_hash, client_id, user_id, scope, expires_at, amr) VALUES (?, 'some-app', ?, ?, ?, '[\"pwd\"]')")
    .bind(await sha256Hex(token), userId, scope, new Date(Date.now() + 3600_000).toISOString())
    .run();
  return token;
}

describe("DELETE /api/v1/users/{username}/factors/{type}", () => {
  it("removes just that factor and leaves the others", async () => {
    const { apiKey } = await bootstrapInstance();
    const bob = await withPerson(apiKey);
    await apiCall("/api/v1/users/bob/factors/totp", { token: apiKey, method: "POST" });
    await env.DB.prepare("UPDATE users SET email_otp_enabled = 1, sms_otp_enabled = 1 WHERE id = ?").bind(bob).run();
    await env.DB.prepare("INSERT INTO mfa_backup_codes (user_id, code_hash, created_at) VALUES (?, 'h1', ?)").bind(bob, new Date().toISOString()).run();
    const types = async () => (await apiCall("/api/v1/users/bob/factors", { token: apiKey, method: "GET" })).body.factors.map((f: { type: string }) => f.type).sort();
    expect(await types()).toEqual(["backup_codes", "email_otp", "sms_otp", "totp"]);

    expect((await apiCall("/api/v1/users/bob/factors/sms_otp", { token: apiKey, method: "DELETE" })).body.removed).toBe(true);
    expect(await types()).toEqual(["backup_codes", "email_otp", "totp"]);
    expect((await apiCall("/api/v1/users/bob/factors/backup_codes", { token: apiKey, method: "DELETE" })).body.removed).toBe(true);
    expect((await apiCall("/api/v1/users/bob/factors/email_otp", { token: apiKey, method: "DELETE" })).body.removed).toBe(true);
    expect(await types()).toEqual(["totp"]);
    expect((await apiCall("/api/v1/users/bob/factors/sms_otp", { token: apiKey, method: "DELETE" })).body.removed).toBe(false);
    expect((await apiCall("/api/v1/users/bob/factors/passkey", { token: apiKey, method: "DELETE" })).status).toBe(400);
  });
});

describe("PATCH /api/v1/integrations/cloudflare-one", () => {
  it("changes only the fields supplied", async () => {
    const { apiKey } = await bootstrapInstance();
    await apiCall("/api/v1/integrations/cloudflare-one", { token: apiKey, method: "PUT", body: { account_id: "acct-1", api_token: "tok-1", team: "myteam", access_aud: "" } });
    const patched = await apiCall("/api/v1/integrations/cloudflare-one", { token: apiKey, method: "PATCH", body: { access_logout: true } });
    expect(patched.status).toBe(200);
    expect(patched.body.account_id).toBe("acct-1");
    expect(patched.body.team).toBe("myteam");
    expect(patched.body.api_token_set).toBe(true);
    expect(patched.body.access_logout).toBe(true);
    const renamed = await apiCall("/api/v1/integrations/cloudflare-one", { token: apiKey, method: "PATCH", body: { team: "otherteam" } });
    expect(renamed.body.account_id).toBe("acct-1");
    expect(renamed.body.team).toBe("otherteam");
  });
});

describe("POST /api/v1/branding/email-templates/{key}/preview", () => {
  it("renders subject, HTML and text with sample values and unsaved overrides, saving nothing", async () => {
    const { apiKey } = await bootstrapInstance();
    const res = await apiCall("/api/v1/branding/email-templates/email_otp/preview", { token: apiKey, body: { template: { heading: "Your code, {{name}}" }, accent: "#112233" } });
    expect(res.status).toBe(200);
    expect(res.body.subject).toBeTruthy();
    expect(res.body.html).toContain("Your code, Ada Lovelace");
    expect(res.body.html).toContain("#112233");
    expect(res.body.text).toContain("428 913");
    const saved = await apiCall("/api/v1/branding/email-templates/email_otp", { token: apiKey, method: "GET" });
    expect(JSON.stringify(saved.body)).not.toContain("Your code, {{name}}");
  });
});

describe("/api/v1/me with a person's own token", () => {
  it("works with an 'account'-scoped OAuth token, only for that person; refuses API keys and other scopes", async () => {
    const { apiKey } = await bootstrapInstance();
    const bob = await withPerson(apiKey);
    const token = await oauthToken(bob, "openid account");

    const me = await apiCall("/api/v1/me", { token, method: "GET" });
    expect(me.status).toBe(200);
    expect(me.body.upn).toBe("bob@example.com");
    expect((await apiCall("/api/v1/me/groups", { token, method: "GET" })).body.groups).toContain("Sales");
    expect((await apiCall("/api/v1/me/factors", { token, method: "GET" })).status).toBe(200);
    expect((await apiCall("/api/v1/me/sign-ins", { token, method: "GET" })).status).toBe(200);
    expect((await apiCall("/api/v1/me/sessions", { token, method: "GET" })).status).toBe(200);

    // The same token reaches nothing outside /me.
    expect((await apiCall("/api/v1/users", { token, method: "GET" })).status).toBe(403);
    expect((await apiCall("/api/v1/me", { token: apiKey, method: "GET" })).status).toBe(403);
    expect((await apiCall("/api/v1/me", { token: await oauthToken(bob, "openid email"), method: "GET" })).status).toBe(401);
  });

  it("files and withdraws an access request for themselves", async () => {
    const { apiKey } = await bootstrapInstance();
    const bob = await withPerson(apiKey);
    const gid = (await env.DB.prepare("SELECT id FROM groups WHERE name = 'Requestable'").first<{ id: number }>())!.id;
    await apiCall(`/api/v1/groups/${gid}`, { token: apiKey, method: "PATCH", body: { requestable: true } });
    const token = await oauthToken(bob, "account");
    const targets = await apiCall("/api/v1/me/access/targets", { token, method: "GET" });
    expect(targets.body.targets.map((t: { name: string }) => t.name)).toContain("Requestable");
    const filed = await apiCall("/api/v1/me/access/requests", { token, body: { target_type: "group", target_id: gid, reason: "Need it" } });
    expect(filed.status).toBe(201);
    expect(filed.body.request.upn).toBe("bob@example.com");
    const mine = await apiCall("/api/v1/me/access/requests", { token, method: "GET" });
    expect(mine.body.requests).toHaveLength(1);
    const cancelled = await apiCall(`/api/v1/me/access/requests/${filed.body.request.id}/cancel`, { token, method: "POST" });
    expect(cancelled.body.request.status).toBe("cancelled");
  });
});
