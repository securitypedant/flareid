import { env } from "cloudflare:test";
import { beforeEach, describe, expect, it } from "vitest";
import { SELF } from "cloudflare:test";
import { apiCall, BASE, bootstrapInstance, resetDatabase } from "./helpers.js";
import { createSession } from "../src/lib/sessions.js";
import { myAccessHistory } from "../src/lib/access.js";
import { addSignal, applyRisk, clearRisk, explainRiskMoves, setManualRisk } from "../src/lib/risk.js";

beforeEach(() => resetDatabase());

async function seed() {
  const { apiKey } = await bootstrapInstance();
  const u = await apiCall("/api/v1/users", { token: apiKey, body: { given_name: "Ada", username: "ada", domain: "example.com", password: "user-password-123", status: "active" } });
  expect(u.status).toBe(201);
  const user = (await env.DB.prepare("SELECT id FROM users WHERE upn = 'ada@example.com'").first<{ id: number }>())!;
  const g = await apiCall("/api/v1/groups", { token: apiKey, body: { name: "Engineering" } });
  expect(g.status).toBe(201);
  const group = (await env.DB.prepare("SELECT id FROM groups WHERE name = 'Engineering'").first<{ id: number }>())!;
  return { apiKey, userId: user.id, groupId: group.id };
}

describe("access history", () => {
  it("records group adds and removes through the API", async () => {
    const { apiKey, userId, groupId } = await seed();
    const add = await apiCall(`/api/v1/groups/${groupId}/members`, { token: apiKey, body: { usernames: ["ada"] } });
    expect(add.body).toMatchObject({ ok: true, added: 1 });
    expect((await apiCall(`/api/v1/groups/${groupId}/members/ada`, { token: apiKey, method: "DELETE" })).status).toBeLessThan(300);
    const events = await myAccessHistory(env, userId);
    expect(events.map((e) => [e.target_name, e.action])).toEqual([
      ["Engineering", "removed"],
      ["Engineering", "added"],
    ]);
  });

  it("a replace-all rewrite logs nothing for members who stayed", async () => {
    const { userId, groupId } = await seed();
    await env.DB.prepare("INSERT INTO group_members (group_id, user_id) VALUES (?, ?)").bind(groupId, userId).run();
    await env.DB.batch([
      env.DB.prepare("DELETE FROM group_members WHERE group_id = ?").bind(groupId),
      env.DB.prepare("INSERT INTO group_members (group_id, user_id) VALUES (?, ?)").bind(groupId, userId),
    ]);
    expect((await myAccessHistory(env, userId)).map((e) => e.action)).toEqual(["added"]);
  });

  it("records direct app assignment changes, including app deletion", async () => {
    const { userId } = await seed();
    await env.DB.prepare(
      "INSERT INTO oauth_clients (client_id, client_secret_hash, name, redirect_uris, created_at, assigned_users) VALUES ('c1', 'x', 'Wiki', '[]', '', '[]')"
    ).run();
    await env.DB.prepare("UPDATE oauth_clients SET assigned_users = ? WHERE client_id = 'c1'").bind(JSON.stringify([userId])).run();
    await env.DB.prepare("UPDATE oauth_clients SET name = 'Wiki 2' WHERE client_id = 'c1'").run();
    await env.DB.prepare("DELETE FROM oauth_clients WHERE client_id = 'c1'").run();
    expect((await myAccessHistory(env, userId)).map((e) => [e.target_type, e.target_name, e.action])).toEqual([
      ["oidc_app", "Wiki 2", "removed"],
      ["oidc_app", "Wiki", "added"],
    ]);
  });

  it("deleting the user leaves no history behind and does not fail", async () => {
    const { userId, groupId } = await seed();
    await env.DB.prepare("INSERT INTO group_members (group_id, user_id) VALUES (?, ?)").bind(groupId, userId).run();
    await env.DB.prepare("DELETE FROM users WHERE id = ?").bind(userId).run();
    expect((await env.DB.prepare("SELECT COUNT(*) AS n FROM access_history WHERE user_id = ?").bind(userId).first<{ n: number }>())!.n).toBe(0);
  });

  it("explains moves between the User Risk groups without thresholds, addresses or administrator notes", async () => {
    const { userId, groupId } = await seed();
    await env.DB.prepare("INSERT INTO group_members (group_id, user_id) VALUES (?, ?)").bind(groupId, userId).run();
    await addSignal(env, userId, "new_device", { ip: "203.0.113.9", detail: "A browser not seen in 90 days" });
    await addSignal(env, userId, "takeover_pattern", { detail: "Password changed within 24 hours of a risky sign-in (new device)" });
    await applyRisk(env, userId, { cause: "Account-takeover pattern" });

    const events = await myAccessHistory(env, userId);
    const risk = events.filter((e) => e.risk_level);
    expect(risk.map((e) => [e.target_name, e.risk_level, e.action])).toEqual([["User Risk: Medium", "medium", "added"]]);
    expect(events.find((e) => e.target_name === "Engineering")!.risk_level).toBeNull();
    expect((await explainRiskMoves(env, userId, risk)).get(risk[0]!.id)).toBe(
      "Risk rose from None to Medium: a change to how you sign in soon after an unusual sign-in; a sign-in from a new device or browser."
    );

    await clearRisk(env, userId, "admin@example.com", "private reviewer note");
    const cleared = (await myAccessHistory(env, userId)).filter((e) => e.risk_level && e.action === "removed");
    // Both changes happen within moments here, so match on the newest.
    expect((await explainRiskMoves(env, userId, cleared)).get(cleared[0]!.id)).toBe("Risk went from Medium to None: reviewed and cleared by an administrator.");

    await setManualRisk(env, userId, { mode: "floor", level: "low", reason: "secret investigation", expiresAt: null }, "admin@example.com");
    const set = (await myAccessHistory(env, userId)).filter((e) => e.target_name === "User Risk: Low");
    expect((await explainRiskMoves(env, userId, set)).get(set[0]!.id)).toBe("Risk rose from None to Low: set by an administrator.");
  });

  it("puts the reason on the group joined, not the one left", async () => {
    const { userId } = await seed();
    await addSignal(env, userId, "new_device", {});
    await applyRisk(env, userId);
    await env.DB.prepare("UPDATE risk_history SET at = '2026-01-01T00:00:00.000Z'").run();
    await addSignal(env, userId, "takeover_pattern", {});
    await applyRisk(env, userId);
    const risk = (await myAccessHistory(env, userId)).filter((e) => e.risk_level);
    const notes = await explainRiskMoves(env, userId, risk);
    expect(notes.get(risk.find((e) => e.action === "removed")!.id)).toBe("Moved to Medium.");
    expect(notes.get(risk.find((e) => e.target_name === "User Risk: Medium")!.id)).toMatch(/^Risk rose from Low to Medium: a change to how you sign in/);
  });

  it("labels every cell of the self-service tables for phones, and asks before reporting a session", async () => {
    const { userId } = await seed();
    await createSession(env, userId, ["pwd"], new Request(BASE));
    const cookie = (await createSession(env, userId, ["pwd", "mfa"], new Request(BASE))).setCookie.split(";")[0]!;
    await env.DB.prepare("INSERT INTO user_emails (user_id, email, is_primary, created_at) VALUES (?, 'ada@mail.example', 1, '2027-01-01T00:00:00Z')").bind(userId).run();
    await addSignal(env, userId, "breached_password", {});
    await applyRisk(env, userId);
    const pages = await Promise.all(["/account", "/account/access", "/account/security"].map(async (p) => (await SELF.fetch(`${BASE}${p}`, { headers: { Cookie: cookie } })).text()));
    for (const html of pages) {
      const tables = html.match(/<table[\s\S]*?<\/table>/g) ?? [];
      expect(tables.length).toBeGreaterThan(0);
      for (const t of tables) {
        expect(t).toContain('class="stack"');
        const heads = [...t.matchAll(/<th>(.*?)<\/th>/g)].map((m) => m[1]);
        for (const row of t.match(/<tr>\s*<td[\s\S]*?<\/tr>/g) ?? []) {
          const labels = [...row.matchAll(/<td([^>]*)>/g)].map((m) => /data-label="([^"]*)"/.exec(m[1]!)?.[1] ?? "");
          expect(labels).toEqual(heads.map((h, i) => (i === 0 ? "" : h)));
        }
      }
    }
    expect(pages[1]).toContain("Risk rose from None to Medium: a password that appears in known breaches.");
    expect(pages[2]).not.toContain("confirmAttrs(");
    expect(pages[2]).toMatch(/\/report" data-confirm/);
  });
});
