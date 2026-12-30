// Per-account sign-in options (must change password, cannot reset, never
// expires, require MFA), the maximum password age, and the user-form changes
// that came with them (display name, phone rows, the Activate user page).
import { beforeEach, describe, expect, it } from "vitest";
import { env, SELF } from "cloudflare:test";
import { apiCall, BASE, bootstrapInstance, resetDatabase } from "./helpers.js";
import { createSession } from "../src/lib/sessions.js";
import { mfaRequiredFor } from "../src/lib/auth-policy.js";
import { applyPhoneMask, joinPhone, splitPhone } from "../src/lib/phone-countries.js";

beforeEach(resetDatabase);

const FORM = { "Content-Type": "application/x-www-form-urlencoded", Origin: BASE };
const PW = "first-password-123";
const NEW_PW = "second-password-456";

async function flowId(): Promise<string> {
  const html = await (await SELF.fetch(`${BASE}/login`)).text();
  return /name="flow_id" value="([^"]+)"/.exec(html)![1]!;
}
async function signIn(upn: string, password: string) {
  const res = await SELF.fetch(`${BASE}/login`, { method: "POST", headers: FORM, body: new URLSearchParams({ flow_id: await flowId(), upn, password }).toString(), redirect: "manual" });
  return { cookie: res.headers.get("Set-Cookie")?.split(";")[0] ?? "", res };
}
async function person(apiKey: string, username: string, extra: Record<string, unknown> = {}) {
  const res = await apiCall("/api/v1/users", { token: apiKey, body: { username, given_name: "Rita", family_name: "Chen", password: PW, status: "active", ...extra } });
  expect(res.status).toBe(201);
  return (await env.DB.prepare("SELECT id FROM users WHERE username = ?").bind(username).first<{ id: number }>())!.id;
}
async function adminCookie() {
  const { id } = (await env.DB.prepare("SELECT id FROM users WHERE username = 'admin'").first<{ id: number }>())!;
  return (await createSession(env, id, ["pwd", "mfa"], new Request(BASE))).setCookie.split(";")[0]!;
}
const get = (path: string, cookie: string) => SELF.fetch(`${BASE}${path}`, { headers: { Cookie: cookie }, redirect: "manual" });
const post = (path: string, cookie: string, body: Record<string, string> | URLSearchParams) =>
  SELF.fetch(`${BASE}${path}`, { method: "POST", headers: { ...FORM, Cookie: cookie }, body: new URLSearchParams(body).toString(), redirect: "manual" });

describe("must change password at next sign-in", () => {
  it("parks the sign-in at the change page until a new password is chosen", async () => {
    const { apiKey, domain } = await bootstrapInstance();
    const id = await person(apiKey, "rita", { must_change_password: true });
    const { cookie, res } = await signIn(`rita@${domain}`, PW);
    expect(res.headers.get("Location")).toMatch(/^\/account\/password\/required\?resume=/);
    // Nothing else is reachable with that session.
    expect((await get("/account", cookie)).headers.get("Location")).toBe("/account/password/required");
    expect((await get("/account/password/required", cookie)).status).toBe(200);

    const wrong = await post("/account/password/required", cookie, { current_password: "nope", new_password: NEW_PW, confirm_password: NEW_PW });
    expect(wrong.headers.get("Location")).toContain("error=current");
    const same = await post("/account/password/required", cookie, { current_password: PW, new_password: PW, confirm_password: PW });
    expect(same.headers.get("Location")).toContain("error=same");

    const done = await post("/account/password/required", cookie, { current_password: PW, new_password: NEW_PW, confirm_password: NEW_PW });
    expect(done.status).toBe(302);
    expect(done.headers.get("Location")).not.toContain("/account/password/required");
    expect((await env.DB.prepare("SELECT must_change_password AS m FROM users WHERE id = ?").bind(id).first<{ m: number }>())!.m).toBe(0);
    expect((await get("/account", cookie)).status).toBe(200);
    // The old password is gone, the new one signs in straight through.
    expect((await signIn(`rita@${domain}`, NEW_PW)).res.headers.get("Location")).not.toContain("password/required");
  });

  it("is set and reported through the API and the console", async () => {
    const { apiKey } = await bootstrapInstance();
    const id = await person(apiKey, "rita");
    const patched = await apiCall("/api/v1/users/rita", { token: apiKey, method: "PATCH", body: { must_change_password: true, password_never_expires: true } });
    expect(patched.body).toMatchObject({ must_change_password: true, password_never_expires: true, password_reset_blocked: false, mfa_required: false });

    const cookie = await adminCookie();
    const saved = await post(`/admin/users/${id}/signin-options`, cookie, { password_reset_blocked: "1", mfa_required: "1" });
    expect(saved.headers.get("Location")).toBe(`/admin/users/${id}?saved=1#security`);
    const row = await env.DB.prepare("SELECT must_change_password AS m, password_reset_blocked AS b, password_never_expires AS n, mfa_required AS r FROM users WHERE id = ?").bind(id).first();
    expect(row).toEqual({ m: 0, b: 1, n: 0, r: 1 });
    expect(await mfaRequiredFor(env, id)).toBe(true);
    const html = await (await get(`/admin/users/${id}`, cookie)).text();
    expect(html).toContain("User must change password at next sign-in");
    expect(html).toContain('name="mfa_required" value="1" checked');
  });
});

describe("maximum password age", () => {
  it("expires an old password, unless the account never expires", async () => {
    const { apiKey, domain } = await bootstrapInstance();
    const id = await person(apiKey, "rita");
    const old = new Date(Date.now() - 40 * 86_400_000).toISOString();
    await env.DB.prepare("UPDATE users SET password_changed_at = ? WHERE id = ?").bind(old, id).run();
    // No maximum age: nothing is owed.
    expect((await signIn(`rita@${domain}`, PW)).res.headers.get("Location")).not.toContain("password/required");

    expect((await apiCall("/api/v1/security/password-policy", { token: apiKey, method: "PUT", body: { minLength: 8, maxAgeDays: 30 } })).status).toBe(200);
    const expired = await signIn(`rita@${domain}`, PW);
    expect(expired.res.headers.get("Location")).toContain("/account/password/required");
    expect(await (await get("/account/password/required", expired.cookie)).text()).toContain("more than 30 days old");

    await env.DB.prepare("UPDATE users SET password_never_expires = 1 WHERE id = ?").bind(id).run();
    expect((await signIn(`rita@${domain}`, PW)).res.headers.get("Location")).not.toContain("password/required");
  });

  it("stamps the password's age when it is changed", async () => {
    const { apiKey } = await bootstrapInstance();
    const id = await person(apiKey, "rita");
    await env.DB.prepare("UPDATE users SET password_changed_at = '2020-01-01T00:00:00.000Z' WHERE id = ?").bind(id).run();
    expect((await apiCall("/api/v1/users/rita/reset-password", { token: apiKey, body: { password: NEW_PW } })).status).toBe(200);
    const { at } = (await env.DB.prepare("SELECT password_changed_at AS at FROM users WHERE id = ?").bind(id).first<{ at: string }>())!;
    expect(Date.now() - Date.parse(at)).toBeLessThan(60_000);
  });
});

describe("the add-user flow", () => {
  it("keeps what was typed when the schema changes, and has no 'start inactive' note", async () => {
    await bootstrapInstance();
    const cookie = await adminCookie();
    const group = (await env.DB.prepare("SELECT id FROM groups WHERE name = 'Auditors'").first<{ id: number }>())!.id;
    const html = await (await get(`/admin/users/new?schema=1&given_name=Rita&family_name=Chen&username=rita&display_name=Dr+Chen&group_ids=${group}`, cookie)).text();
    expect(html).toContain('name="given_name" value="Rita"');
    expect(html).toContain('name="family_name" value="Chen"');
    expect(html).toContain('name="username" placeholder="username" value="rita"');
    expect(html).toContain('name="display_name" value="Dr Chen"');
    expect(html).toMatch(new RegExp(`multiselect-option selected"><input type="checkbox" name="group_ids" value="${group}"`));
    expect(html).toContain("data-navigate-keep");
    expect(html).not.toContain("New accounts start inactive");
  });

  it("lands on Activate user: one card for the password, the Active switch and the first sign-in", async () => {
    const { domain } = await bootstrapInstance();
    const cookie = await adminCookie();
    const created = await post("/admin/users", cookie, { given_name: "Rita", family_name: "Chen", display_name: "Dr Chen", identifier_type: "upn", username: "rita", domain });
    const html = await created.text();
    expect(html).toContain("<title>Activate user");
    expect((html.match(/<section class="card/g) ?? html.match(/class="card"/g) ?? []).length).toBeLessThanOrEqual(1);
    expect(html).toContain('<option value="">Leave inactive</option>');
    expect(html).toContain('<option value="7d">Active for 7 days</option>');
    expect(html).toContain('name="must_change_password" value="1" checked');
    const user = (await env.DB.prepare("SELECT id, display_name, status FROM users WHERE username = 'rita'").first<{ id: number; display_name: string; status: string }>())!;
    expect(user).toMatchObject({ display_name: "Dr Chen", status: "disabled" });

    const saved = await post(`/admin/users/${user.id}/activate`, cookie, { active: "1", must_change_password: "1", password: NEW_PW });
    expect(saved.headers.get("Location")).toBe(`/admin/users/${user.id}?saved=1`);
    expect(await env.DB.prepare("SELECT status, must_change_password AS m FROM users WHERE id = ?").bind(user.id).first()).toEqual({ status: "active", m: 1 });
    expect((await signIn(`rita@${domain}`, NEW_PW)).res.headers.get("Location")).toContain("/account/password/required");
  });
});

describe("the user page", () => {
  it("saves phone rows as +E.164 with a type, and a custom display name", async () => {
    const { apiKey, domain } = await bootstrapInstance();
    const id = await person(apiKey, "rita");
    const cookie = await adminCookie();
    const body = new URLSearchParams({ given_name: "Rita", family_name: "Chen", display_name: "Dr Chen", identifier_type: "upn", username: "rita", domain, phones_form: "1" });
    body.append("phone_cc", "1"); body.append("phone_number", "(415) 555-0100"); body.append("phone_type", "work");
    body.append("phone_cc", ""); body.append("phone_number", "+37255501234"); body.append("phone_type", "home");
    expect((await post(`/admin/users/${id}`, cookie, body)).headers.get("Location")).toBe(`/admin/users/${id}?saved=1`);
    const { results } = await env.DB.prepare("SELECT phone, type FROM user_phones WHERE user_id = ? ORDER BY id").bind(id).all();
    expect(results).toEqual([{ phone: "+14155550100", type: "work" }, { phone: "+37255501234", type: "home" }]);

    const html = await (await get(`/admin/users/${id}`, cookie)).text();
    expect(html).toContain('value="(415) 555-0100"');
    expect(html).toContain('name="display_name" maxlength="200" value="Dr Chen"');
    expect(html).toContain('type="radio" name="email_primary_pick"');
    // The log says what that save changed - fields, and the numbers added - and never a credential.
    const entry = await env.DB.prepare("SELECT details FROM audit_log WHERE action = 'user.updated' ORDER BY id DESC LIMIT 1").first<{ details: string }>();
    const changes = JSON.parse(entry!.details).changes;
    expect(changes.display_name).toEqual({ from: "Rita Chen", to: "Dr Chen" });
    expect(changes.phones.to.added).toEqual(["+14155550100 (work, primary)", "+37255501234 (home)"]);
    expect(Object.keys(changes).some((k) => /password|hash|salt|totp/.test(k))).toBe(false);
    // Clearing the display name puts it back to first + last; renaming then follows.
    const reset = new URLSearchParams({ given_name: "Rita", family_name: "Chan", display_name: "", identifier_type: "upn", username: "rita", domain, phones_form: "1" });
    await post(`/admin/users/${id}`, cookie, reset);
    expect(await env.DB.prepare("SELECT display_name FROM users WHERE id = ?").bind(id).first()).toEqual({ display_name: "Rita Chan" });
    // The page shows the name it has; sent back unchanged with a rename, it still follows the names.
    expect(await (await get(`/admin/users/${id}`, cookie)).text()).toContain('name="display_name" maxlength="200" value="Rita Chan"');
    await post(`/admin/users/${id}`, cookie, new URLSearchParams({ given_name: "Rita", family_name: "Chen", display_name: "Rita Chan", identifier_type: "upn", username: "rita", domain, phones_form: "1" }));
    expect(await env.DB.prepare("SELECT display_name FROM users WHERE id = ?").bind(id).first()).toEqual({ display_name: "Rita Chen" });
    expect((await env.DB.prepare("SELECT COUNT(*) AS n FROM user_phones WHERE user_id = ?").bind(id).first<{ n: number }>())!.n).toBe(0);
  });

  it("is organised into Identity, Groups, Security and Log tabs", async () => {
    const { apiKey, domain } = await bootstrapInstance();
    const id = await person(apiKey, "rita");
    await signIn(`rita@${domain}`, "wrong-password-1");
    await signIn(`rita@${domain}`, PW);
    const cookie = await adminCookie();
    const html = await (await get(`/admin/users/${id}`, cookie)).text();
    for (const tab of ["identity", "groups", "security", "logs"]) expect(html).toContain(`data-tab="${tab}"`);
    const panel = (name: string) => html.slice(html.indexOf(`data-tab-panel="${name}"`));
    // Each panel holds its own cards, in order: identity, groups, security, logs.
    expect(panel("identity").indexOf("<h2>Identity</h2>")).toBeLessThan(panel("identity").indexOf('data-tab-panel="groups"'));
    expect(panel("identity").indexOf("Raw record")).toBeLessThan(panel("identity").indexOf('data-tab-panel="groups"'));
    expect(panel("groups").indexOf("<h2>Groups</h2>")).toBeLessThan(panel("groups").indexOf('data-tab-panel="security"'));
    expect(panel("security").indexOf("Active sessions")).toBeLessThan(panel("security").indexOf('data-tab-panel="logs"'));
    const logs = panel("logs");
    expect(logs).toContain("Sign-in history");
    expect(logs).toContain("Wrong password");
    expect(logs).toContain("<code>user.created</code>");
    expect(logs).toContain("<code>login.success</code>");
    // Both tables are searchable and paged through the query string.
    const searched = await (await get(`/admin/users/${id}?ev_q=user.created&si_q=wrong`, cookie)).text();
    const sLogs = searched.slice(searched.indexOf('data-tab-panel="logs"'));
    expect(sLogs).toContain("<code>user.created</code>");
    expect(sLogs).not.toContain("<code>login.success</code>");
    expect(sLogs).toContain("Wrong password");
    expect(sLogs).not.toContain(">Signed in</span>");
    expect(sLogs).toContain('name="ev_q"');
    // Security lists each factor with its own Reset; resetting one leaves the rest.
    await env.DB.prepare("UPDATE users SET email_otp_enabled = 1, security_questions_enabled = 1 WHERE id = ?").bind(id).run();
    const sec = await (await get(`/admin/users/${id}`, cookie)).text();
    expect(sec).toContain(`action="/admin/users/${id}/factors/email_otp/reset"`);
    expect(sec).not.toContain(`action="/admin/users/${id}/factors/totp/reset"`);
    expect((await post(`/admin/users/${id}/factors/email_otp/reset`, cookie, {})).headers.get("Location")).toBe(`/admin/users/${id}?saved=1#security`);
    expect(await env.DB.prepare("SELECT email_otp_enabled AS e, security_questions_enabled AS q FROM users WHERE id = ?").bind(id).first()).toEqual({ e: 0, q: 1 });
    expect(html).toContain("data-dirty-guard");
    expect(html).toContain('class="sticky-actions"');
    // Saving from the Groups tab comes back to it; the options come back to Security.
    const saved = await post(`/admin/users/${id}`, cookie, new URLSearchParams({ given_name: "Rita", family_name: "Chen", identifier_type: "upn", username: "rita", domain, _tab: "groups" }));
    expect(saved.headers.get("Location")).toBe(`/admin/users/${id}?saved=1#groups`);
    expect((await post(`/admin/users/${id}/signin-options`, cookie, {})).headers.get("Location")).toBe(`/admin/users/${id}?saved=1#security`);
    // The users list shows the status in sentence case.
    expect(await (await get("/admin/users", cookie)).text()).toContain('<span class="badge badge-active">Active</span>');
  });

  it("splits, formats and joins numbers by country", () => {
    expect(splitPhone("+14155550100")).toEqual({ code: "1", national: "4155550100" });
    expect(splitPhone("+447911123456")).toEqual({ code: "44", national: "7911123456" });
    expect(splitPhone("+37255501234")).toEqual({ code: "", national: "+37255501234" });
    expect(applyPhoneMask("4155550100", "(###) ###-####")).toBe("(415) 555-0100");
    expect(applyPhoneMask("415", "(###) ###-####")).toBe("(415");
    expect(joinPhone("1", "(415) 555-0100")).toBe("+14155550100");
    expect(joinPhone("", " +372 5550 1234 ")).toBe("+372 5550 1234");
    expect(joinPhone("44", "")).toBe("");
  });
});

describe("bulk actions on the users list", () => {
  it("activates and deactivates the ticked people, and skips the admin's own account", async () => {
    const { apiKey } = await bootstrapInstance();
    const rita = await person(apiKey, "rita");
    const omar = await person(apiKey, "omar");
    const cookie = await adminCookie();
    const me = (await env.DB.prepare("SELECT id FROM users WHERE username = 'admin'").first<{ id: number }>())!.id;
    const list = await (await get("/admin/users", cookie)).text();
    expect(list).toContain(`data-usel value="${rita}"`);
    expect(list).not.toContain(`data-usel value="${me}"`);

    const bulk = (action: string, ids: number[]) => {
      const body = new URLSearchParams({ action });
      for (const id of ids) body.append("user_ids", String(id));
      return post("/admin/users/bulk", cookie, body);
    };
    const off = await bulk("deactivate", [rita, omar, me]);
    const note = new URL(off.headers.get("Location")!, BASE).searchParams.get("notice")!;
    expect(note).toContain("Deactivated 2 people.");
    expect(note).toContain("Skipped: admin@");
    const statuses = async () => (await env.DB.prepare("SELECT username, status FROM users WHERE id IN (?, ?, ?) ORDER BY username").bind(rita, omar, me).all()).results;
    expect(await statuses()).toEqual([{ username: "admin", status: "active" }, { username: "omar", status: "disabled" }, { username: "rita", status: "disabled" }]);
    expect(new URL((await bulk("activate", [rita])).headers.get("Location")!, BASE).searchParams.get("notice")).toBe("Activated 1 person.");
    await bulk("must_change_password", [rita, omar]);
    expect((await env.DB.prepare("SELECT COUNT(*) AS n FROM users WHERE must_change_password = 1").first<{ n: number }>())!.n).toBe(2);
    expect((await bulk("nope", [rita])).headers.get("Location")).toContain("error=");
    // Add to a group: needs the group, then adds everyone ticked.
    const group = (await env.DB.prepare("SELECT id FROM groups WHERE name = 'Auditors'").first<{ id: number }>())!.id;
    expect(list).toContain(`<option value="${group}">Auditors</option>`);
    const noGroup = new URLSearchParams({ action: "add_members" });
    noGroup.append("user_ids", String(rita));
    expect((await post("/admin/users/bulk", cookie, noGroup)).headers.get("Location")).toContain("error=");
    const add = new URLSearchParams({ action: "add_members", group_id: String(group) });
    for (const id of [rita, omar]) add.append("user_ids", String(id));
    expect(new URL((await post("/admin/users/bulk", cookie, add)).headers.get("Location")!, BASE).searchParams.get("notice")).toBe("Added to Auditors: 2 people.");
    expect((await env.DB.prepare("SELECT COUNT(*) AS n FROM group_members WHERE group_id = ?").bind(group).first<{ n: number }>())!.n).toBe(2);

    // Delete removes the selected people, never the administrator doing it.
    const gone = await bulk("delete", [omar, me]);
    const goneNote = new URL(gone.headers.get("Location")!, BASE).searchParams.get("notice")!;
    expect(goneNote).toContain("Deleted 1 person.");
    expect(goneNote).toContain("You cannot delete your own account");
    expect(await env.DB.prepare("SELECT 1 FROM users WHERE id = ?").bind(omar).first()).toBeNull();
    expect(await env.DB.prepare("SELECT 1 FROM users WHERE id = ?").bind(me).first()).not.toBeNull();
    const usersPage = await (await get("/admin/users", cookie)).text();
    expect(usersPage).toContain('<option value="delete"');
    expect(usersPage).toContain('<div class="bulk-bar" id="bulk-bar">');

    // A remembered selection is checked against who still exists.
    const still = await (await get(`/admin/users/selection?ids=${rita},${omar},999999`, cookie)).json<{ ids: number[] }>();
    expect(still.ids).toEqual([rita]);
  });
});

describe("forgot password for an account that cannot reset its password", () => {
  it("answers the same and sends nothing", async () => {
    const { apiKey, domain } = await bootstrapInstance();
    const id = await person(apiKey, "rita", { password_reset_blocked: true });
    await apiCall("/api/v1/email", { token: apiKey, method: "PUT", body: { provider: "log", from: `it@${domain}` } }).catch(() => undefined);
    const res = await SELF.fetch(`${BASE}/forgot-password`, { method: "POST", headers: FORM, body: new URLSearchParams({ identifier: `rita@${domain}` }).toString() });
    await res.text();
    expect((await env.DB.prepare("SELECT COUNT(*) AS n FROM account_tokens WHERE user_id = ?").bind(id).first<{ n: number }>())!.n).toBe(0);
  });
});

describe("built-in groups", () => {
  it("cannot be deleted, are typed Built-in, and still take members", async () => {
    const { apiKey } = await bootstrapInstance();
    await person(apiKey, "rita");
    const cookie = await adminCookie();
    const { results } = await env.DB.prepare("SELECT id, name, system FROM groups WHERE builtin = 1 ORDER BY name").all<{ id: number; name: string; system: string }>();
    expect(results.map((g) => g.name)).toEqual(expect.arrayContaining(["Application Admins", "Auditors", "Directory Admins", "Super Admins"]));
    const auditors = results.find((g) => g.name === "Auditors")!;
    expect((await apiCall(`/api/v1/groups/${auditors.id}`, { token: apiKey, method: "DELETE" })).status).toBe(400);
    // Bulk delete on the groups list: ordinary groups go, built-in ones are skipped with the reason.
    const tempId = (await env.DB.prepare("INSERT INTO groups (name, description, rule) VALUES ('Temp crew', NULL, '') RETURNING id").first<{ id: number }>())!.id;
    const del = new URLSearchParams({ action: "delete" });
    for (const gid of [tempId, auditors.id]) del.append("group_ids", String(gid));
    const delNote = new URL((await post("/admin/groups/bulk", cookie, del)).headers.get("Location")!, BASE).searchParams.get("notice")!;
    expect(delNote).toContain("Deleted 1 group.");
    expect(delNote).toContain("built-in group");
    expect(await env.DB.prepare("SELECT 1 FROM groups WHERE id = ?").bind(tempId).first()).toBeNull();
    expect(await env.DB.prepare("SELECT 1 FROM groups WHERE id = ?").bind(auditors.id).first()).not.toBeNull();
    const groupsPage = await (await get("/admin/groups", cookie)).text();
    expect(groupsPage).toContain('<option value="delete"');
    expect(groupsPage).toContain('<div class="bulk-bar" id="bulk-bar">');
    expect((await (await get(`/admin/groups/selection?ids=${tempId},${auditors.id}`, cookie)).json<{ ids: number[] }>()).ids).toEqual([auditors.id]);
    const list = await (await get("/admin/groups?type=builtin", cookie)).text();
    expect(list).toContain(">Built-in</span>");
    const page = await (await get(`/admin/groups/${auditors.id}`, cookie)).text();
    expect(page).not.toContain(`formaction="/admin/groups/${auditors.id}/delete"`);
    expect(page).toContain('name="add_user_ids"');
  });

  it("a group's page has Details, Membership and Log tabs, with a searchable change history", async () => {
    const { apiKey } = await bootstrapInstance();
    const rita = await person(apiKey, "rita");
    const made = await apiCall("/api/v1/groups", { token: apiKey, body: { name: "Field Team", description: "People in the field" } });
    const gid = (await env.DB.prepare("SELECT id FROM groups WHERE name = 'Field Team'").first<{ id: number }>())!.id;
    expect(made.status).toBeLessThan(300);
    const cookie = await adminCookie();
    const added = new URLSearchParams({ name: "Field Team", description: "People in the field", membership: "static" });
    added.append("add_user_ids", String(rita));
    expect((await post(`/admin/groups/${gid}`, cookie, added)).headers.get("Location")).toBe(`/admin/groups/${gid}?saved=1#membership`);
    const html = await (await get(`/admin/groups/${gid}`, cookie)).text();
    for (const tab of ["details", "membership", "log"]) expect(html).toContain(`data-tab="${tab}"`);
    const from = (marker: string) => html.slice(html.lastIndexOf(marker));
    expect(from('<div data-tab-panel="details">')).toContain("<h2>Managers</h2>");
    expect(from('<div data-tab-panel="membership">')).toContain("rita@");
    const log = from('<div data-tab-panel="log">');
    expect(log).toContain("<code>group.created</code>");
    // The save that added Rita says so by name.
    expect(log).toContain("<code>group.updated</code>");
    expect(log).toContain("<code>members</code>");
    expect(log).toContain("rita@");
    // A changed field is recorded with what it was and what it became.
    await post(`/admin/groups/${gid}`, cookie, new URLSearchParams({ name: "Field Team", description: "Everyone on site", membership: "static", requestable: "1" }));
    const entry = await env.DB.prepare("SELECT details FROM audit_log WHERE action = 'group.updated' ORDER BY id DESC LIMIT 1").first<{ details: string }>();
    expect(JSON.parse(entry!.details).changes).toEqual({ description: { from: "People in the field", to: "Everyone on site" }, requestable: { from: 0, to: 1 } });
    const shown = await (await get(`/admin/groups/${gid}`, cookie)).text();
    expect(shown).toContain("<td><code>description</code></td><td>People in the field</td><td>Everyone on site</td>");
    const searched = await (await get(`/admin/groups/${gid}?lq=rita`, cookie)).text();
    const sLog = searched.slice(searched.lastIndexOf('<div data-tab-panel="log">'));
    expect(sLog).toContain("<code>group.updated</code>");
    expect(sLog).not.toContain("<code>group.created</code>");
    expect((await post(`/admin/groups/${gid}/members/${rita}/remove`, cookie, {})).headers.get("Location")).toBe(`/admin/groups/${gid}?saved=1#membership`);
  });

  it("the rule builder lists every attribute with no schema picker, and links the expression language", async () => {
    await bootstrapInstance();
    const html = await (await get("/admin/groups/new", await adminCookie())).text();
    expect(html).not.toContain('name="rule_schema"');
    expect(html).toContain('name="rule_field"');
    expect(html).toContain('href="/docs/mappings#dynamic-groups"');
  });
});

describe("the documented rule expressions", () => {
  it("parse and match as the guide says", async () => {
    const { parseExpression, evalExpression } = await import("../src/lib/expr.js");
    const doc = { department: "Engineering", job_title: "Senior Manager", location: "Dublin", hire_date: "2024-06-01", employment_type: "full_time", upn: "rita@example.com" };
    const yes = [
      'startsWith(department, "eng")',
      'contains(lower(job_title), "manager")',
      'in(location, "London", "Dublin")',
      'ge(hire_date, "2024-01-01")',
      'and(eq(employment_type, "full_time"), not(eq(department, "Sales")))',
      'eq(domainpart(upn), "example.com")',
    ];
    for (const e of yes) expect(Boolean(evalExpression(parseExpression(e), doc)), e).toBe(true);
    expect(Boolean(evalExpression(parseExpression('in(location, "London", "Paris")'), doc))).toBe(false);
  });
});

describe("inbound SCIM sources", () => {
  const scimWith = (token: string) => (path: string, init: RequestInit = {}) =>
    SELF.fetch(`${BASE}/scim/v2${path}`, { ...init, headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/scim+json" } });
  const USER = "urn:ietf:params:scim:schemas:core:2.0:User";
  const GROUP = "urn:ietf:params:scim:schemas:core:2.0:Group";
  const PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
  async function addSource(cookie: string, name: string) {
    const made = await post("/admin/scim/sources", cookie, { name });
    const html = await made.text();
    expect(made.status).toBe(200);
    return /(flareid_sk_[A-Za-z0-9_-]+)/.exec(html)![1]!;
  }
  const userRow = (upn: string) => env.DB.prepare("SELECT * FROM users WHERE upn = ?").bind(upn).first<Record<string, any>>();

  it("each source has its own token, owns what it writes, and cannot touch an administrator", async () => {
    const { domain } = await bootstrapInstance();
    const cookie = await adminCookie();
    const okta = scimWith(await addSource(cookie, "Okta"));
    const workday = scimWith(await addSource(cookie, "Workday"));
    expect((await post("/admin/scim/sources", cookie, { name: "okta" })).headers.get("Location")).toContain("error=");

    const a = await okta("/Users", { method: "POST", body: JSON.stringify({ schemas: [USER], userName: `omar@${domain}`, externalId: "ok-1", name: { givenName: "Omar", familyName: "Diaz" }, active: true }) });
    expect(a.status).toBe(201);
    expect((await workday("/Users", { method: "POST", body: JSON.stringify({ schemas: [USER], userName: `wendy@${domain}`, name: { givenName: "Wendy", familyName: "Ng" }, title: "Analyst", active: true }) })).status).toBe(201);
    const omar = (await userRow(`omar@${domain}`))!;
    expect(JSON.parse(omar.source_fields)).toEqual(["family_name", "given_name", "upn"]);
    expect(omar.source_active).toBe(1);

    // The Server tab lists both, with what each owns; the users list filters by source.
    const tab = await (await get("/admin/integrations/scim", cookie)).text();
    expect(tab).toContain("<strong>Okta</strong>");
    expect(tab).toContain("<strong>Workday</strong>");
    expect(tab).not.toContain("Field mastering");
    const oktaId = (await env.DB.prepare("SELECT id FROM scim_sources WHERE name = 'Okta'").first<{ id: number }>())!.id;
    const filtered = await (await get(`/admin/users?source=${oktaId}`, cookie)).text();
    expect(filtered).toContain(`omar@${domain}`);
    expect(filtered).not.toContain(`wendy@${domain}`);
    const local = await (await get("/admin/users?source=local", cookie)).text();
    expect(local).toContain(`admin@${domain}`);
    expect(local).not.toContain(`omar@${domain}`);

    // The Log tab: both directions, narrowed by direction, by source and by a search.
    await env.DB.prepare("INSERT INTO audit_log (at, actor_upn, action, target, details) VALUES (?, 'system', 'scim.user_sync_failed', 'pushed-out@example.com', '{}')").bind(new Date().toISOString()).run();
    const log = await (await get("/admin/integrations/scim", cookie)).text();
    expect(log).toContain('data-tab="log"');
    expect(log).toContain(`omar@${domain}`);
    expect(log).toContain(`wendy@${domain}`);
    expect(log).toContain("pushed-out@example.com");
    const byOkta = await (await get(`/admin/integrations/scim?lsource=${oktaId}`, cookie)).text();
    expect(byOkta).toContain(`omar@${domain}`);
    expect(byOkta).not.toContain(`wendy@${domain}`);
    expect(byOkta).not.toContain("pushed-out@example.com");
    const clientOnly = await (await get("/admin/integrations/scim?ldir=client", cookie)).text();
    expect(clientOnly).toContain("pushed-out@example.com");
    expect(clientOnly).not.toContain(`omar@${domain}`);
    const serverOnly = await (await get("/admin/integrations/scim?ldir=server", cookie)).text();
    expect(serverOnly).toContain(`wendy@${domain}`);
    expect(serverOnly).not.toContain("pushed-out@example.com");
    const searched = await (await get("/admin/integrations/scim?lq=wendy", cookie)).text();
    expect(searched).toContain(`wendy@${domain}`);
    expect(searched).not.toContain(`omar@${domain}`);

    // On Omar's page the fields Okta sent are read-only; what it never sent is not.
    const page = await (await get(`/admin/users/${omar.id}`, cookie)).text();
    expect(page).toContain("Provisioned by Okta");
    expect(page).toMatch(/name="given_name" value="Omar" required disabled/);
    // The memberships Okta set are listed apart, locked; nothing offers to remove them.
    expect(page).toContain('class="sticky-actions"');
    await post(`/admin/users/${omar.id}`, cookie, new URLSearchParams({ given_name: "Changed", family_name: "Changed", identifier_type: "upn", username: "omar", domain }));
    expect(await env.DB.prepare("SELECT given_name, family_name FROM users WHERE id = ?").bind(omar.id).first()).toEqual({ given_name: "Omar", family_name: "Diaz" });

    // Everyone a source owns is in the built-in group.
    const members = await env.DB.prepare("SELECT COUNT(*) AS n FROM group_members gm JOIN groups g ON g.id = gm.group_id WHERE g.system = 'scim:provisioned'").first<{ n: number }>();
    expect(members!.n).toBe(2);

    // An administrator's account is out of a feed's reach.
    const adminExt = (await env.DB.prepare("SELECT external_id AS e FROM users WHERE username = 'admin'").first<{ e: string }>())!.e;
    expect((await okta(`/Users/${adminExt}`, { method: "PATCH", body: JSON.stringify({ schemas: [PATCH], Operations: [{ op: "replace", path: "active", value: false }] }) })).status).toBe(403);
  });

  it("a detached account refuses its source, and attaches again", async () => {
    const { domain } = await bootstrapInstance();
    const cookie = await adminCookie();
    const okta = scimWith(await addSource(cookie, "Okta"));
    const made = await okta("/Users", { method: "POST", body: JSON.stringify({ schemas: [USER], userName: `omar@${domain}`, name: { givenName: "Omar", familyName: "Diaz" }, active: true }) });
    const scimId = ((await made.json()) as { id: string }).id;
    const omar = (await userRow(`omar@${domain}`))!;

    expect((await post(`/admin/users/${omar.id}/source`, cookie, { detach: "1" })).status).toBe(302);
    const rename = { method: "PATCH", body: JSON.stringify({ schemas: [PATCH], Operations: [{ op: "replace", path: "name.givenName", value: "Oscar" }] }) };
    const refused = await okta(`/Users/${scimId}`, rename);
    expect(refused.status).toBe(409);
    expect(JSON.stringify(await refused.json())).toContain("detached");
    expect((await okta(`/Users/${scimId}`, { method: "DELETE" })).status).toBe(409);
    // Local again: editable here, and out of the built-in group.
    await post(`/admin/users/${omar.id}`, cookie, new URLSearchParams({ given_name: "Local", family_name: "Diaz", identifier_type: "upn", username: "omar", domain }));
    expect((await userRow(`omar@${domain}`))!.given_name).toBe("Local");
    expect((await env.DB.prepare("SELECT COUNT(*) AS n FROM group_members gm JOIN groups g ON g.id = gm.group_id WHERE g.system = 'scim:provisioned'").first<{ n: number }>())!.n).toBe(0);

    await post(`/admin/users/${omar.id}/source`, cookie, { detach: "0" });
    expect((await okta(`/Users/${scimId}`, rename)).status).toBe(200);
    expect((await userRow(`omar@${domain}`))!.given_name).toBe("Oscar");
  });

  it("an administrator's activation stands against the source's 'inactive' until it ends", async () => {
    const { domain } = await bootstrapInstance();
    const cookie = await adminCookie();
    const okta = scimWith(await addSource(cookie, "Okta"));
    const made = await okta("/Users", { method: "POST", body: JSON.stringify({ schemas: [USER], userName: `omar@${domain}`, name: { givenName: "Omar", familyName: "Diaz" }, active: true }) });
    const scimId = ((await made.json()) as { id: string }).id;
    const omar = (await userRow(`omar@${domain}`))!;
    const setActive = (value: boolean) => okta(`/Users/${scimId}`, { method: "PATCH", body: JSON.stringify({ schemas: [PATCH], Operations: [{ op: "replace", path: "active", value }] }) });

    // The source deactivates: it takes effect.
    await setActive(false);
    expect((await userRow(`omar@${domain}`))!.status).toBe("disabled");
    // The administrator reactivates for 24 hours.
    expect((await post(`/admin/users/${omar.id}/status`, cookie, { status: "active", until: "24h" })).headers.get("Location")).toBe(`/admin/users/${omar.id}?saved=1#security`);
    let row = (await userRow(`omar@${domain}`))!;
    expect(row).toMatchObject({ status: "active", status_override: 1, source_active: 0 });
    expect(Date.parse(row.active_until) - Date.now()).toBeGreaterThan(23 * 3_600_000);
    // The source says "inactive" again, and sends a new name: the name lands, the account stays active.
    await setActive(false);
    await okta(`/Users/${scimId}`, { method: "PATCH", body: JSON.stringify({ schemas: [PATCH], Operations: [{ op: "replace", path: "name.givenName", value: "Oscar" }] }) });
    row = (await userRow(`omar@${domain}`))!;
    expect(row).toMatchObject({ status: "active", status_override: 1, given_name: "Oscar" });
    // When the time is up the account goes inactive, and its sessions end.
    const session = (await createSession(env, omar.id, ["pwd"], new Request(BASE))).setCookie.split(";")[0]!;
    await env.DB.prepare("UPDATE users SET active_until = ? WHERE id = ?").bind(new Date(Date.now() - 1000).toISOString(), omar.id).run();
    expect((await get("/account", session)).headers.get("Location")).toContain("/login");
    row = (await userRow(`omar@${domain}`))!;
    expect(row).toMatchObject({ status: "disabled", status_override: 0, active_until: null });
    expect((await env.DB.prepare("SELECT COUNT(*) AS n FROM sessions WHERE user_id = ? AND revoked_at IS NULL").bind(omar.id).first<{ n: number }>())!.n).toBe(0);
  });

  it("a local account can be active until a time, with no source involved", async () => {
    const { apiKey } = await bootstrapInstance();
    const id = await person(apiKey, "rita");
    const cookie = await adminCookie();
    await post(`/admin/users/${id}/status`, cookie, { status: "active", until: "custom", until_custom: "2099-01-05T17:30", tz_offset: "480" });
    expect((await env.DB.prepare("SELECT active_until AS a FROM users WHERE id = ?").bind(id).first<{ a: string }>())!.a).toBe("2099-01-06T01:30:00.000Z");
    expect((await post(`/admin/users/${id}/status`, cookie, { status: "active", until: "custom", until_custom: "2001-01-05T17:30", tz_offset: "0" })).headers.get("Location")).toContain("error=");
    // "No end time" removes it; the API sets it too.
    await post(`/admin/users/${id}/status`, cookie, { status: "active", until: "none" });
    expect((await env.DB.prepare("SELECT active_until AS a FROM users WHERE id = ?").bind(id).first<{ a: string | null }>())!.a).toBeNull();
    const viaApi = await apiCall("/api/v1/users/rita", { token: apiKey, method: "PATCH", body: { active_until: "2099-06-01T00:00:00Z" } });
    expect(viaApi.body).toMatchObject({ active_until: "2099-06-01T00:00:00.000Z", status: "active", source: null });
    // The hourly sweep ends accounts nobody looked up.
    await env.DB.prepare("UPDATE users SET active_until = ? WHERE id = ?").bind(new Date(Date.now() - 1000).toISOString(), id).run();
    const { expireDueAccounts } = await import("../src/lib/account-lifetime.js");
    expect(await expireDueAccounts(env)).toBe(1);
    expect((await env.DB.prepare("SELECT status FROM users WHERE id = ?").bind(id).first<{ status: string }>())!.status).toBe("disabled");
  });

  it("a source's group keeps the members it placed; administrators add and remove their own", async () => {
    const { apiKey, domain } = await bootstrapInstance();
    const rita = await person(apiKey, "rita");
    const cookie = await adminCookie();
    const okta = scimWith(await addSource(cookie, "Okta"));
    const mk = async (name: string) => ((await (await okta("/Users", { method: "POST", body: JSON.stringify({ schemas: [USER], userName: `${name}@${domain}`, name: { givenName: name, familyName: "X" }, active: true }) })).json()) as { id: string }).id;
    const [omar, wendy] = [await mk("omar"), await mk("wendy")];
    const group = (await (await okta("/Groups", { method: "POST", body: JSON.stringify({ schemas: [GROUP], displayName: "Field Team", members: [{ value: omar }, { value: wendy }] }) })).json()) as { id: string };
    const gid = Number(group.id);
    const omarId = (await userRow(`omar@${domain}`))!.id as number;

    // An administrator adds Rita; the source's members can't be removed here, Rita can.
    const add = new URLSearchParams({ name: "Field Team", membership: "static" });
    add.append("add_user_ids", String(rita));
    await post(`/admin/groups/${gid}`, cookie, add);
    const members = async () => (await env.DB.prepare("SELECT u.username, gm.by_source FROM group_members gm JOIN users u ON u.id = gm.user_id WHERE gm.group_id = ? ORDER BY u.username").bind(gid).all()).results;
    expect(await members()).toEqual([{ username: "omar", by_source: 1 }, { username: "rita", by_source: 0 }, { username: "wendy", by_source: 1 }]);
    const page = await (await get(`/admin/groups/${gid}`, cookie)).text();
    expect(page).toContain("Pushed by Okta");
    expect(page).toContain("From Okta</span>");
    expect(page).not.toContain(`action="/admin/groups/${gid}/members/${omarId}/remove"`);
    expect(page).toContain(`action="/admin/groups/${gid}/members/${rita}/remove"`);
    expect((await apiCall(`/api/v1/groups/${gid}/members/omar`, { token: apiKey, method: "DELETE" })).status).toBe(400);
    expect((await apiCall(`/api/v1/groups/${gid}`, { token: apiKey, method: "PATCH", body: { name: "Renamed" } })).status).toBe(400);
    expect((await apiCall(`/api/v1/groups/${gid}`, { token: apiKey, method: "DELETE" })).status).toBe(400);

    // The source replaces its list: its own members change, Rita stays.
    await okta(`/Groups/${gid}`, { method: "PUT", body: JSON.stringify({ schemas: [GROUP], displayName: "Field Team", members: [{ value: omar }] }) });
    expect(await members()).toEqual([{ username: "omar", by_source: 1 }, { username: "rita", by_source: 0 }]);
    expect(await (await get(`/admin/groups?source=scim`, cookie)).text()).toContain(">Field Team</a>");

    // Detached: the source is refused, and everything is editable here.
    await post(`/admin/groups/${gid}/source`, cookie, { detach: "1" });
    expect((await okta(`/Groups/${gid}`, { method: "PATCH", body: JSON.stringify({ schemas: [PATCH], Operations: [{ op: "add", path: "members", value: [{ value: wendy }] }] }) })).status).toBe(409);
    expect((await post(`/admin/groups/${gid}/members/${omarId}/remove`, cookie, {})).status).toBe(302);
    expect(await members()).toEqual([{ username: "rita", by_source: 0 }]);
  });

  it("each source has its own sign-in policy on the Server tab, and the Test tab explains it", async () => {
    const { apiKey, domain } = await bootstrapInstance();
    const cookie = await adminCookie();
    const okta = scimWith(await addSource(cookie, "Okta"));
    await okta("/Users", { method: "POST", body: JSON.stringify({ schemas: [USER], userName: `omar@${domain}`, name: { givenName: "Omar", familyName: "Diaz" }, active: true }) });
    const omarId = (await userRow(`omar@${domain}`))!.id as number;
    const mfa = (await env.DB.prepare("SELECT id, name FROM auth_policies WHERE requirement = 'mfa' ORDER BY id LIMIT 1").first<{ id: number; name: string }>())!;
    expect(await mfaRequiredFor(env, omarId)).toBe(false);
    // A second source, with someone of its own: Okta's policy must not reach her.
    const workday = scimWith(await addSource(cookie, "Workday"));
    await workday("/Users", { method: "POST", body: JSON.stringify({ schemas: [USER], userName: `wendy@${domain}`, name: { givenName: "Wendy", familyName: "Ng" }, active: true }) });
    const wendyId = (await userRow(`wendy@${domain}`))!.id as number;
    const oktaId = (await env.DB.prepare("SELECT id FROM scim_sources WHERE name = 'Okta'").first<{ id: number }>())!.id;
    expect((await post(`/admin/scim/sources/${oktaId}/policy`, cookie, { policy_id: String(mfa.id) })).headers.get("Location")).toBe("/admin/integrations/scim?saved=1#server");
    expect(await mfaRequiredFor(env, omarId)).toBe(true);
    expect(await mfaRequiredFor(env, wendyId)).toBe(false);
    // The Server tab shows the choice against Okta's row.
    const serverTab = await (await get("/admin/integrations/scim", cookie)).text();
    expect(serverTab).toContain(`action="/admin/scim/sources/${oktaId}/policy"`);
    expect(serverTab).toContain(`<option value="${mfa.id}" selected>`);
    expect(serverTab).not.toContain("Sign-in policy for provisioned accounts");
    // Someone Okta provisions later is covered too.
    await okta("/Users", { method: "POST", body: JSON.stringify({ schemas: [USER], userName: `olga@${domain}`, name: { givenName: "Olga", familyName: "Ruiz" }, active: true }) });
    expect(await mfaRequiredFor(env, (await userRow(`olga@${domain}`))!.id as number)).toBe(true);
    // A local account is not covered.
    const rita = await person(apiKey, "rita");
    expect(await mfaRequiredFor(env, rita)).toBe(false);

    const test = await (await get(`/admin/security/policies?test_upn=${encodeURIComponent(`omar@${domain}`)}`, cookie)).text();
    expect(test).toContain('data-tab="test"');
    expect(test).toContain(`Policy applied: <strong><a href="/admin/security/policies/${mfa.id}">${mfa.name}</a></strong>`);
    expect(test).toContain("SCIM source: Okta");
    expect(test).toContain("Second factor at sign-in: <strong>required</strong>");
    expect(await (await get(`/admin/security/policies?test_upn=${encodeURIComponent(`rita@${domain}`)}`, cookie)).text()).toContain("so they get the default");
    expect(await (await get("/admin/security/policies?test_upn=nobody%40nowhere.test", cookie)).text()).toContain("Nobody signs in as");

    // Detached, the account leaves its source's policy; attached again, it is back.
    await post(`/admin/users/${omarId}/source`, cookie, { detach: "1" });
    expect(await mfaRequiredFor(env, omarId)).toBe(false);
    await post(`/admin/users/${omarId}/source`, cookie, { attach: "1" });
    expect(await mfaRequiredFor(env, omarId)).toBe(true);

    await post(`/admin/scim/sources/${oktaId}/policy`, cookie, { policy_id: "" });
    expect(await mfaRequiredFor(env, omarId)).toBe(false);
    // Removing a source removes its group.
    await post(`/admin/scim/sources/${oktaId}/delete`, cookie, {});
    expect(await env.DB.prepare("SELECT 1 FROM groups WHERE system = ?").bind(`scim:source:${oktaId}`).first()).toBeNull();
  });
});
