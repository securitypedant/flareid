import { SELF, env, createExecutionContext } from "cloudflare:test";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import worker from "../src/index.js";
import { accessTeamDomain, logoutDestination } from "../src/lib/access-logout.js";
import { createSession } from "../src/lib/sessions.js";
import { apiCall, BASE, bootstrapInstance, resetDatabase } from "./helpers.js";

const FORM = { "Content-Type": "application/x-www-form-urlencoded" };
const TEAM = "empathetic-monitor.cloudflareaccess.com";

// Access answers the "would you come back here?" probe: yes (a redirect),
// except for the team in REFUSES, which answers as it does for a hostname
// that is not one of its applications.
const REFUSES = "strict-team.cloudflareaccess.com";
const realFetch = globalThis.fetch.bind(globalThis);
beforeEach(async () => {
  await resetDatabase();
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
    if (url.hostname.endsWith(".cloudflareaccess.com") && url.pathname === "/cdn-cgi/access/logout") {
      return url.hostname === REFUSES ? new Response("Invalid redirect URL", { status: 400 }) : new Response(null, { status: 302, headers: { Location: url.searchParams.get("returnTo") ?? "/" } });
    }
    return realFetch(input as RequestInfo, init);
  });
});
afterEach(() => vi.restoreAllMocks());

describe("logoutDestination", () => {
  const e = (extra: Record<string, string>) => ({ ...env, ISSUER_URL: "https://idp.example.com", ...extra }) as typeof env;
  it("is /login unless a team domain is set, then Access's logout with an encoded returnTo", async () => {
    expect(await logoutDestination(e({}), "https://idp.example.com/logout")).toBe("/login");
    const url = new URL(await logoutDestination(e({ CF_TEAM_DOMAIN: TEAM }), "https://idp.example.com/logout"));
    expect(url.origin + url.pathname).toBe(`https://${TEAM}/cdn-cgi/access/logout`);
    expect(url.searchParams.get("returnTo")).toBe("https://idp.example.com/login");
    expect(await logoutDestination(e({ CF_TEAM_DOMAIN: TEAM }), "x")).toContain("returnTo=https%3A%2F%2Fidp.example.com%2Flogin");
  });

  it("stays here, and frames Access's logout instead, when Access would refuse to come back", async () => {
    const { accessLogoutPlan } = await import("../src/lib/access-logout.js");
    expect(await accessLogoutPlan(e({ CF_TEAM_DOMAIN: REFUSES }), "https://idp.example.com/logout")).toEqual({ next: "/login", frame: `https://${REFUSES}/cdn-cgi/access/logout` });
    expect(await logoutDestination(e({ CF_TEAM_DOMAIN: REFUSES }), "https://idp.example.com/logout")).toBe("/login");
    // Signing out shows the interstitial with that frame, then goes to /login - never to Access's error page.
    const ctx = createExecutionContext();
    const res = await worker.fetch(new Request(`${BASE}/logout`, { method: "POST", headers: { ...FORM, Origin: BASE } }), e({ CF_TEAM_DOMAIN: REFUSES, ISSUER_URL: BASE }), ctx);
    const html = await res.text();
    expect(res.status).toBe(200);
    expect(html).toContain(`<iframe src="https://${REFUSES}/cdn-cgi/access/logout"`);
    expect(html).toContain('data-next="/login"');
  });

  it("ignores a value that isn't a bare hostname", () => {
    expect(accessTeamDomain({ CF_TEAM_DOMAIN: `https://${TEAM}/` })).toBe(TEAM);
    for (const bad of ["", "evil.com/path?x=1", "javascript:alert(1)", "a b.com", "localhost"]) expect(accessTeamDomain({ CF_TEAM_DOMAIN: bad })).toBe("");
  });
});

describe("switching it on in FlareID (API and console)", () => {
  it("PUT /api/v1/integrations/cloudflare-one/access-logout turns it on and off without touching the rest", async () => {
    const { apiKey } = await bootstrapInstance();
    expect((await apiCall("/api/v1/integrations/cloudflare-one/access-logout", { token: apiKey, method: "PUT", body: { enabled: true } })).status).toBe(400);
    expect((await apiCall("/api/v1/integrations/cloudflare-one/access-logout", { token: apiKey, method: "PUT", body: { enabled: true, team: "https://x.cloudflareaccess.com" } })).status).toBe(400);
    const on = await apiCall("/api/v1/integrations/cloudflare-one/access-logout", { token: apiKey, method: "PUT", body: { enabled: true, team: "empathetic-monitor" } });
    expect(on.status).toBe(200);
    expect(on.body.logout_url).toBe(`https://${TEAM}/cdn-cgi/access/logout`);
    expect((await apiCall("/api/v1/integrations/cloudflare-one", { token: apiKey, method: "GET" })).body.access_logout).toBe(true);

    const uid = (await env.DB.prepare("SELECT id FROM users WHERE username = 'admin'").first<{ id: number }>())!.id;
    const { setCookie } = await createSession(env, uid, ["pwd", "mfa"], new Request(BASE));
    const out = await SELF.fetch(`${BASE}/logout`, { method: "POST", headers: { ...FORM, Cookie: setCookie.split(";")[0]!, Origin: BASE }, redirect: "manual" });
    expect(new URL(out.headers.get("Location")!).host).toBe(TEAM);

    const off = await apiCall("/api/v1/integrations/cloudflare-one/access-logout", { token: apiKey, method: "PUT", body: { enabled: false } });
    expect(off.body.logout_url).toBe("");
    expect(off.body.team).toBe("empathetic-monitor");
    const { setCookie: c2 } = await createSession(env, uid, ["pwd", "mfa"], new Request(BASE));
    const out2 = await SELF.fetch(`${BASE}/logout`, { method: "POST", headers: { ...FORM, Cookie: c2.split(";")[0]!, Origin: BASE }, redirect: "manual" });
    expect(out2.headers.get("Location")).toBe("/login");
  });

  it("the Cloudflare One page shows the switch and saves it with the team name", async () => {
    await bootstrapInstance();
    const uid = (await env.DB.prepare("SELECT id FROM users WHERE username = 'admin'").first<{ id: number }>())!.id;
    const cookie = (await createSession(env, uid, ["pwd", "mfa"], new Request(BASE))).setCookie.split(";")[0]!;
    const page = await (await SELF.fetch(`${BASE}/admin/integrations/cf-one`, { headers: { Cookie: cookie } })).text();
    expect(page).toContain("Sign people out of Cloudflare Access too");
    const noTeam = await SELF.fetch(`${BASE}/admin/integrations/cf-one`, { method: "POST", headers: { ...FORM, Cookie: cookie, Origin: BASE }, body: "account_id=&team=&access_aud=&access_logout=1", redirect: "manual" });
    expect(noTeam.headers.get("Location")).toContain("error=");
    const saved = await SELF.fetch(`${BASE}/admin/integrations/cf-one`, { method: "POST", headers: { ...FORM, Cookie: cookie, Origin: BASE }, body: "account_id=&team=empathetic-monitor&access_aud=&access_logout=1", redirect: "manual" });
    expect(saved.headers.get("Location")).toContain("saved=1");
    expect(await logoutDestination(env, BASE)).toContain(`https://${TEAM}/cdn-cgi/access/logout`);
  });
});

describe("POST /logout with CF_TEAM_DOMAIN", () => {
  async function signedIn() {
    const uid = (await env.DB.prepare("SELECT id FROM users WHERE username = 'admin'").first<{ id: number }>())!.id;
    const { setCookie, sessionId } = await createSession(env, uid, ["pwd", "mfa"], new Request(BASE));
    return { cookie: setCookie.split(";")[0]!, sessionId };
  }
  const logout = (cookie: string, team?: string) =>
    worker.fetch(new Request(`${BASE}/logout`, { method: "POST", headers: { ...FORM, Cookie: cookie, Origin: BASE }, redirect: "manual" }), { ...env, ...(team ? { CF_TEAM_DOMAIN: team } : {}) } as typeof env, createExecutionContext());

  it("unset: unchanged - straight to /login", async () => {
    await bootstrapInstance();
    const { cookie } = await signedIn();
    const res = await logout(cookie);
    expect(res.status).toBe(302);
    expect(res.headers.get("Location")).toBe("/login");
  });

  it("set: revokes the session, clears cookies, then redirects through Access back to /login", async () => {
    await bootstrapInstance();
    const { cookie, sessionId } = await signedIn();
    const res = await logout(cookie, TEAM);
    expect(res.status).toBe(302);
    const to = new URL(res.headers.get("Location")!);
    expect(to.host).toBe(TEAM);
    expect(to.pathname).toBe("/cdn-cgi/access/logout");
    expect(to.searchParams.get("returnTo")).toBe(`${BASE}/login`);
    expect(res.headers.get("Set-Cookie") ?? "").toMatch(/flareid_session=;|Max-Age=0/);
    expect((await env.DB.prepare("SELECT revoked_at FROM sessions WHERE id = ?").bind(sessionId).first<{ revoked_at: string | null }>())!.revoked_at).not.toBeNull();
  });

  it("set, with front-channel apps: the iframes run first, then the page navigates to Access's logout", async () => {
    const { apiKey } = await bootstrapInstance();
    await apiCall("/api/v1/clients", { token: apiKey, body: { name: "App", client_id: "app", client_secret: "s".repeat(32), redirect_uris: ["https://app.test/cb"], frontchannel_logout_uri: "https://app.test/fcl", access_mode: "everyone" } });
    const { cookie } = await signedIn();
    await SELF.fetch(`${BASE}/authorize?response_type=code&client_id=app&redirect_uri=${encodeURIComponent("https://app.test/cb")}&scope=openid&state=s&nonce=n`, { headers: { Cookie: cookie }, redirect: "manual" });
    const res = await logout(cookie, TEAM);
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain('<iframe src="https://app.test/fcl');
    const next = /data-next="([^"]+)"/.exec(html)![1]!.replace(/&amp;/g, "&");
    expect(next).toBe(`https://${TEAM}/cdn-cgi/access/logout?returnTo=${encodeURIComponent(`${BASE}/login`)}`);
  });
});
