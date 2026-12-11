import { SELF, env, createExecutionContext } from "cloudflare:test";
import { beforeEach, describe, expect, it } from "vitest";
import worker from "../src/index.js";
import { accessTeamDomain, logoutDestination } from "../src/lib/access-logout.js";
import { createSession } from "../src/lib/sessions.js";
import { apiCall, BASE, bootstrapInstance, resetDatabase } from "./helpers.js";

const FORM = { "Content-Type": "application/x-www-form-urlencoded" };
const TEAM = "empathetic-monitor.cloudflareaccess.com";

beforeEach(() => resetDatabase());

describe("logoutDestination", () => {
  it("is /login unless a team domain is set, then Access's logout with an encoded returnTo", () => {
    expect(logoutDestination({ ISSUER_URL: "https://idp.example.com" }, "https://idp.example.com/logout")).toBe("/login");
    const url = new URL(logoutDestination({ ISSUER_URL: "https://idp.example.com", CF_TEAM_DOMAIN: TEAM }, "https://idp.example.com/logout"));
    expect(url.origin + url.pathname).toBe(`https://${TEAM}/cdn-cgi/access/logout`);
    expect(url.searchParams.get("returnTo")).toBe("https://idp.example.com/login");
    expect(logoutDestination({ ISSUER_URL: "https://idp.example.com", CF_TEAM_DOMAIN: TEAM }, "x")).toContain("returnTo=https%3A%2F%2Fidp.example.com%2Flogin");
  });

  it("ignores a value that isn't a bare hostname", () => {
    expect(accessTeamDomain({ CF_TEAM_DOMAIN: `https://${TEAM}/` })).toBe(TEAM);
    for (const bad of ["", "evil.com/path?x=1", "javascript:alert(1)", "a b.com", "localhost"]) expect(accessTeamDomain({ CF_TEAM_DOMAIN: bad })).toBe("");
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
