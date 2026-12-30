import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { SELF, env } from "cloudflare:test";
import { apiCall, BASE, bootstrapInstance, resetDatabase } from "./helpers.js";
import { createSession } from "../src/lib/sessions.js";
import { cfOneClearCaches, getCfOne } from "../src/lib/cfone.js";
import { setSetting } from "../src/lib/settings.js";

beforeEach(async () => {
  await resetDatabase();
  cfOneClearCaches();
});
afterEach(() => vi.restoreAllMocks());

const realFetch = globalThis.fetch.bind(globalThis);

/** Stands in for dash.cloudflare.com (OAuth) and api.cloudflare.com; records every call. */
function stubCloudflare(api: (url: URL, method: string, body: any) => unknown) {
  const calls: { url: URL; method: string; body: any; form?: URLSearchParams }[] = [];
  let issued = 0;
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
    const method = init?.method ?? "GET";
    if (url.hostname === "dash.cloudflare.com") {
      const form = new URLSearchParams(String(init?.body ?? ""));
      calls.push({ url, method, body: undefined, form });
      if (url.pathname === "/oauth2/revoke") return new Response(null, { status: 200 });
      issued++;
      return Response.json({ access_token: `at-${issued}`, refresh_token: `rt-${issued}`, expires_in: 3600, token_type: "bearer" });
    }
    if (url.hostname === "api.cloudflare.com") {
      const body = init?.body ? JSON.parse(String(init.body)) : undefined;
      calls.push({ url, method, body });
      const result = api(url, method, body);
      return result instanceof Response ? result : Response.json({ success: true, errors: [], result });
    }
    return realFetch(input as RequestInfo, init);
  });
  return calls;
}

async function adminCookie(): Promise<string> {
  const admin = await env.DB.prepare("SELECT id FROM users WHERE username = 'admin'").first<{ id: number }>();
  return (await createSession(env, admin!.id, ["pwd", "mfa"], new Request(BASE))).setCookie.split(";")[0]!;
}

const accountsApi = (url: URL) => {
  if (url.pathname === "/client/v4/accounts") return [{ id: "acct-9", name: "Lab" }];
  if (url.pathname === "/client/v4/accounts/acct-9/access/organizations") return { auth_domain: "lab.cloudflareaccess.com" };
  return {};
};

async function connect(cookie: string) {
  const start = await SELF.fetch(`${BASE}/admin/integrations/cf-one/oauth/start`, { method: "POST", headers: { Cookie: cookie, Origin: BASE, "Content-Type": "application/x-www-form-urlencoded" }, body: "", redirect: "manual" });
  const auth = new URL(start.headers.get("Location")!);
  const back = await SELF.fetch(`${BASE}/admin/integrations/cf-one/oauth/callback?code=the-code&state=${auth.searchParams.get("state")}`, { headers: { Cookie: cookie }, redirect: "manual" });
  return { start, auth, back };
}

describe("Connect with Cloudflare (OAuth)", () => {
  it("sends the admin to Cloudflare with PKCE and the scopes, then stores the account, team and tokens", async () => {
    const { apiKey } = await bootstrapInstance();
    expect((await apiCall("/api/v1/integrations/cloudflare-one/oauth-client", { token: apiKey, method: "PUT", body: { client_id: "cf-client", client_secret: "cf-secret" } })).body.client_id).toBe("cf-client");
    const calls = stubCloudflare(accountsApi);
    const { start, auth, back } = await connect(await adminCookie());

    expect(start.status).toBe(302);
    expect(auth.origin + auth.pathname).toBe("https://dash.cloudflare.com/oauth2/auth");
    expect(auth.searchParams.get("response_type")).toBe("code");
    expect(auth.searchParams.get("client_id")).toBe("cf-client");
    expect(auth.searchParams.get("redirect_uri")).toBe(`${BASE}/admin/integrations/cf-one/oauth/callback`);
    expect(auth.searchParams.get("code_challenge_method")).toBe("S256");
    expect(auth.searchParams.get("scope")!.split(" ")).toEqual(expect.arrayContaining(["access-idp.write", "teams.write", "account-settings.read", "offline_access"]));

    expect(back.headers.get("Location")).toContain("connected=Lab");
    const token = calls.find((c) => c.url.pathname === "/oauth2/token")!.form!;
    expect(token.get("grant_type")).toBe("authorization_code");
    expect(token.get("code")).toBe("the-code");
    expect(token.get("client_secret")).toBe("cf-secret");
    expect(token.get("code_verifier")).toBeTruthy();

    cfOneClearCaches();
    const config = await getCfOne(env);
    expect(config).toMatchObject({ accountId: "acct-9", team: "lab", auth: "oauth", apiToken: "at-1" });
    const read = await apiCall("/api/v1/integrations/cloudflare-one", { token: apiKey, method: "GET" });
    expect(read.body).toMatchObject({ auth: "oauth", account_id: "acct-9", team: "lab", oauth_client_id: "cf-client" });
  });

  it("refreshes the access token when it is about to expire", async () => {
    const { apiKey } = await bootstrapInstance();
    await apiCall("/api/v1/integrations/cloudflare-one/oauth-client", { token: apiKey, method: "PUT", body: { client_id: "cf-client", client_secret: "cf-secret" } });
    const calls = stubCloudflare(accountsApi);
    await connect(await adminCookie());
    await setSetting(env, "cfone.oauth_expires", String(Date.now() - 1000));
    cfOneClearCaches();
    expect((await getCfOne(env))?.apiToken).toBe("at-2");
    const refresh = calls.filter((c) => c.url.pathname === "/oauth2/token")[1]!.form!;
    expect(refresh.get("grant_type")).toBe("refresh_token");
    expect(refresh.get("refresh_token")).toBe("rt-1");
  });

  it("refuses a replayed or forged state", async () => {
    const { apiKey } = await bootstrapInstance();
    await apiCall("/api/v1/integrations/cloudflare-one/oauth-client", { token: apiKey, method: "PUT", body: { client_id: "cf-client", client_secret: "cf-secret" } });
    stubCloudflare(accountsApi);
    const cookie = await adminCookie();
    const { auth } = await connect(cookie);
    const replay = await SELF.fetch(`${BASE}/admin/integrations/cf-one/oauth/callback?code=x&state=${auth.searchParams.get("state")}`, { headers: { Cookie: cookie }, redirect: "manual" });
    expect(replay.headers.get("Location")).toContain("error=");
    const forged = await SELF.fetch(`${BASE}/admin/integrations/cf-one/oauth/callback?code=x&state=made-up`, { headers: { Cookie: cookie }, redirect: "manual" });
    expect(forged.headers.get("Location")).toContain("error=");
  });

  it("names every requested scope in the set-up steps, and a refused one in the error", async () => {
    const { CF_OAUTH_SCOPES, CF_OAUTH_SCOPE_GROUPS } = await import("../src/lib/cf-oauth.js");
    const named = CF_OAUTH_SCOPE_GROUPS.flatMap((g) => g.scopes.map(([id]) => id));
    expect([...named].sort()).toEqual(CF_OAUTH_SCOPES.filter((s) => s !== "offline_access").sort());

    await bootstrapInstance({ domain: "horizon.test" });
    const cookie = await adminCookie();
    const why = "The OAuth 2.0 Client is not allowed to request scope 'access.write'.";
    const back = await SELF.fetch(`${BASE}/admin/integrations/cf-one/oauth/callback?error=invalid_scope&error_description=${encodeURIComponent(why)}`, { headers: { Cookie: cookie }, redirect: "manual" });
    const to = new URL(back.headers.get("Location")!, BASE);
    expect(to.searchParams.get("error")).toContain('add the scope "Access: Apps and Policies Write" (access.write)');
    // The page reopens the instructions, one scope per line with its id.
    const html = await (await SELF.fetch(to, { headers: { Cookie: cookie } })).text();
    expect(html).toContain('<details class="setup" open>');
    expect(html).toContain("<li>Access: Apps and Policies Write (<code>access.write</code>)</li>");
    const closed = await (await SELF.fetch(`${BASE}/admin/integrations/cf-one`, { headers: { Cookie: cookie } })).text();
    expect(closed).toContain('<details class="setup">');
  });

  it("disconnect revokes the refresh token and drops the OAuth connection", async () => {
    const { apiKey } = await bootstrapInstance();
    await apiCall("/api/v1/integrations/cloudflare-one/oauth-client", { token: apiKey, method: "PUT", body: { client_id: "cf-client", client_secret: "cf-secret" } });
    const calls = stubCloudflare(accountsApi);
    await connect(await adminCookie());
    expect((await apiCall("/api/v1/integrations/cloudflare-one/oauth", { token: apiKey, method: "DELETE" })).status).toBe(200);
    expect(calls.find((c) => c.url.pathname === "/oauth2/revoke")?.form?.get("token")).toBe("rt-1");
    cfOneClearCaches();
    const config = await getCfOne(env);
    expect(config?.auth).toBe("token");
    expect(config?.apiToken).toBe("");
  });
});

describe("POST /api/v1/integrations/cloudflare-one/access-login", () => {
  it("creates the OIDC client, the Zero Trust login method with SCIM, and the SCIM target; a re-run updates them", async () => {
    const { apiKey } = await bootstrapInstance();
    await apiCall("/api/v1/integrations/cloudflare-one", { token: apiKey, method: "PUT", body: { account_id: "acct-9", api_token: "tok", team: "lab", access_aud: "" } });
    const calls = stubCloudflare((url, method) => {
      if (url.pathname.endsWith("/access/identity_providers") && method === "POST") return { id: "idp-1", scim_config: { scim_base_url: "https://scim.test/scim/v2", secret: "scim-secret" } };
      if (url.pathname.endsWith("/access/identity_providers/idp-1") && method === "PUT") return { id: "idp-1", scim_config: { scim_base_url: "https://scim.test/scim/v2" } };
      return {};
    });

    const first = await apiCall("/api/v1/integrations/cloudflare-one/access-login", { token: apiKey, body: {} });
    expect(first.status).toBe(200);
    expect(first.body).toMatchObject({ created: true, idp_id: "idp-1", scim: "configured" });
    const sent = calls.find((c) => c.method === "POST" && c.url.pathname.endsWith("/identity_providers"))!.body;
    // Cloudflare refuses group_member_deprovision with automatic identity updates.
    expect(sent.scim_config).toMatchObject({ enabled: true, identity_update_behavior: "automatic", group_member_deprovision: false });
    expect(sent).toMatchObject({ type: "oidc", config: { client_id: first.body.client_id, auth_url: `${BASE}/authorize`, token_url: `${BASE}/token`, certs_url: `${BASE}/jwks.json` }, scim_config: { enabled: true } });
    const client = await env.DB.prepare("SELECT redirect_uris, client_secret_hash FROM oauth_clients WHERE client_id = ?").bind(first.body.client_id).first<{ redirect_uris: string; client_secret_hash: string }>();
    expect(JSON.parse(client!.redirect_uris)).toEqual(["https://lab.cloudflareaccess.com/cdn-cgi/access/callback"]);
    const target = await env.DB.prepare("SELECT endpoint, app_type, app_id FROM scim_targets WHERE name = 'Cloudflare Access'").first<{ endpoint: string; app_type: string | null; app_id: number | null }>();
    expect(target?.endpoint).toBe("https://scim.test/scim/v2");
    // The target is that client's provisioning, not a second app of the same name.
    const clientRow = await env.DB.prepare("SELECT id FROM oauth_clients WHERE client_id = ?").bind(first.body.client_id).first<{ id: number }>();
    expect(target).toMatchObject({ app_type: "oidc", app_id: clientRow!.id });

    const second = await apiCall("/api/v1/integrations/cloudflare-one/access-login", { token: apiKey, body: {} });
    expect(second.body).toMatchObject({ created: false, idp_id: "idp-1", client_id: first.body.client_id, scim: "kept" });
    expect(calls.some((c) => c.method === "PUT" && c.url.pathname.endsWith("/identity_providers/idp-1"))).toBe(true);
    const rotated = await env.DB.prepare("SELECT client_secret_hash FROM oauth_clients WHERE client_id = ?").bind(first.body.client_id).first<{ client_secret_hash: string }>();
    expect(rotated!.client_secret_hash).not.toBe(client!.client_secret_hash);
  });

  it("needs the team name", async () => {
    const { apiKey } = await bootstrapInstance();
    await apiCall("/api/v1/integrations/cloudflare-one", { token: apiKey, method: "PUT", body: { account_id: "acct-9", api_token: "tok", team: "", access_aud: "" } });
    expect((await apiCall("/api/v1/integrations/cloudflare-one/access-login", { token: apiKey, body: {} })).status).toBe(400);
  });
});
