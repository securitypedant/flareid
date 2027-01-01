// Application icons: uploading one on the OIDC and SAML forms and through the
// API, where it shows for administrators and for people, the CSP allowance
// for an icon on another site, and the sweep of images nothing uses.
import { beforeEach, describe, expect, it } from "vitest";
import { SELF, env } from "cloudflare:test";
import { createSession } from "../src/lib/sessions.js";
import { purgeExpiredState } from "../src/lib/cleanup.js";
import { apiCall, BASE, bootstrapInstance, resetDatabase } from "./helpers.js";

beforeEach(resetDatabase);

const PNG = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==";
const SVG = `data:image/png;base64,${btoa('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>')}`;
const FORM = { "Content-Type": "application/x-www-form-urlencoded", Origin: BASE };
const get = (path: string, cookie: string) => SELF.fetch(`${BASE}${path}`, { headers: { Cookie: cookie }, redirect: "manual" });
const post = (path: string, cookie: string, body: Record<string, string>) =>
  SELF.fetch(`${BASE}${path}`, { method: "POST", headers: { ...FORM, Cookie: cookie }, body: new URLSearchParams(body).toString(), redirect: "manual" });
const adminId = async () => (await env.DB.prepare("SELECT id FROM users WHERE username = 'admin'").first<{ id: number }>())!.id;
const cookieFor = async (id: number) => (await createSession(env, id, ["pwd", "mfa"], new Request(BASE))).setCookie.split(";")[0]!;
const client = () => env.DB.prepare("SELECT id, client_id, logo_uri FROM oauth_clients WHERE name = 'Grafana'").first<{ id: number; client_id: string; logo_uri: string | null }>();
const assets = async () => (await env.DB.prepare("SELECT COUNT(*) AS n FROM brand_assets").first<{ n: number }>())!.n;
const OIDC = { name: "Grafana", redirect_uris: "https://grafana.example.com/cb", access_mode: "everyone" };
const SAML = { name: "Slack", entity_id: "https://slack.example.com", acs_urls: "https://slack.example.com/acs", nameid_format: "transient" };

describe("application icons", () => {
  it("sets an OIDC client's icon from an uploaded image, and shows it to administrators and people", async () => {
    await bootstrapInstance({ domain: "horizon.test" });
    const uid = await adminId();
    const cookie = await cookieFor(uid);
    expect(await (await get("/admin/clients/new", cookie)).text()).toContain("data-icon-field");
    expect((await post("/admin/clients", cookie, { ...OIDC, icon_data: PNG })).status).toBe(200);
    const row = (await client())!;
    expect(row.logo_uri).toMatch(/\/brand\/logo\/\d+-[0-9a-f]{16}\.png$/);
    const image = await SELF.fetch(`${BASE}${new URL(row.logo_uri!).pathname}`);
    expect(image.status).toBe(200);
    expect(image.headers.get("Content-Type")).toBe("image/png");

    await env.DB.prepare("INSERT INTO access_tokens (token_hash, client_id, user_id, scope, expires_at) VALUES ('t', ?, ?, 'openid', ?)").bind(row.client_id, uid, new Date(Date.now() + 60_000).toISOString()).run();
    await env.DB.prepare("INSERT INTO access_requests (user_id, target_type, target_id, created_at, updated_at) VALUES (?, 'oidc_app', ?, '2026-01-01', '2026-01-01')").bind(uid, row.id).run();
    for (const path of ["/admin/apps", `/admin/clients/${row.id}`, `/admin/clients/${row.id}?tab=access`, `/admin/users/${uid}`, "/admin/access", "/account/applications", "/account/access", "/account/security"]) {
      const res = await get(path, cookie);
      expect(res.status, path).toBe(200);
      expect(await res.text(), path).toContain(`<img src="${row.logo_uri}"`);
    }
  });

  it("keeps the icon on an unrelated save, replaces it, and removes it", async () => {
    await bootstrapInstance({ domain: "horizon.test" });
    const cookie = await cookieFor(await adminId());
    await post("/admin/clients", cookie, { ...OIDC, icon_data: PNG });
    const { id, logo_uri } = (await client())!;
    expect((await post(`/admin/clients/${id}`, cookie, { ...OIDC, icon_data: "", logo_uri: logo_uri! })).status).toBe(302);
    expect((await client())!.logo_uri).toBe(logo_uri);
    await post(`/admin/clients/${id}`, cookie, { ...OIDC, icon_data: PNG, logo_uri: "" });
    expect((await client())!.logo_uri).not.toBe(logo_uri);
    await post(`/admin/clients/${id}`, cookie, { ...OIDC, icon_data: "", logo_uri: "" });
    expect((await client())!.logo_uri || "").toBe("");
    // With none, the list shows the initial.
    expect(await (await get("/admin/apps", cookie)).text()).toContain('<span class="app-icon app-icon-sm" aria-hidden="true"><b>G</b></span>');
  });

  it("refuses what is not a PNG or JPEG, and an address that is not https", async () => {
    await bootstrapInstance({ domain: "horizon.test" });
    const cookie = await cookieFor(await adminId());
    expect((await post("/admin/clients", cookie, { ...OIDC, icon_data: SVG })).status).toBe(400);
    const http = await post("/admin/clients", cookie, { ...OIDC, logo_uri: "http://example.com/i.png" });
    expect(http.status).toBe(400);
    expect(await http.text()).toContain("must be an https URL");
    expect(await client()).toBeNull();
    expect(await assets()).toBe(0);
  });

  it("does the same for a SAML app", async () => {
    await bootstrapInstance({ domain: "horizon.test" });
    const cookie = await cookieFor(await adminId());
    expect((await post("/admin/saml", cookie, { ...SAML, icon_data: PNG })).status).toBe(302);
    const sp = () => env.DB.prepare("SELECT id, logo_uri FROM saml_service_providers").first<{ id: number; logo_uri: string | null }>();
    const { id, logo_uri } = (await sp())!;
    expect(logo_uri).toContain("/brand/logo/");
    expect(await (await get(`/admin/saml/${id}`, cookie)).text()).toContain(`<img src="${logo_uri}"`);
    await post(`/admin/saml/${id}`, cookie, { ...SAML, logo_uri: logo_uri! });
    expect((await sp())!.logo_uri).toBe(logo_uri);
    await post(`/admin/saml/${id}`, cookie, { ...SAML, logo_uri: "" });
    expect((await sp())!.logo_uri).toBeNull();
  });

  it("admits an icon on another site to the page's img-src, and nothing else its address might say", async () => {
    await bootstrapInstance({ domain: "horizon.test" });
    const cookie = await cookieFor(await adminId());
    await post("/admin/clients", cookie, { ...OIDC, logo_uri: "https://cdn.example.com/a;script-src *,b.png?v=1" });
    const csp = (await get("/admin/apps", cookie)).headers.get("Content-Security-Policy")!;
    expect(csp).toContain("img-src 'self' data: https://cdn.example.com/a%3Bscript-src%20*%2Cb.png;");
  });

  it("sets and clears icons through the API", async () => {
    const { apiKey } = await bootstrapInstance({ domain: "horizon.test" });
    await apiCall("/api/v1/clients", { token: apiKey, body: { name: "Grafana", redirect_uris: ["https://grafana.example.com/cb"], logo_uri: "https://cdn.example.com/g.png" } });
    const { client_id } = (await client())!;
    const one = `/api/v1/clients/${client_id}`;
    expect((await apiCall(one, { token: apiKey })).body.logo_uri).toBe("https://cdn.example.com/g.png");
    const put = await apiCall(`${one}/icon`, { token: apiKey, method: "PUT", body: { data: PNG } });
    expect(put.status).toBe(200);
    expect(put.body.logo_uri).toContain("/brand/logo/");
    expect((await apiCall(one, { token: apiKey, method: "PATCH", body: { name: "Grafana" } })).body.logo_uri).toBe(put.body.logo_uri);
    expect((await apiCall(one, { token: apiKey, method: "PATCH", body: { logo_uri: "http://x.example/i.png" } })).status).toBe(400);
    expect((await apiCall(`${one}/icon`, { token: apiKey, method: "DELETE" })).body.logo_uri).toBeNull();
    expect((await apiCall("/api/v1/clients/nope/icon", { token: apiKey, method: "PUT", body: { data: PNG } })).status).toBe(404);

    const sp = await apiCall("/api/v1/saml/service-providers", { token: apiKey, body: { entity_id: SAML.entity_id, acs_urls: [SAML.acs_urls], logo_uri: "https://cdn.example.com/s.png" } });
    const spOne = `/api/v1/saml/service-providers/${sp.body.id}`;
    expect((await apiCall(spOne, { token: apiKey })).body.logo_uri).toBe("https://cdn.example.com/s.png");
    expect((await apiCall(`${spOne}/icon`, { token: apiKey, method: "PUT", body: { data: PNG } })).body.logo_uri).toContain("/brand/logo/");
    expect((await apiCall(`${spOne}/icon`, { token: apiKey, method: "DELETE" })).body.logo_uri).toBeNull();
  });

  it("marks a form rendered with values not stored yet, so its Save starts active", async () => {
    await bootstrapInstance({ domain: "horizon.test" });
    const cookie = await cookieFor(await adminId());
    const marked = '<form method="POST" action="/admin/security/risk" data-unsaved>';
    expect(await (await get("/admin/security/risk", cookie)).text()).not.toContain(marked);
    expect(await (await post("/admin/security/risk/preview", cookie, {})).text()).toContain(marked);
  });

  it("sweeps uploaded images no app or brand uses, after an hour", async () => {
    const { apiKey } = await bootstrapInstance({ domain: "horizon.test" });
    const cookie = await cookieFor(await adminId());
    await post("/admin/clients", cookie, { ...OIDC, icon_data: PNG });
    await post("/admin/saml", cookie, { ...SAML, icon_data: PNG });
    await apiCall("/api/v1/branding/logo", { token: apiKey, method: "PUT", body: { data: PNG } });
    const { id } = (await client())!;
    await post(`/admin/clients/${id}`, cookie, { ...OIDC, icon_data: PNG });
    expect(await assets()).toBe(4);
    await purgeExpiredState(env);
    expect(await assets()).toBe(4);
    await purgeExpiredState(env, Date.now() + 2 * 60 * 60 * 1000);
    expect(await assets()).toBe(3);
    expect((await SELF.fetch(`${BASE}${new URL((await client())!.logo_uri!).pathname}`)).status).toBe(200);
  });
});
