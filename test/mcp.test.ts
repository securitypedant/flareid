import { SELF, env } from "cloudflare:test";
import { beforeEach, describe, expect, it } from "vitest";
import { apiCall, BASE, bootstrapInstance, resetDatabase } from "./helpers.js";
import { sha256Hex } from "../src/lib/tokens.js";
import { setMcpEnabled } from "../src/lib/mcp-access.js";

beforeEach(() => resetDatabase());

async function tokenFor(upn: string, scope = "openid mcp"): Promise<string> {
  const user = (await env.DB.prepare("SELECT id FROM users WHERE upn = ?").bind(upn).first<{ id: number }>())!;
  const token = `tok-${crypto.randomUUID()}`;
  await env.DB.prepare("INSERT INTO access_tokens (token_hash, client_id, user_id, scope, expires_at, amr) VALUES (?, 'mcp-client', ?, ?, ?, '[\"pwd\",\"mfa\"]')")
    .bind(await sha256Hex(token), user.id, scope, new Date(Date.now() + 3600_000).toISOString())
    .run();
  return token;
}

const rpc = (token: string | null, body: unknown) =>
  SELF.fetch(`${BASE}/mcp`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream", ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: JSON.stringify(body),
  });

describe("MCP server", () => {
  it("is on by default (404 once switched off), and advertises its OAuth metadata", async () => {
    await bootstrapInstance();
    await setMcpEnabled(env, false);
    expect((await rpc(null, { jsonrpc: "2.0", id: 1, method: "ping" })).status).toBe(404);
    await env.DB.prepare("DELETE FROM idp_settings WHERE key = 'mcp_enabled'").run();
    const res = await rpc(null, { jsonrpc: "2.0", id: 1, method: "ping" });
    expect(res.status).toBe(401);
    expect(res.headers.get("WWW-Authenticate")).toContain('resource_metadata="');
    const meta = await (await SELF.fetch(`${BASE}/.well-known/oauth-protected-resource/mcp`)).json<{ resource: string; authorization_servers: string[]; scopes_supported: string[] }>();
    expect(meta.resource).toMatch(/\/mcp$/);
    expect(meta.scopes_supported).toEqual(["mcp"]);
    const as = await (await SELF.fetch(`${BASE}/.well-known/oauth-authorization-server`)).json<{ registration_endpoint: string; scopes_supported: string[] }>();
    expect(as.registration_endpoint).toMatch(/\/connect\/register$/);
    expect(as.scopes_supported).toContain("mcp");
  });

  it("initializes, lists tools by role, and runs a call as the person, audited under their name", async () => {
    await bootstrapInstance();
    await setMcpEnabled(env, true);
    const token = await tokenFor("admin@example.com");

    const init = await (await rpc(token, { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test", version: "1" } } })).json<{ result: { protocolVersion: string; capabilities: { tools: unknown } } }>();
    expect(init.result.protocolVersion).toBe("2025-06-18");
    expect(init.result.capabilities.tools).toBeTruthy();
    expect((await rpc(token, { jsonrpc: "2.0", method: "notifications/initialized" })).status).toBe(202);

    const list = await (await rpc(token, { jsonrpc: "2.0", id: 2, method: "tools/list" })).json<{ result: { tools: { name: string; inputSchema: { properties: Record<string, unknown> }; annotations: { readOnlyHint: boolean; destructiveHint: boolean } }[] } }>();
    const names = list.result.tools.map((t) => t.name);
    expect(names).toContain("get_users");
    expect(names).toContain("delete_users_by_username");
    expect(names.some((n) => n.startsWith("post_recovery") || n === "post_backup_restore")).toBe(false);
    expect(names).toContain("get_backup");
    expect(names).toContain("post_setup");
    expect(names).toContain("get_me");
    expect(list.result.tools.find((t) => t.name === "get_users")!.annotations.readOnlyHint).toBe(true);
    expect(list.result.tools.find((t) => t.name === "delete_users_by_username")!.annotations.destructiveHint).toBe(true);
    expect(Object.keys(list.result.tools.find((t) => t.name === "get_users_by_username")!.inputSchema.properties)).toContain("username");

    const call = await (await rpc(token, { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "get_users", arguments: {} } })).json<{ result: { isError: boolean; content: { text: string }[] } }>();
    expect(call.result.isError).toBe(false);
    expect(call.result.content[0]!.text).toContain("admin@example.com");
    const logged = await env.DB.prepare("SELECT actor_upn, actor_user_id FROM audit_log WHERE action = 'api.request' ORDER BY id DESC LIMIT 1").first<{ actor_upn: string; actor_user_id: number }>();
    expect(logged!.actor_upn).toContain("admin@example.com via MCP");
    expect(logged!.actor_user_id).not.toBeNull();
  });

  it("creates through the API's own validation and guards", async () => {
    await bootstrapInstance();
    await setMcpEnabled(env, true);
    const token = await tokenFor("admin@example.com");
    const created = await (await rpc(token, { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "post_users", arguments: { body: { given_name: "Ada", username: "ada", domain: "example.com", password: "user-password-123" } } } })).json<{ result: { isError: boolean } }>();
    expect(created.result.isError).toBe(false);
    expect(await env.DB.prepare("SELECT 1 FROM users WHERE upn = 'ada@example.com'").first()).not.toBeNull();
    // The console's "not on your own account" guard holds for MCP callers too.
    const self = await (await rpc(token, { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "delete_users_by_username", arguments: { username: "admin" } } })).json<{ result: { isError: boolean } }>();
    expect(self.result.isError).toBe(true);
    expect(await env.DB.prepare("SELECT 1 FROM users WHERE upn = 'admin@example.com'").first()).not.toBeNull();
  });

  it("refuses tokens without the mcp scope; gives someone without an admin role only their own account", async () => {
    const { apiKey } = await bootstrapInstance();
    await setMcpEnabled(env, true);
    expect((await rpc(await tokenFor("admin@example.com", "openid email"), { jsonrpc: "2.0", id: 1, method: "ping" })).status).toBe(403);
    await apiCall("/api/v1/users", { token: apiKey, body: { given_name: "Bob", username: "bob", domain: "example.com", password: "user-password-123", status: "active" } });
    const bob = await tokenFor("bob@example.com");
    const list = await (await rpc(bob, { jsonrpc: "2.0", id: 1, method: "tools/list" })).json<{ result: { tools: { name: string }[] } }>();
    const names = list.result.tools.map((t) => t.name);
    expect(names.length).toBeGreaterThan(5);
    expect(names.every((n) => /^(get|post|delete)_me(_|$)/.test(n))).toBe(true);
    const mine = await (await rpc(bob, { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "get_me", arguments: {} } })).json<{ result: { isError: boolean; content: { text: string }[] } }>();
    expect(mine.result.isError).toBe(false);
    expect(mine.result.content[0]!.text).toContain("bob@example.com");
    const sneaky = await (await rpc(bob, { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "get_users", arguments: {} } })).json<{ error?: { code: number } }>();
    expect(sneaky.error?.code).toBe(-32602);
    expect((await rpc("not-a-token", { jsonrpc: "2.0", id: 1, method: "ping" })).status).toBe(401);
  });

  it("dynamic registration accepts a native app's private-use redirect for a public client only", async () => {
    await bootstrapInstance();
    const reg = (body: Record<string, unknown>) => SELF.fetch(`${BASE}/connect/register`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    expect((await reg({ client_name: "Cursor", redirect_uris: ["cursor://anysphere.cursor-retrieval/oauth/user-flareid/callback"], token_endpoint_auth_method: "none", grant_types: ["authorization_code", "refresh_token"] })).status).toBe(201);
    expect((await reg({ client_name: "Bad", redirect_uris: ["cursor://x/cb"] })).status).toBe(400);
    expect((await reg({ client_name: "Bad", redirect_uris: ["javascript:alert(1)"], token_endpoint_auth_method: "none" })).status).toBe(400);
  });
});

describe("MCP OAuth, as a desktop client does it", () => {
  const REDIRECT = "http://127.0.0.1:33418/oauth/callback";
  const b64url = (bytes: ArrayBuffer) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");

  async function register(): Promise<string> {
    const res = await SELF.fetch(`${BASE}/connect/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ client_name: "Test MCP client", redirect_uris: [REDIRECT], token_endpoint_auth_method: "none", grant_types: ["authorization_code", "refresh_token"], response_types: ["code"] }),
    });
    expect(res.status).toBe(201);
    return (await res.json<{ client_id: string }>()).client_id;
  }

  async function authorize(clientId: string, verifier: string): Promise<URL> {
    const challenge = b64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
    const q = new URLSearchParams({ client_id: clientId, redirect_uri: REDIRECT, response_type: "code", scope: "mcp", state: "s1", code_challenge: challenge, code_challenge_method: "S256", resource: `${BASE}/mcp` });
    const page = await SELF.fetch(`${BASE}/authorize?${q}`, { redirect: "manual" });
    const flowId = /name="flow_id" value="([^"]*)"/.exec(await page.text())?.[1];
    expect(flowId).toBeTruthy();
    const login = await SELF.fetch(`${BASE}/login`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ flow_id: flowId!, upn: "admin@example.com", password: "test-admin-password-1" }).toString(),
      redirect: "manual",
    });
    let location = new URL(login.headers.get("Location")!, BASE);
    // A self-registered client is untrusted: the consent page names the MCP grant.
    if (location.pathname.startsWith("/consent/")) {
      const cookie = (login.headers.get("Set-Cookie") ?? "").split(",").map((c) => c.split(";")[0]).join("; ");
      const consent = await (await SELF.fetch(location, { headers: { Cookie: cookie } })).text();
      expect(consent).toContain("through MCP");
      const allow = await SELF.fetch(location, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded", Cookie: cookie, Origin: BASE }, body: "decision=allow", redirect: "manual" });
      location = new URL(allow.headers.get("Location")!, BASE);
    }
    return location;
  }

  it("register -> authorize (scope=mcp, PKCE, resource) -> consent -> token -> /mcp", async () => {
    await bootstrapInstance();
    await setMcpEnabled(env, true);
    const clientId = await register();
    const verifier = `v-${crypto.randomUUID()}-${crypto.randomUUID()}`;
    const back = await authorize(clientId, verifier);
    expect(back.origin + back.pathname).toBe(REDIRECT);
    const code = back.searchParams.get("code");
    expect(code, back.toString()).toBeTruthy();

    const tok = await SELF.fetch(`${BASE}/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "authorization_code", code: code!, redirect_uri: REDIRECT, client_id: clientId, code_verifier: verifier, resource: `${BASE}/mcp` }).toString(),
    });
    const tokens = await tok.json<{ access_token: string; scope: string }>();
    expect(tok.status, JSON.stringify(tokens)).toBe(200);
    expect(tokens.scope.split(" ")).toContain("mcp");

    const list = await (await rpc(tokens.access_token, { jsonrpc: "2.0", id: 1, method: "tools/list" })).json<{ result: { tools: unknown[] } }>();
    expect(list.result.tools.length).toBeGreaterThan(50);
  });

  it("refuses the mcp scope while MCP is switched off", async () => {
    await bootstrapInstance();
    await setMcpEnabled(env, false);
    const clientId = await register();
    const back = await authorize(clientId, `v-${crypto.randomUUID()}-${crypto.randomUUID()}`);
    expect(back.searchParams.get("error")).toBe("access_denied");
    expect(back.searchParams.get("error_description")).toMatch(/switched off/);
  });
});
