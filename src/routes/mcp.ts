import { riskPolicyFor } from "../lib/risk.js";
import { Hono } from "hono";
import type { Env } from "../env.js";
import { api } from "../api/openapi.js";
import { withMcpCallToken, type ApiActor } from "../lib/api-auth.js";
import { accessFor } from "../lib/admin-roles.js";
import { grants } from "../lib/permissions.js";
import { isMcpEnabled, MCP_SCOPE, mcpResource, scopeHasMcp } from "../lib/mcp-access.js";
import { findTool, requestFor, toolsFor } from "../lib/mcp-tools.js";
import { sha256Hex } from "../lib/tokens.js";
import { VERSION } from "../version.js";

/**
 * FlareID's MCP server (Model Context Protocol, Streamable HTTP transport,
 * stateless: every POST /mcp is a self-contained JSON-RPC exchange, answered
 * with application/json - no SSE stream, no session).
 *
 * Authorization is FlareID's own OAuth: the client discovers this resource's
 * metadata (RFC 9728) from the 401, registers itself (RFC 7591), and sends
 * the person through /authorize with the "mcp" scope - sign-in, MFA, consent.
 * The access token it gets is checked here; each tool call then runs the
 * matching provisioning-API route in-process as that person, with their
 * administrator role's permissions (lib/mcp-tools.ts), audited under their
 * name.
 */

export const mcp = new Hono<{ Bindings: Env }>();

const PROTOCOL_VERSIONS = ["2025-06-18", "2025-03-26", "2024-11-05"];
const MAX_RESULT_CHARS = 200_000;

function resourceMetadata(env: Env) {
  const issuer = env.ISSUER_URL.replace(/\/$/, "");
  return {
    resource: mcpResource(issuer),
    authorization_servers: [issuer],
    scopes_supported: [MCP_SCOPE],
    bearer_methods_supported: ["header"],
    resource_name: `${env.APP_NAME || "FlareID"} administration`,
    resource_documentation: `${issuer}/docs/mcp`,
  };
}
// RFC 9728 3.1: at the root and suffixed with the resource's path.
mcp.get("/.well-known/oauth-protected-resource", (c) => c.json(resourceMetadata(c.env)));
mcp.get("/.well-known/oauth-protected-resource/mcp", (c) => c.json(resourceMetadata(c.env)));

function unauthorized(env: Env, description: string, status: 401 | 403 = 401) {
  const meta = `${env.ISSUER_URL.replace(/\/$/, "")}/.well-known/oauth-protected-resource/mcp`;
  return Response.json(
    { error: status === 401 ? "invalid_token" : "insufficient_scope", error_description: description },
    {
      status,
      headers: {
        "WWW-Authenticate": `Bearer resource_metadata="${meta}", scope="${MCP_SCOPE}"${status === 401 ? `, error="invalid_token"` : `, error="insufficient_scope"`}, error_description="${description.replace(/"/g, "'")}"`,
      },
    }
  );
}

/** The person behind a bearer token, if it is a live FlareID access token with the mcp scope. */
async function actorFor(env: Env, request: Request): Promise<ApiActor | Response> {
  const auth = request.headers.get("Authorization") ?? "";
  const token = /^Bearer\s+(.+)$/i.exec(auth)?.[1]?.trim();
  if (!token) return unauthorized(env, "Sign in to FlareID to use this MCP server.");
  const row = await env.DB.prepare(
    `SELECT t.user_id, t.scope, t.expires_at, t.client_id, u.upn, u.status, c.name AS client_name
       FROM access_tokens t JOIN users u ON u.id = t.user_id LEFT JOIN oauth_clients c ON c.client_id = t.client_id
      WHERE t.token_hash = ?`
  )
    .bind(await sha256Hex(token))
    .first<{ user_id: number; scope: string; expires_at: string; client_id: string; upn: string; status: string; client_name: string | null }>();
  if (!row || new Date(row.expires_at).getTime() <= Date.now()) return unauthorized(env, "The access token is unknown or expired.");
  if (!scopeHasMcp(row.scope)) return unauthorized(env, 'The access token was not issued for MCP (scope "mcp").', 403);
  if (row.status !== "active") return unauthorized(env, "The account is not active.");
  const access = await accessFor(env, row.user_id);
  if (!grants(access.perms, "signin")) return unauthorized(env, "This account is not allowed to sign in.", 403);
  // The risk engine's levels policy: personal tokens can be off at a level, and
  // admin tools follow the console setting - an assistant cannot "confirm it's
  // you", so anything short of "allow" leaves only the person's own tools.
  const { policy: risk } = await riskPolicyFor(env, row.user_id);
  if (risk && !risk.personalTokens) return unauthorized(env, "Your account's current risk level does not allow assistants or personal tokens.", 403);
  // Everyone gets their own account ("self" - the /api/v1/me tools);
  // administrators also get whatever their role allows.
  const scopes = [...(access.isAdmin && (!risk || risk.console === "allow") ? [...access.perms] : []), "self"] as ApiActor["scopes"];
  return { kind: "mcp", label: `${row.upn} via MCP (${row.client_name ?? row.client_id})`, scopes, userId: row.user_id };
}

type RpcRequest = { jsonrpc?: string; id?: string | number | null; method?: string; params?: Record<string, unknown> };
const rpcResult = (id: RpcRequest["id"], result: unknown) => ({ jsonrpc: "2.0", id: id ?? null, result });
const rpcError = (id: RpcRequest["id"], code: number, message: string) => ({ jsonrpc: "2.0", id: id ?? null, error: { code, message } });

async function handle(env: Env, ctx: Parameters<typeof api.fetch>[2], actor: ApiActor, msg: RpcRequest): Promise<object | null> {
  const isNotification = msg.id === undefined;
  if (typeof msg.method !== "string") return isNotification ? null : rpcError(msg.id, -32600, "Invalid request");
  if (isNotification) return null; // notifications/initialized, notifications/cancelled, ...
  switch (msg.method) {
    case "initialize": {
      const asked = String(msg.params?.protocolVersion ?? "");
      return rpcResult(msg.id, {
        protocolVersion: PROTOCOL_VERSIONS.includes(asked) ? asked : PROTOCOL_VERSIONS[0],
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: "flareid", title: `${env.APP_NAME || "FlareID"} administration`, version: VERSION },
        instructions:
          "Tools act on this FlareID identity provider for the signed-in person. Everyone gets their own account (the get_me, get_me_* and post_me_* tools: profile, groups, apps, sessions, sign-ins, factors, access requests); " +
          "administrators also get the operations their role allows - users, groups, applications (OIDC, SAML, LDAP), access reviews, security settings, backup and the audit log. " +
          "Each tool is one provisioning-API operation, and every call is audited under the person's name. " +
          "Read before you change: list or get first, then make the smallest change that does the job. Deletions cannot be undone.",
      });
    }
    case "ping":
      return rpcResult(msg.id, {});
    case "tools/list":
      return rpcResult(msg.id, {
        tools: toolsFor(actor.scopes).map(({ name, title, description, inputSchema, annotations }) => ({ name, title, description, inputSchema, annotations })),
      });
    case "tools/call": {
      const name = String(msg.params?.name ?? "");
      const tool = findTool(name, actor.scopes);
      if (!tool) return rpcError(msg.id, -32602, `Unknown tool: ${name}`);
      const args = (msg.params?.arguments ?? {}) as Record<string, unknown>;
      const req = requestFor(tool, args, env.ISSUER_URL || "https://flareid.invalid");
      const res = await withMcpCallToken(actor, async (token) => {
        const headers = new Headers(req.headers);
        headers.set("Authorization", `Bearer ${token}`);
        return api.fetch(new Request(req, { headers }), env, ctx);
      });
      let text = await res.text();
      if (text.length > MAX_RESULT_CHARS) text = `${text.slice(0, MAX_RESULT_CHARS)}\n... (truncated: narrow the request with paging or filters)`;
      let structured: unknown;
      try {
        structured = JSON.parse(text);
      } catch {
        /* not JSON */
      }
      return rpcResult(msg.id, {
        content: [{ type: "text", text: res.ok ? text : `HTTP ${res.status}: ${text}` }],
        ...(structured && typeof structured === "object" && !Array.isArray(structured) && res.ok ? { structuredContent: structured } : {}),
        isError: !res.ok,
      });
    }
    default:
      return rpcError(msg.id, -32601, `Method not found: ${msg.method}`);
  }
}

mcp.post("/mcp", async (c) => {
  if (!(await isMcpEnabled(c.env))) return c.json({ error: "not_found", message: "MCP is switched off on this FlareID (Admin -> Integrations -> MCP)." }, 404);
  // DNS-rebinding protection (MCP transport spec): a browser Origin must be this site's.
  const origin = c.req.header("Origin");
  if (origin && origin !== new URL(c.env.ISSUER_URL || c.req.url).origin) return c.json({ error: "forbidden", message: "Cross-origin MCP requests are not accepted." }, 403);
  const actor = await actorFor(c.env, c.req.raw);
  if (actor instanceof Response) return actor;

  let body: unknown;
  try {
    body = await c.req.json();
  } catch {
    return c.json(rpcError(null, -32700, "Parse error"), 400);
  }
  const batch = Array.isArray(body);
  const messages = (batch ? body : [body]) as RpcRequest[];
  const replies = (await Promise.all(messages.map((m) => handle(c.env, c.executionCtx, actor, m)))).filter((r): r is object => r !== null);
  // Only notifications or responses: accepted, nothing to say (Streamable HTTP).
  if (!replies.length) return c.body(null, 202);
  return c.json(batch ? replies : replies[0]);
});

// No server-initiated stream and no sessions to end.
mcp.on(["GET", "DELETE"], "/mcp", (c) => c.json({ error: "method_not_allowed", message: "This MCP server is stateless: POST JSON-RPC to /mcp." }, 405, { Allow: "POST" }));
