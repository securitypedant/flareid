import type { Env } from "../env.js";
import { getSetting, setSetting } from "./settings.js";

/**
 * MCP access (routes/mcp.ts): the OAuth scope an MCP client asks for, and the
 * administrator's switch. On unless switched off under Integrations -> MCP:
 * while off, /mcp answers 404 and /authorize refuses the scope. (Before 4.23
 * it was off by default; an explicit "false" saved then still holds.)
 */
export const MCP_SCOPE = "mcp";

export async function isMcpEnabled(env: Env): Promise<boolean> {
  return (await getSetting(env, "mcp_enabled")) !== "false";
}

export async function setMcpEnabled(env: Env, on: boolean): Promise<void> {
  await setSetting(env, "mcp_enabled", on ? "true" : "false");
}

export const scopeHasMcp = (scope: string) => scope.split(/\s+/).includes(MCP_SCOPE);

/** The resource identifier (RFC 8707/9728) MCP clients bind their tokens to. */
export const mcpResource = (issuer: string) => `${issuer.replace(/\/$/, "")}/mcp`;

export interface McpClientGrant {
  client_id: string;
  client_name: string;
  upn: string;
  user_id: number;
  last_issued: string;
}

/** MCP clients holding live tokens, per person: what the Integrations -> MCP page lists. */
export async function listMcpClients(env: Env): Promise<McpClientGrant[]> {
  const now = new Date().toISOString();
  const { results } = await env.DB.prepare(
    `SELECT g.client_id, COALESCE(c.name, g.client_id) AS client_name, u.upn, u.id AS user_id, MAX(g.at) AS last_issued FROM (
       SELECT client_id, user_id, expires_at AS at FROM access_tokens WHERE expires_at > ? AND (' ' || scope || ' ') LIKE '% mcp %'
       UNION ALL
       SELECT client_id, user_id, created_at AS at FROM refresh_tokens WHERE revoked_at IS NULL AND (' ' || scope || ' ') LIKE '% mcp %'
     ) g JOIN users u ON u.id = g.user_id LEFT JOIN oauth_clients c ON c.client_id = g.client_id
     GROUP BY g.client_id, u.id ORDER BY last_issued DESC LIMIT 200`
  )
    .bind(now)
    .all<McpClientGrant>();
  return results;
}

/** Ends an MCP client's access: its mcp-scoped access tokens go, its refresh tokens are revoked. Returns how many people it was connected for. */
export async function revokeMcpClient(env: Env, clientId: string): Promise<number> {
  const people = (await listMcpClients(env)).filter((g) => g.client_id === clientId).length;
  await env.DB.batch([
    env.DB.prepare("DELETE FROM access_tokens WHERE client_id = ? AND (' ' || scope || ' ') LIKE '% mcp %'").bind(clientId),
    env.DB.prepare("UPDATE refresh_tokens SET revoked_at = ? WHERE client_id = ? AND revoked_at IS NULL AND (' ' || scope || ' ') LIKE '% mcp %'").bind(new Date().toISOString(), clientId),
  ]);
  return people;
}
