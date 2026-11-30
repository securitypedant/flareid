import { z } from "@hono/zod-openapi";
import { registeredRoutes, type RouteSpec } from "../api/openapi.js";
import { hasScope, type ApiScope } from "./api-keys.js";

/**
 * MCP tools (routes/mcp.ts) are the provisioning API's operations, generated
 * from the same registry the OpenAPI spec is: one tool per operation, its
 * input schema built from the operation's path, query and body schemas, and
 * listed only when the caller's permissions pass the operation's gate. A tool
 * call runs the real API route in-process, so validation, guards, auditing
 * and the permission check are the API's own - this file only describes.
 */

type Route = RouteSpec & { params?: z.ZodObject };

/** Operations an AI client has no business calling. */
const EXCLUDED: { method: string; path: RegExp; why: string }[] = [
  { method: "*", path: /^\/api\/v1\/recovery\//, why: "break-glass, bootstrap token only" },
  { method: "post", path: /^\/api\/v1\/setup$/, why: "first-run setup" },
  { method: "*", path: /^\/api\/v1\/backup/, why: "a whole-database dump (hashes, sealed secrets) does not belong in a model's context" },
  { method: "put", path: /\/photo$/, why: "binary upload" },
];

export interface McpTool {
  name: string;
  title: string;
  description: string;
  inputSchema: Record<string, unknown>;
  annotations: { readOnlyHint: boolean; destructiveHint: boolean; idempotentHint: boolean; openWorldHint: boolean };
  route: Route;
}

/** GET /api/v1/users/{username}/apps/{client_id} -> get_users_by_username_apps_by_client_id */
export function toolName(r: Pick<RouteSpec, "method" | "path">): string {
  const parts = r.path
    .replace(/^\/api\/v1\/?/, "")
    .split("/")
    .filter(Boolean)
    .map((p) => (p.startsWith("{") ? `by_${p.slice(1, -1)}` : p.replace(/[^a-zA-Z0-9]+/g, "_")));
  return `${r.method}_${parts.join("_") || "root"}`.slice(0, 64);
}

function jsonSchema(schema: z.ZodType): Record<string, unknown> {
  try {
    const s = z.toJSONSchema(schema, { unrepresentable: "any", io: "input" }) as Record<string, unknown>;
    delete s.$schema;
    return s;
  } catch {
    return { type: "object" };
  }
}

function inputSchemaFor(r: Route): Record<string, unknown> {
  const properties: Record<string, unknown> = {};
  const required: string[] = [];
  for (const part of [r.params, r.query]) {
    if (!part) continue;
    const s = jsonSchema(part) as { properties?: Record<string, unknown>; required?: string[] };
    Object.assign(properties, s.properties ?? {});
    // Path parameters are always required; query fields keep their own optionality.
    if (part === r.params) required.push(...Object.keys(s.properties ?? {}));
    else required.push(...(s.required ?? []));
  }
  if (r.body) {
    properties.body = { ...jsonSchema(r.body), description: "The JSON request body." };
    required.push("body");
  }
  return { type: "object", properties, ...(required.length ? { required: [...new Set(required)] } : {}), additionalProperties: false };
}

const routePermitted = (r: Route, held: ApiScope[]) =>
  r.permission ? hasScope(held, r.permission) : r.permissionAnyOf?.length ? r.permissionAnyOf.some((p) => hasScope(held, p)) : false;

let cache: McpTool[] | null = null;
function allTools(): McpTool[] {
  if (cache) return cache;
  const seen = new Set<string>();
  cache = registeredRoutes
    .filter((r) => !EXCLUDED.some((x) => (x.method === "*" || x.method === r.method) && x.path.test(r.path)))
    .filter((r) => r.permission !== null)
    .map((r) => {
      let name = toolName(r);
      for (let i = 2; seen.has(name); i++) name = `${toolName(r).slice(0, 60)}_${i}`;
      seen.add(name);
      const perm = r.permission ?? r.permissionAnyOf?.join(" or ") ?? "";
      return {
        name,
        title: r.summary,
        description: [r.summary.replace(/\.?$/, "."), r.description ?? "", `Underlying API: ${r.method.toUpperCase()} ${r.path} (needs ${perm}).`].filter(Boolean).join("\n\n"),
        inputSchema: inputSchemaFor(r),
        annotations: {
          readOnlyHint: r.method === "get",
          destructiveHint: r.method === "delete",
          idempotentHint: r.method === "get" || r.method === "put" || r.method === "delete",
          openWorldHint: false,
        },
        route: r,
      } satisfies McpTool;
    });
  return cache;
}

/** The tools this caller may use: everything their permissions reach. */
export function toolsFor(held: ApiScope[]): McpTool[] {
  return allTools().filter((t) => routePermitted(t.route, held));
}

export function findTool(name: string, held: ApiScope[]): McpTool | undefined {
  return toolsFor(held).find((t) => t.name === name);
}

/** The API request a call becomes: path params substituted, the rest as query, body as JSON. */
export function requestFor(tool: McpTool, args: Record<string, unknown>, origin: string): Request {
  const r = tool.route;
  const path = r.path.replace(/\{([^}]+)\}/g, (_, n: string) => encodeURIComponent(String(args[n] ?? "")));
  const url = new URL(path, origin);
  const queryNames = r.query ? Object.keys((r.query as z.ZodObject).shape ?? {}) : [];
  for (const q of queryNames) {
    const v = args[q];
    if (v !== undefined && v !== null && v !== "") url.searchParams.set(q, String(v));
  }
  const hasBody = Boolean(r.body) && r.method !== "get";
  return new Request(url, {
    method: r.method.toUpperCase(),
    headers: hasBody ? { "Content-Type": "application/json" } : {},
    ...(hasBody ? { body: JSON.stringify(args.body ?? {}) } : {}),
  });
}
