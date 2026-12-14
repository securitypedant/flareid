import { z } from "@hono/zod-openapi";
import { cancelAccessRequest, getAccessRequest, listAccessRequests, requestableApps, requestableGroups, requestAccess } from "../lib/access.js";
import { getUserGroupIds, getUserGroupNames } from "../lib/db.js";
import { listActiveSessionsForUser, revokeAllSessionsForUser } from "../lib/sessions.js";
import { signInHistory } from "../lib/signin-history.js";
import { logAudit } from "../lib/audit.js";
import { auditActor } from "../lib/api-auth.js";
import type { UserRow } from "../lib/types.js";
import { connectedApps } from "../services/users.js";
import { apiCtx } from "../services/context.js";
import { RequestSchema } from "./access.js";
import { defineRoute, notFound, param, readJson, type ApiContext } from "./openapi.js";
import { IdParam, UserSchema } from "./schemas.js";
import { FactorSchema, listFactors, selectUsers } from "./users.js";

/**
 * Self-service: what a person can see and do about their own account, for a
 * token that acts for them - an OAuth access token with the "account" scope,
 * or an MCP client (routes/mcp.ts), never an API key. permission "self" gates
 * every route here (openapi.ts / api-auth.ts requireSelf); each acts on the
 * token's own person and nobody else.
 */

async function me(c: ApiContext): Promise<UserRow | null> {
  const id = c.get("apiActor").userId;
  return id ? await c.env.DB.prepare("SELECT * FROM users WHERE id = ? AND status = 'active'").bind(id).first<UserRow>() : null;
}
const gone = (c: ApiContext) => notFound(c, "The account this token acts for no longer exists or is not active.");

defineRoute(
  { method: "get", path: "/api/v1/me", tag: "Me", permission: "self", summary: "Read my profile", errors: [404], response: UserSchema },
  async (c) => {
    const user = await me(c);
    if (!user) return gone(c);
    const [row] = await selectUsers(c.env, { id: user.id, limit: 1, offset: 0 });
    return c.json(row);
  }
);

defineRoute(
  {
    method: "get",
    path: "/api/v1/me/apps",
    tag: "Me",
    permission: "self",
    summary: "List my apps",
    description: "Apps holding tokens for me (OIDC), as on the Connected apps list.",
    errors: [404],
    response: z.object({ apps: z.array(z.object({ client_id: z.string(), name: z.string() })) }),
  },
  async (c) => {
    const user = await me(c);
    if (!user) return gone(c);
    return c.json({ apps: (await connectedApps(c.env, user.id)).map((a) => ({ client_id: a.client_id, name: a.name })) });
  }
);

defineRoute(
  { method: "get", path: "/api/v1/me/groups", tag: "Me", permission: "self", summary: "List my groups", errors: [404], response: z.object({ groups: z.array(z.string()) }) },
  async (c) => {
    const user = await me(c);
    if (!user) return gone(c);
    return c.json({ groups: await getUserGroupNames(c.env, user.id) });
  }
);

defineRoute(
  { method: "get", path: "/api/v1/me/factors", tag: "Me", permission: "self", summary: "List my second factors", description: "No secret material.", errors: [404], response: z.object({ factors: z.array(FactorSchema) }) },
  async (c) => {
    const user = await me(c);
    if (!user) return gone(c);
    return c.json({ factors: await listFactors(c.env, user) });
  }
);

const SessionSchema = z.object({ created_at: z.string(), last_seen_at: z.string(), ip: z.string().nullable(), user_agent: z.string().nullable() });

defineRoute(
  { method: "get", path: "/api/v1/me/sessions", tag: "Me", permission: "self", summary: "List my signed-in sessions", errors: [404], response: z.object({ sessions: z.array(SessionSchema) }) },
  async (c) => {
    const user = await me(c);
    if (!user) return gone(c);
    // Never the session id: it is what the cookie carries.
    return c.json({ sessions: (await listActiveSessionsForUser(c.env, user.id)).map((s) => ({ created_at: s.created_at, last_seen_at: s.last_seen_at, ip: s.ip, user_agent: s.user_agent })) });
  }
);

defineRoute(
  {
    method: "delete",
    path: "/api/v1/me/sessions",
    tag: "Me",
    permission: "self",
    summary: "Sign me out everywhere",
    description: "Ends every browser session of mine. The token making this call keeps working until it expires.",
    errors: [404],
    response: z.object({ ok: z.literal(true), revoked: z.number() }),
  },
  async (c) => {
    const user = await me(c);
    if (!user) return gone(c);
    const revoked = await revokeAllSessionsForUser(c.env, user.id);
    await logAudit(c.env, auditActor(c.get("apiActor")), "user.signed_out_everywhere", user.upn, { via: "api", revoked }, c.req.raw);
    return c.json({ ok: true as const, revoked });
  }
);

defineRoute(
  {
    method: "get",
    path: "/api/v1/me/sign-ins",
    tag: "Me",
    permission: "self",
    summary: "List my recent sign-ins",
    description: "Successful and failed sign-ins to my account, newest first - the Sign-in history on my Security page.",
    errors: [404],
    response: z.object({ sign_ins: z.array(z.object({ at: z.string(), ok: z.boolean(), method: z.string(), reason: z.string(), ip: z.string().nullable(), device: z.string() })) }),
  },
  async (c) => {
    const user = await me(c);
    if (!user) return gone(c);
    return c.json({ sign_ins: await signInHistory(c.env, user, 50) });
  }
);

defineRoute(
  {
    method: "get",
    path: "/api/v1/me/access/requests",
    tag: "Me",
    permission: "self",
    summary: "List my access requests",
    errors: [404],
    response: z.object({ requests: z.array(RequestSchema) }),
  },
  async (c) => {
    const user = await me(c);
    if (!user) return gone(c);
    return c.json({ requests: (await listAccessRequests(c.env, { userId: user.id, limit: 200 })).rows });
  }
);

defineRoute(
  {
    method: "get",
    path: "/api/v1/me/access/targets",
    tag: "Me",
    permission: "self",
    summary: "List what I can request",
    description: "Requestable groups and apps I'm not already in or assigned to - what the Request access page offers.",
    errors: [404],
    response: z.object({
      targets: z.array(z.object({ target_type: z.enum(["group", "oidc_app", "saml_app", "cfapp"]), id: z.number(), name: z.string(), description: z.string().optional() })),
    }),
  },
  async (c) => {
    const user = await me(c);
    if (!user) return gone(c);
    const [groups, apps] = await Promise.all([requestableGroups(c.env, user.id), getUserGroupIds(c.env, user.id).then((ids) => requestableApps(c.env, user.id, ids))]);
    return c.json({
      targets: [
        ...groups.map((g) => ({ target_type: "group" as const, id: g.id, name: g.name, ...(g.description ? { description: g.description } : {}) })),
        ...apps.map((a) => ({ target_type: a.target_type, id: a.id, name: a.name })),
      ],
    });
  }
);

defineRoute(
  {
    method: "post",
    path: "/api/v1/me/access/requests",
    tag: "Me",
    permission: "self",
    summary: "Request access",
    description: "Asks for a group or app from List what I can request; it goes to its approvers, exactly as from my Access page.",
    body: z.object({ target_type: z.enum(["group", "oidc_app", "saml_app", "cfapp"]), target_id: z.number().int(), reason: z.string().optional() }),
    status: 201,
    errors: [404, 409],
    response: z.object({ request: RequestSchema }),
  },
  async (c) => {
    const user = await me(c);
    if (!user) return gone(c);
    const body = await readJson<{ target_type: "group" | "oidc_app" | "saml_app" | "cfapp"; target_id: number; reason?: string }>(c);
    const request = await requestAccess({ ...apiCtx(c), selfId: user.id }, { type: body.target_type, id: Number(body.target_id) }, String(body.reason ?? ""));
    return c.json({ request: (await getAccessRequest(c.env, request.id))! }, 201);
  }
);

defineRoute(
  {
    method: "post",
    path: "/api/v1/me/access/requests/{id}/cancel",
    tag: "Me",
    permission: "self",
    summary: "Withdraw my access request",
    params: IdParam,
    errors: [404, 409],
    response: z.object({ request: RequestSchema }),
  },
  async (c) => {
    const user = await me(c);
    if (!user) return gone(c);
    const id = Number(param(c, "id"));
    const existing = await getAccessRequest(c.env, id);
    if (!existing || existing.user_id !== user.id) return notFound(c, `No access request ${id} of yours.`);
    await cancelAccessRequest({ ...apiCtx(c), selfId: user.id }, id);
    return c.json({ request: (await getAccessRequest(c.env, id))! });
  }
);
