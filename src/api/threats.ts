import { z } from "@hono/zod-openapi";
import { ServiceError } from "../services/context.js";
import { auditActor } from "../lib/api-auth.js";
import { logAudit } from "../lib/audit.js";
import { getClientIp } from "../lib/rate-limit.js";
import {
  activeBlocks,
  blockIp,
  enableSpectrumIpFirewall,
  enforcementStatus,
  findSuspects,
  getThreatSettings,
  investigateIp,
  isIp,
  normalizeThreatSettings,
  saveThreatSettings,
  syncEnforcement,
  THREAT_RULES,
  ThreatError,
  unblockIp,
} from "../lib/threats.js";
import { defineRoute, notFound, param, readJson } from "./openapi.js";

/**
 * Threats (lib/threats.ts): settings, suspect IPs, blocks and their push to
 * Cloudflare, and IP investigation.
 */

const Settings = z.record(z.string(), z.unknown()).openapi("ThreatSettings", {
  description: "enforcement (`challenge`: a WAF custom rule gives blocked IPs a Managed Challenge on FlareID's hostname; `block`: IP Access Rules block them on the zone), rules {ldap_scan|password_spray|failure_burst|api_key_guessing: {enabled, autoBlock, count, windowMinutes}}, autoBlockHours and defaultBlockHours (0 = permanent), allowlist (IPs and CIDRs never blocked). Omitted fields keep their current value.",
});
const Status = z.object({ at: z.string(), ok: z.boolean(), message: z.string(), zone: z.string().optional(), host: z.string().optional() }).nullable();
const Blocked = z.object({ ip: z.string(), reason: z.string(), source: z.string(), created_by: z.string().nullable(), created_at: z.string(), expires_at: z.string().nullable(), cf_rule_id: z.string().nullable() }).openapi("BlockedIp");

const toThreatError = (e: unknown) => {
  if (e instanceof ThreatError) throw new ServiceError(400, e.message);
  throw e;
};

defineRoute(
  { method: "get", path: "/api/v1/security/threats", tag: "Threats", permission: "security:read", summary: "Read the threat settings", description: "The settings, the rule catalogue, and the outcome of the last push to Cloudflare.", response: z.object({ settings: Settings, rules: z.array(z.object({ key: z.string(), label: z.string(), description: z.string() })), enforcement_status: Status }) },
  async (c) =>
    c.json({ settings: (await getThreatSettings(c.env)) as unknown as Record<string, unknown>, rules: THREAT_RULES.map((r) => ({ key: r.key, label: r.label, description: r.description })), enforcement_status: await enforcementStatus(c.env) })
);

defineRoute(
  { method: "put", path: "/api/v1/security/threats", tag: "Threats", permission: "security:write", summary: "Change the threat settings", description: "Merged over the current settings. Changing `enforcement` re-pushes the blocks to Cloudflare in the new form and removes the old one.", body: z.object({ settings: Settings }), response: z.object({ ok: z.literal(true), settings: Settings }) },
  async (c) => {
    const body = await readJson<{ settings?: Record<string, unknown> }>(c);
    const before = await getThreatSettings(c.env);
    const saved = await saveThreatSettings(c.env, normalizeThreatSettings({ ...before, ...(body.settings ?? {}) }, before));
    await logAudit(c.env, auditActor(c.get("apiActor")), "threat.settings_changed", "threats", { enforcement: saved.enforcement, auto_block: THREAT_RULES.filter((d) => saved.rules[d.key].autoBlock).map((d) => d.key), allowlist: saved.allowlist.length }, c.req.raw);
    if (saved.enforcement !== before.enforcement) c.executionCtx.waitUntil(syncEnforcement(c.env).catch(() => undefined));
    return c.json({ ok: true as const, settings: saved as unknown as Record<string, unknown> });
  }
);

defineRoute(
  {
    method: "get",
    path: "/api/v1/security/threats/suspects",
    tag: "Threats",
    permission: "security:read",
    summary: "List suspect IPs",
    description: "Source IPs matching an enabled rule, from the audit log: which rules and why, failures, accounts tried, services, first and last seen, successes from the same IP (a shared address when above 0), and whether it's blocked or allowlisted.",
    response: z.object({ suspects: z.array(z.object({ ip: z.string(), rules: z.array(z.object({ key: z.string(), label: z.string(), detail: z.string() })), failures: z.number(), accounts: z.number(), services: z.array(z.string()), first_seen: z.string(), last_seen: z.string(), successes: z.number(), blocked: z.boolean(), allowlisted_by: z.string().nullable() })) }),
  },
  async (c) =>
    c.json({ suspects: (await findSuspects(c.env)).map((s) => ({ ip: s.ip, rules: s.rules, failures: s.failures, accounts: s.accounts, services: s.services, first_seen: s.firstSeen, last_seen: s.lastSeen, successes: s.successes, blocked: s.blocked, allowlisted_by: s.allowlistedBy })) })
);

defineRoute(
  { method: "get", path: "/api/v1/security/blocked-ips", tag: "Threats", permission: "security:read", summary: "List blocked IPs", description: "Active blocks, newest first. `expires_at` null is permanent; `source` is `manual` or `auto:<rule>`.", response: z.object({ blocked: z.array(Blocked) }) },
  async (c) => c.json({ blocked: await activeBlocks(c.env) })
);

defineRoute(
  {
    method: "post",
    path: "/api/v1/security/blocked-ips",
    tag: "Threats",
    permission: "security:write",
    summary: "Block an IP or range",
    description: "An IPv4 address or CIDR (/8 or narrower), or an IPv6 address (blocks its /64) or CIDR (/32 or narrower). `hours` 0 or omitted is permanent. Refused for an allowlisted address or the caller's own. Pushed to Cloudflare straight after.",
    body: z.object({ ip: z.string(), reason: z.string().optional(), hours: z.number().min(0).max(24 * 365).optional() }),
    response: Blocked,
  },
  async (c) => {
    const body = await readJson<{ ip: string; reason?: string; hours?: number }>(c);
    const row = await blockIp(c.env, auditActor(c.get("apiActor")), { ip: String(body.ip ?? ""), reason: String(body.reason ?? ""), hours: body.hours ?? 0 }, getClientIp(c.req.raw), c.req.raw).catch(toThreatError);
    c.executionCtx.waitUntil(syncEnforcement(c.env).catch(() => undefined));
    return c.json(row);
  }
);

defineRoute(
  { method: "delete", path: "/api/v1/security/blocked-ips/{ip}", tag: "Threats", permission: "security:write", summary: "Unblock an IP or range", description: "The IP or CIDR as listed (URL-encode the slash: `203.0.113.0%2F24`).", errors: [404], response: z.object({ ok: z.literal(true) }) },
  async (c) => {
    const ip = param(c, "ip");
    if (!(await unblockIp(c.env, auditActor(c.get("apiActor")), ip, c.req.raw))) return notFound(c, `${ip} isn't blocked.`);
    c.executionCtx.waitUntil(syncEnforcement(c.env).catch(() => undefined));
    return c.json({ ok: true as const });
  }
);

defineRoute(
  { method: "post", path: "/api/v1/security/threats/sync", tag: "Threats", permission: "security:write", summary: "Push blocks to Cloudflare now", description: "Makes Cloudflare match the blocks (WAF custom rule or IP Access Rules) and reports the outcome. Also runs after every change.", response: Status },
  async (c) => c.json(await syncEnforcement(c.env))
);

defineRoute(
  { method: "post", path: "/api/v1/security/threats/spectrum/{app_id}/ip-firewall", tag: "Threats", permission: "security:write", summary: "Turn on IP Access Rules for a Spectrum app", description: "Block mode relies on it for LDAP: Spectrum ignores IP Access Rules until the app has `ip_firewall` on.", response: z.object({ ok: z.literal(true) }) },
  async (c) => {
    const id = param(c, "app_id");
    await enableSpectrumIpFirewall(c.env, id).catch((e: unknown) => {
      throw new ServiceError(502, `Cloudflare refused: ${e instanceof Error ? e.message : String(e)}`);
    });
    await logAudit(c.env, auditActor(c.get("apiActor")), "threat.spectrum_ip_firewall_enabled", id, undefined, c.req.raw);
    return c.json({ ok: true as const });
  }
);

defineRoute(
  {
    method: "get",
    path: "/api/v1/security/ips/{ip}",
    tag: "Threats",
    permission: "audit:read",
    summary: "Investigate an IP",
    description: "Reverse DNS (forward-confirmed or not), whois through RDAP (network, range, owner, abuse contact), Cloudflare's view when connected (ASN, network type, threat intelligence), what FlareID saw from it in the last 30 days, and whether it's blocked or allowlisted. External lookups are cached for a day; a failed one comes back as `{error}`.",
    response: z.record(z.string(), z.unknown()),
  },
  async (c) => {
    const ip = param(c, "ip");
    if (!isIp(ip)) throw new ServiceError(400, `"${ip}" isn't an IP address.`);
    return c.json((await investigateIp(c.env, ip)) as unknown as Record<string, unknown>);
  }
);
