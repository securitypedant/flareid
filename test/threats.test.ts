import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { SELF, env } from "cloudflare:test";
import { apiCall, BASE, bootstrapInstance, resetDatabase } from "./helpers.js";
import { createSession } from "../src/lib/sessions.js";
import { auditOutcome, logAudit, logAuditRaw } from "../src/lib/audit.js";
import { cfOneClearCaches, saveCfOne } from "../src/lib/cfone.js";
import { bareIp, blockKey, findSuspects, ipInCidr, isIpBlocked, reverseName, runThreatSweep, saveThreatSettings, syncEnforcement, threatClearCaches, wafExpression } from "../src/lib/threats.js";
// @ts-expect-error vite ?raw import
import migration from "../migrations/0066_threats.sql?raw";

beforeEach(async () => {
  await resetDatabase();
  cfOneClearCaches();
  threatClearCaches();
  await env.SESSIONS_KV.delete("threat:blocked");
});
afterEach(() => vi.restoreAllMocks());

const ldapFail = (ip: string, dn: string) => logAuditRaw(env, null, "ldap.bind.failed", dn, { reason: "bad_dn" }, { ip, userAgent: "ldap:unbound" });

async function adminCookie(): Promise<string> {
  const id = (await env.DB.prepare("SELECT id FROM users WHERE username = 'admin'").first<{ id: number }>())!.id;
  return (await createSession(env, id, ["pwd", "mfa"], new Request(BASE))).setCookie.split(";")[0]!;
}

const realFetch = globalThis.fetch.bind(globalThis);
function stub(handler: (url: URL, init?: RequestInit) => unknown) {
  const calls: { method: string; url: string; body: any }[] = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
    if (!["api.cloudflare.com", "cloudflare-dns.com", "rdap.org"].includes(url.hostname)) return realFetch(input as RequestInfo, init);
    calls.push({ method: init?.method ?? "GET", url: url.pathname + url.search, body: init?.body ? JSON.parse(String(init.body)) : undefined });
    const out = handler(url, init);
    return out instanceof Response ? out : Response.json(out);
  });
  return calls;
}

describe("outcomes", () => {
  it("classifies actions, and the migration's SQL agrees with the code", async () => {
    const cases: [string, string][] = [
      ["ldap.bind.failed", "failure"], ["login.failed", "failure"], ["login.denied_user_risk", "failure"], ["login.rate_limited", "failure"],
      ["api.auth_failed", "failure"], ["oauth.refresh_token_reuse", "failure"], ["federation.no_account", "failure"], ["scim.sync_batch_errors", "failure"],
      ["saml.request_rejected", "failure"], ["user.security_questions_refused", "failure"],
      ["login.success", "success"], ["ldap.bind.success", "success"], ["saml.assertion_issued", "success"], ["oauth.consent_granted", "success"],
      ["oauth.client_credentials", "success"], ["user.password_reset_completed", "success"], ["admin.step_up", "success"],
      ["user.created", "info"], ["group.updated", "info"], ["threat.block_added", "info"], ["ldap.session.open", "info"], ["settings.changed", "info"],
    ];
    for (const [action, want] of cases) expect(auditOutcome(action), action).toBe(want);
    // Write the actions as old rows (no outcome yet), then run the migration's UPDATEs over them.
    for (const [action] of cases) await env.DB.prepare("INSERT INTO audit_log (at, action, outcome) VALUES (?, ?, 'info')").bind(new Date().toISOString(), action).run();
    for (const stmt of migration.split(";").map((x: string) => x.replace(/--.*$/gm, "").trim()).filter((x: string) => x.startsWith("UPDATE"))) await env.DB.prepare(stmt).run();
    const { results } = await env.DB.prepare("SELECT action, outcome FROM audit_log").all<{ action: string; outcome: string }>();
    for (const r of results) expect(r.outcome, r.action).toBe(auditOutcome(r.action));
  });

  it("new rows carry their outcome; the log filters by outcome and by IP across stored ports", async () => {
    const { apiKey } = await bootstrapInstance();
    await ldapFail("35.206.133.206:2222", "cn=a");
    await ldapFail("35.206.133.206:3333", "cn=b");
    await ldapFail("198.51.100.1", "cn=c");
    await logAuditRaw(env, null, "ldap.session.open", undefined, undefined, { ip: "35.206.133.206", userAgent: null });
    const fails = await apiCall("/api/v1/audit?outcome=failure&ip=35.206.133.206", { token: apiKey });
    expect(fails.body.total).toBe(2);
    expect(fails.body.entries.every((e: any) => e.outcome === "failure")).toBe(true);
    expect((await apiCall("/api/v1/audit?ip=35.206.133.206", { token: apiKey })).body.total).toBe(3);
    const page = await (await SELF.fetch(`${BASE}/admin/audit?outcome=failure`, { headers: { Cookie: await adminCookie() } })).text();
    expect(page).toContain("Failures by service");
    expect(page).toContain('href="/admin/ip/35.206.133.206"');
    expect(page).toContain("badge-disabled\">Failure");
  });
});

describe("IP helpers", () => {
  it("strips ports, keys blocks, matches ranges and names reverse lookups", () => {
    expect(bareIp("35.206.133.206:2222")).toBe("35.206.133.206");
    expect(bareIp("[2001:db8::1]:636")).toBe("2001:db8::1");
    expect(bareIp("2001:db8::1")).toBe("2001:db8::1");
    expect(bareIp("unknown")).toBeNull();
    expect(blockKey("203.0.113.7")).toBe("203.0.113.7");
    expect(blockKey("2001:db8:1:2:3:4:5:6")).toBe("2001:db8:1:2::/64");
    expect(blockKey("203.0.113.0/24")).toBe("203.0.113.0/24");
    expect(blockKey("10.0.0.0/4")).toBeNull();
    expect(blockKey("not-an-ip")).toBeNull();
    expect(ipInCidr("203.0.113.99", "203.0.113.0/24")).toBe(true);
    expect(ipInCidr("203.0.114.1", "203.0.113.0/24")).toBe(false);
    expect(ipInCidr("2001:db8:1:2:ffff::1", "2001:db8:1:2::/64")).toBe(true);
    expect(reverseName("192.0.2.5")).toBe("5.2.0.192.in-addr.arpa");
    expect(reverseName("2001:db8::1")).toBe("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa");
    const { expression, included } = wafExpression("idp.test", ["192.0.2.1", "2001:db8::/64"]);
    expect(expression).toBe('(http.host eq "idp.test" and ip.src in {192.0.2.1 2001:db8::/64})');
    expect(included).toBe(2);
    expect(wafExpression("idp.test", Array.from({ length: 400 }, (_, i) => `198.51.${i >> 8}.${i & 255}`)).included).toBeLessThan(400);
  });
});

describe("suspects and blocks", () => {
  it("finds LDAP probing and spraying, flags shared IPs", async () => {
    await bootstrapInstance();
    for (let i = 0; i < 12; i++) await ldapFail(`35.206.133.206:${2000 + i}`, `cn=random${i}`);
    for (let i = 0; i < 6; i++) await logAuditRaw(env, null, "login.failed", `user${i}@x.test`, undefined, { ip: "203.0.113.9", userAgent: "UA" });
    await logAuditRaw(env, null, "login.success", "real@x.test", undefined, { ip: "203.0.113.9", userAgent: "UA" });
    const sus = await findSuspects(env);
    const ldap = sus.find((x) => x.ip === "35.206.133.206")!;
    expect(ldap.rules.map((r) => r.key)).toContain("ldap_scan");
    expect(ldap.rules.find((r) => r.key === "ldap_scan")!.detail).toContain("12 failed LDAP binds");
    expect(ldap.rules.find((r) => r.key === "ldap_scan")!.detail).toContain("malformed or unknown DN");
    expect(ldap.accounts).toBe(12);
    const spray = sus.find((x) => x.ip === "203.0.113.9")!;
    expect(spray.rules.map((r) => r.key)).toEqual(["password_spray"]);
    expect(spray.successes).toBe(1);
  });

  it("blocks and unblocks through the API; refuses your own IP and the allowlist; LDAP sees it", async () => {
    const { apiKey } = await bootstrapInstance();
    const own = await SELF.fetch(`${BASE}/api/v1/security/blocked-ips`, { method: "POST", headers: { Authorization: `Bearer ${apiKey}`, "Content-Type": "application/json", "CF-Connecting-IP": "198.51.100.200" }, body: JSON.stringify({ ip: "198.51.100.200" }) });
    expect(own.status).toBe(400);
    expect(((await own.json()) as { message?: string; error?: string }).message ?? "").toContain("your own address");
    await saveThreatSettings(env, { allowlist: ["192.0.2.0/24"] });
    expect((await apiCall("/api/v1/security/blocked-ips", { token: apiKey, body: { ip: "192.0.2.10" } })).status).toBe(400);
    const v6 = await apiCall("/api/v1/security/blocked-ips", { token: apiKey, body: { ip: "2001:db8:aa:bb::5", reason: "scanner", hours: 24 } });
    expect(v6.status).toBe(200);
    expect(v6.body.ip).toBe("2001:db8:aa:bb::/64");
    expect(v6.body.expires_at).not.toBeNull();
    const v4 = await apiCall("/api/v1/security/blocked-ips", { token: apiKey, body: { ip: "35.206.133.206", reason: "LDAP probing" } });
    expect(v4.body.expires_at).toBeNull();
    threatClearCaches();
    expect(await isIpBlocked(env, "35.206.133.206")).toBe(true);
    expect(await isIpBlocked(env, "2001:db8:aa:bb:1::9")).toBe(true);
    expect(await isIpBlocked(env, "35.206.133.207")).toBe(false);
    expect((await apiCall("/api/v1/security/blocked-ips", { token: apiKey })).body.blocked).toHaveLength(2);
    expect((await apiCall(`/api/v1/security/blocked-ips/${encodeURIComponent("35.206.133.206")}`, { token: apiKey, method: "DELETE" })).status).toBe(200);
    expect((await apiCall(`/api/v1/security/blocked-ips/${encodeURIComponent("35.206.133.206")}`, { token: apiKey, method: "DELETE" })).status).toBe(404);
    threatClearCaches();
    expect(await isIpBlocked(env, "35.206.133.206")).toBe(false);
    const actions = (await env.DB.prepare("SELECT action FROM audit_log WHERE action LIKE 'threat.%' ORDER BY id").all<{ action: string }>()).results.map((r) => r.action);
    expect(actions).toEqual(["threat.block_added", "threat.block_added", "threat.block_removed"]);
  });

  it("auto-blocks only with the rule's auto-block on, never a shared IP, and lifts lapsed blocks", async () => {
    await bootstrapInstance();
    for (let i = 0; i < 12; i++) await ldapFail("35.206.133.206", `cn=r${i}`);
    for (let i = 0; i < 12; i++) await ldapFail("35.206.1.1", `cn=s${i}`);
    await logAuditRaw(env, null, "ldap.bind.success", "svc", undefined, { ip: "35.206.1.1", userAgent: null });
    expect((await runThreatSweep(env)).autoBlocked).toBe(0);
    await saveThreatSettings(env, { rules: { ldap_scan: { autoBlock: true } }, autoBlockHours: 1 });
    expect((await runThreatSweep(env)).autoBlocked).toBe(1);
    const row = await env.DB.prepare("SELECT * FROM blocked_ips").first<{ ip: string; source: string; expires_at: string }>();
    expect(row).toMatchObject({ ip: "35.206.133.206", source: "auto:ldap_scan" });
    await env.DB.prepare("UPDATE blocked_ips SET expires_at = ?").bind(new Date(Date.now() - 1000).toISOString()).run();
    await saveThreatSettings(env, { rules: { ldap_scan: { autoBlock: false } } });
    expect((await runThreatSweep(env)).expired).toBe(1);
    expect(await env.DB.prepare("SELECT COUNT(*) AS n FROM blocked_ips").first<{ n: number }>()).toEqual({ n: 0 });
  });
});

describe("Cloudflare enforcement", () => {
  const CF = { accountId: "acct-1", apiToken: "tok-1", team: "", accessAud: "" };

  it("challenge mode keeps one WAF custom rule; block mode uses IP Access Rules and removes them on the way back", async () => {
    const { apiKey } = await bootstrapInstance();
    await saveCfOne(env, CF);
    let ruleset: { id: string; rules: { id: string; ref: string }[] } | null = null;
    let nextRule = 1;
    const calls = stub((url, init) => {
      const m = init?.method ?? "GET";
      if (url.pathname === "/client/v4/zones" && url.searchParams.get("name") === "idp.test") return { success: true, errors: [], result: [{ id: "zone-1" }] };
      if (url.pathname.endsWith("/rulesets/phases/http_request_firewall_custom/entrypoint")) {
        if (m === "GET") return ruleset ? { success: true, errors: [], result: ruleset } : new Response(JSON.stringify({ success: false, errors: [{ message: "not found" }] }), { status: 404 });
        ruleset = { id: "rs-1", rules: [{ id: "rule-1", ref: "flareid_blocked_ips" }] };
        return { success: true, errors: [], result: ruleset };
      }
      if (url.pathname.includes("/firewall/access_rules/rules")) return { success: true, errors: [], result: { id: m === "POST" ? `ar-${nextRule++}` : "x" } };
      return { success: true, errors: [], result: {} };
    });
    await apiCall("/api/v1/security/blocked-ips", { token: apiKey, body: { ip: "35.206.133.206", reason: "LDAP probing" } });
    const st = await syncEnforcement(env);
    expect(st.ok).toBe(true);
    expect(st.message).toContain("Managed Challenge");
    const put = calls.find((c) => c.method === "PUT" && c.url.includes("entrypoint"))!;
    expect(put.body.rules[0]).toMatchObject({ ref: "flareid_blocked_ips", action: "managed_challenge", enabled: true, expression: '(http.host eq "idp.test" and ip.src in {35.206.133.206})' });
    // Again: the rule is updated in place.
    await syncEnforcement(env);
    expect(calls.some((c) => c.method === "PATCH" && c.url.endsWith("/rulesets/rs-1/rules/rule-1"))).toBe(true);
    // Block mode.
    await apiCall("/api/v1/security/threats", { token: apiKey, method: "PUT", body: { settings: { enforcement: "block" } } });
    await syncEnforcement(env);
    const ar = calls.find((c) => c.method === "POST" && c.url.endsWith("/zones/zone-1/firewall/access_rules/rules"))!;
    expect(ar.body).toMatchObject({ mode: "block", configuration: { target: "ip", value: "35.206.133.206" } });
    expect((await env.DB.prepare("SELECT cf_rule_id FROM blocked_ips").first<{ cf_rule_id: string }>())!.cf_rule_id).toBe("ar-1");
    const lastPatch = calls.filter((c) => c.method === "PATCH").at(-1)!;
    expect(lastPatch.body.enabled).toBe(false);
    // Back to challenge: the access rule goes.
    await apiCall("/api/v1/security/threats", { token: apiKey, method: "PUT", body: { settings: { enforcement: "challenge" } } });
    await syncEnforcement(env);
    expect(calls.some((c) => c.method === "DELETE" && c.url.endsWith("/firewall/access_rules/rules/ar-1"))).toBe(true);
  });

  it("without a connection, says only LDAP is enforced", async () => {
    await bootstrapInstance();
    const st = await syncEnforcement(env);
    expect(st.ok).toBe(false);
    expect(st.message).toContain("only LDAP is enforced");
  });
});

describe("IP investigation", () => {
  it("combines reverse DNS, RDAP, Cloudflare Intel and FlareID's activity; the page renders", async () => {
    const { apiKey } = await bootstrapInstance();
    await saveCfOne(env, { accountId: "acct-1", apiToken: "tok-1", team: "", accessAud: "" });
    for (let i = 0; i < 3; i++) await ldapFail(`35.206.133.206:${4000 + i}`, `cn=x${i}`);
    stub((url) => {
      if (url.hostname === "cloudflare-dns.com") {
        return url.searchParams.get("type") === "PTR"
          ? { Answer: [{ type: 12, data: "206.133.206.35.bc.googleusercontent.com." }] }
          : { Answer: [{ type: 1, data: "35.206.133.206" }] };
      }
      if (url.hostname === "rdap.org") {
        return {
          name: "GOOGLE-CLOUD", handle: "NET-35-192-0-0-1", country: "US", cidr0_cidrs: [{ v4prefix: "35.192.0.0", length: 12 }],
          entities: [{ roles: ["registrant"], vcardArray: ["vcard", [["fn", {}, "text", "Google LLC"]]], entities: [{ roles: ["abuse"], vcardArray: ["vcard", [["email", {}, "text", "network-abuse@google.com"]]] }] }],
          events: [{ eventAction: "registration", eventDate: "2017-02-24T00:00:00Z" }],
        };
      }
      return { success: true, errors: [], result: [{ belongs_to_ref: { value: 396982, description: "GOOGLE-CLOUD-PLATFORM", country: "US", type: "hosting provider" }, risk_types: [{ name: "Scanner" }] }] };
    });
    const r = await apiCall("/api/v1/security/ips/35.206.133.206", { token: apiKey });
    expect(r.status).toBe(200);
    expect(r.body.reverseDns).toEqual({ names: ["206.133.206.35.bc.googleusercontent.com"], confirmed: true });
    expect(r.body.whois).toMatchObject({ name: "GOOGLE-CLOUD", range: "35.192.0.0/12", owner: "Google LLC", abuse: "network-abuse@google.com", registered: "2017-02-24" });
    expect(r.body.cloudflare).toMatchObject({ asn: "AS396982", type: "hosting provider", risks: ["Scanner"] });
    expect(r.body.activity).toMatchObject({ failures: 3, successes: 0 });
    expect(r.body.activity.accountsTried).toHaveLength(3);
    const page = await (await SELF.fetch(`${BASE}/admin/ip/35.206.133.206`, { headers: { Cookie: await adminCookie() } })).text();
    expect(page).toContain("Forward-confirmed");
    expect(page).toContain("network-abuse@google.com");
    expect(page).toContain("Scanner");
    expect((await apiCall("/api/v1/security/ips/not-an-ip", { token: apiKey })).status).toBe(400);
  });

  it("the Threats page renders suspects with a Block button", async () => {
    await bootstrapInstance();
    for (let i = 0; i < 12; i++) await ldapFail("35.206.133.206", `cn=r${i}`);
    const page = await (await SELF.fetch(`${BASE}/admin/security/threats`, { headers: { Cookie: await adminCookie() } })).text();
    expect(page).toContain("Suspect IPs");
    expect(page).toContain("LDAP probing");
    expect(page).toContain('action="/admin/security/threats/block"');
  });
});
