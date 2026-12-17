import { SELF, env } from "cloudflare:test";
import { beforeEach, describe, expect, it } from "vitest";
import { BASE, bootstrapInstance, resetDatabase } from "./helpers.js";
import { createSession } from "../src/lib/sessions.js";
import { enabledListSyncs, getCfOne } from "../src/lib/cfone.js";

beforeEach(() => resetDatabase());

describe("Cloudflare One page: the List sync form", () => {
  it("saves lists without touching the connection, and can turn every list off", async () => {
    await bootstrapInstance();
    const uid = (await env.DB.prepare("SELECT id FROM users WHERE username = 'admin'").first<{ id: number }>())!.id;
    const cookie = (await createSession(env, uid, ["pwd", "mfa"], new Request(BASE))).setCookie.split(";")[0]!;
    const post = (body: string) => SELF.fetch(`${BASE}/admin/integrations/cf-one`, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded", Cookie: cookie, Origin: BASE }, body, redirect: "manual" });

    expect((await post("account_id=acct-1&api_token=tok-1&team=myteam&access_aud=")).headers.get("Location")).toContain("saved=1");
    // The List sync card's own form: just its hidden marker and checkboxes.
    expect((await post("connection=1&list_watchlist=1")).headers.get("Location")).toContain("saved=1");
    const config = await getCfOne(env);
    expect(config?.accountId).toBe("acct-1");
    expect(config?.team).toBe("myteam");
    expect(config?.apiToken).toBe("tok-1");
    expect([...(await enabledListSyncs(env))]).toEqual(["watchlist"]);

    await post("connection=1");
    expect([...(await enabledListSyncs(env))]).toEqual([]);
    expect((await getCfOne(env))?.accountId).toBe("acct-1");

    const page = await (await SELF.fetch(`${BASE}/admin/integrations/cf-one`, { headers: { Cookie: cookie } })).text();
    expect(page).toContain('value="acct-1"');
  });
});
