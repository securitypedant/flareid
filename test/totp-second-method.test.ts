// Adding an authenticator app from /account/security when another second
// factor (a passkey, email codes) is already enrolled.
import { beforeEach, describe, expect, it } from "vitest";
import { env, SELF } from "cloudflare:test";
import { BASE, bootstrapInstance, resetDatabase } from "./helpers.js";
import { createSession } from "../src/lib/sessions.js";
import { totp } from "./helpers-totp.js";

beforeEach(resetDatabase);

const SETUP = `${BASE}/account/mfa/setup`;

async function admin(amr: string[]) {
  await bootstrapInstance({ domain: "horizon.test" });
  const { id } = (await env.DB.prepare("SELECT id FROM users WHERE username = 'admin'").first<{ id: number }>())!;
  await env.DB.prepare("UPDATE users SET totp_secret = NULL, mfa_enabled = 0 WHERE id = ?").bind(id).run();
  await env.DB.prepare("DELETE FROM webauthn_credentials WHERE user_id = ?").bind(id).run();
  await env.DB.prepare("INSERT INTO webauthn_credentials (id, user_id, public_key, created_at) VALUES ('pk-1', ?, 'pk', ?)").bind(id, new Date().toISOString()).run();
  const { setCookie, sessionId } = await createSession(env, id, amr, new Request(BASE));
  return { id, sessionId, cookie: setCookie.split(";")[0]! };
}
const get = (cookie: string, query = "") => SELF.fetch(`${SETUP}${query}`, { headers: { Cookie: cookie }, redirect: "manual" });

describe("adding an authenticator app beside another factor", () => {
  it("someone with a passkey can enrol one, and the session keeps its passkey sign-in", async () => {
    const { id, sessionId, cookie } = await admin(["hwk", "mfa"]);
    const res = await get(cookie);
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain('action="/account/mfa/setup"');
    // Only what was asked for: the other methods are managed on the security page.
    expect(html).not.toContain('data-done="/account/mfa/passkey-enrolled"');
    expect(html).not.toContain('action="/account/mfa/email/send"');

    const secret = /manually: <code>([A-Z2-7]+)<\/code>/.exec(html)![1]!;
    const done = await SELF.fetch(SETUP, {
      method: "POST",
      headers: { Cookie: cookie, Origin: BASE, "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ resume: "", code: await totp(secret) }).toString(),
      redirect: "manual",
    });
    // Backup codes are shown first, and Continue leads back to the security page.
    expect(done.status).toBe(200);
    expect(await done.text()).toContain('href="/account/security?saved=mfa-enabled"');
    const landed = await SELF.fetch(`${BASE}/account/security?saved=mfa-enabled`, { headers: { Cookie: cookie } });
    const security = await landed.text();
    expect(security).toContain("Your authenticator app is set up");
    // Backup codes keep their own row once an authenticator app is enrolled.
    expect(security).toContain('<details class="method" id="backup-codes"');
    expect(security).toContain('action="/account/mfa/backup-codes/regenerate"');
    expect((await env.DB.prepare("SELECT mfa_enabled FROM users WHERE id = ?").bind(id).first<{ mfa_enabled: number }>())!.mfa_enabled).toBe(1);
    const { amr } = (await env.DB.prepare("SELECT amr FROM sessions WHERE id = ?").bind(sessionId).first<{ amr: string }>())!;
    expect(JSON.parse(amr)).toEqual(["hwk", "mfa"]);
  });

  it("the same session can enrol again after the authenticator is removed", async () => {
    const { id, cookie } = await admin(["hwk", "mfa"]);
    const enrol = async () => {
      const secret = /manually: <code>([A-Z2-7]+)<\/code>/.exec(await (await get(cookie)).text())![1]!;
      return SELF.fetch(SETUP, {
        method: "POST",
        headers: { Cookie: cookie, Origin: BASE, "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ resume: "", code: await totp(secret) }).toString(),
        redirect: "manual",
      });
    };
    const enabled = async () => (await env.DB.prepare("SELECT mfa_enabled FROM users WHERE id = ?").bind(id).first<{ mfa_enabled: number }>())!.mfa_enabled;
    expect((await enrol()).status).toBe(200);
    expect(await enabled()).toBe(1);
    // Disabled (as /account/mfa/disable leaves the row), then set up again
    // without signing out: the one-shot guard must not outlive its secret.
    await env.DB.prepare("UPDATE users SET totp_secret = NULL, mfa_enabled = 0, totp_last_counter = NULL WHERE id = ?").bind(id).run();
    const again = await enrol();
    expect(again.headers.get("Location")).not.toBe("/account/mfa/setup");
    expect(await enabled()).toBe(1);
  });

  it("still sends away someone who has an authenticator app, a finished forced enrolment, or a switched-off factor", async () => {
    const { id, cookie } = await admin(["hwk", "mfa"]);
    const bounced = async (query = "") => {
      const res = await get(cookie, query);
      expect(res.status).toBe(302);
      expect(res.headers.get("Location")).toBe("/account/security");
    };
    await bounced("?resume=some-flow");
    const { setFactorEnabled } = await import("../src/lib/auth-policy.js");
    await setFactorEnabled(env, "totp", false);
    await bounced();
    await setFactorEnabled(env, "totp", true);
    await env.DB.prepare("UPDATE users SET totp_secret = 'JBSWY3DPEHPK3PXP', mfa_enabled = 1 WHERE id = ?").bind(id).run();
    await bounced();
  });
});
