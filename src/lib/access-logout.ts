import type { Env } from "../env.js";
import { getSetting } from "./settings.js";

/**
 * Chaining FlareID's sign-out through Cloudflare Access.
 *
 * Access does not take part in OIDC logout - it never calls
 * end_session_endpoint and accepts no front- or back-channel logout - so an
 * Access session outlives FlareID's and silently signs the person back in on
 * their next visit. With CF_TEAM_DOMAIN set, POST /logout ends with a trip
 * through https://<team domain>/cdn-cgi/access/logout?returnTo=<final URL>,
 * which clears the Access session and then lands where FlareID would have.
 *
 * Switched on in Admin -> Integrations -> Cloudflare One ("Sign people out of
 * Cloudflare Access too", using the team name saved there), or by the
 * CF_TEAM_DOMAIN var, which wins when set.
 */

/** A bare hostname, so a misconfigured value can never turn sign-out into a redirect to an arbitrary URL. */
const HOSTNAME = /^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

export function accessTeamDomain(env: Pick<Env, "CF_TEAM_DOMAIN">): string {
  const domain = (env.CF_TEAM_DOMAIN ?? "").trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/+$/, "");
  return HOSTNAME.test(domain) ? domain : "";
}

/** The team domain sign-out chains through: the var, else the console setting (switch on and a team name), else none. */
export async function accessLogoutDomain(env: Env): Promise<string> {
  const fromVar = accessTeamDomain(env);
  if (fromVar) return fromVar;
  if ((await getSetting(env, "cfone.access_logout")) !== "true") return "";
  const team = ((await getSetting(env, "cfone.team")) ?? "").trim().toLowerCase();
  return /^[a-z0-9-]+$/.test(team) ? `${team}.cloudflareaccess.com` : "";
}

const PROBE_TIMEOUT_MS = 3000;

/**
 * Whether Access will accept `returnTo` on its logout URL. Access only
 * redirects to the team domain or to a hostname that is an Access application
 * in the same account; anything else gets a 400 "Invalid redirect URL" page,
 * which would strand the person there. Access validates the destination
 * before it looks at any session, so asking it (no cookies) answers the
 * question. The answer is kept for an hour (ten minutes when refused, so
 * adding an Access application for this hostname takes effect soon).
 * Unreachable or unclear counts as "no": signing out must never dead-end.
 */
async function accessAcceptsReturn(env: Env, domain: string, returnTo: string): Promise<boolean> {
  const key = `access-logout-return:${domain}:${new URL(returnTo).host}`;
  try {
    const cached = await env.SESSIONS_KV?.get(key);
    if (cached) return cached === "yes";
  } catch {
    /* no cache: ask */
  }
  let ok = false;
  try {
    const res = await fetch(`https://${domain}/cdn-cgi/access/logout?returnTo=${encodeURIComponent(returnTo)}`, { redirect: "manual", signal: AbortSignal.timeout(PROBE_TIMEOUT_MS) });
    ok = res.status >= 300 && res.status < 400;
  } catch {
    ok = false;
  }
  try {
    await env.SESSIONS_KV?.put(key, ok ? "yes" : "no", { expirationTtl: ok ? 3600 : 600 });
  } catch {
    /* best effort */
  }
  return ok;
}

/**
 * How a sign-out ends when Access sign-out is on:
 *  - `next`: where the browser finally goes - Access's logout with returnTo
 *    back here when Access accepts that, otherwise `finalPath` itself;
 *  - `frame`: when the redirect can't be used, Access's logout URL to load in
 *    a hidden frame on the signed-out interstitial instead. That ends the
 *    Access session wherever the browser sends the team domain's cookie to a
 *    framed page; where it doesn't, the Access session simply stays.
 */
export async function accessLogoutPlan(env: Env, requestUrl: string, finalPath = "/login"): Promise<{ next: string; frame: string | null }> {
  const domain = await accessLogoutDomain(env);
  if (!domain) return { next: finalPath, frame: null };
  const returnTo = new URL(finalPath, env.ISSUER_URL || requestUrl).toString();
  if (await accessAcceptsReturn(env, domain, returnTo)) return { next: `https://${domain}/cdn-cgi/access/logout?returnTo=${encodeURIComponent(returnTo)}`, frame: null };
  return { next: finalPath, frame: `https://${domain}/cdn-cgi/access/logout` };
}

/**
 * Where a sign-out should finally send the browser: `finalPath` (an absolute
 * path on this FlareID), or - with Access sign-out on and Access willing to
 * come back here - Access's logout with the absolute URL of `finalPath` as
 * returnTo.
 */
export async function logoutDestination(env: Env, requestUrl: string, finalPath = "/login"): Promise<string> {
  return (await accessLogoutPlan(env, requestUrl, finalPath)).next;
}
