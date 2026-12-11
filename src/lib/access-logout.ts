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

/**
 * Where a sign-out should finally send the browser: `finalPath` (an absolute
 * path on this FlareID) as is, or - with Access sign-out on - Access's logout
 * with the absolute URL of `finalPath` as returnTo.
 */
export async function logoutDestination(env: Env, requestUrl: string, finalPath = "/login"): Promise<string> {
  const domain = await accessLogoutDomain(env);
  if (!domain) return finalPath;
  const returnTo = new URL(finalPath, env.ISSUER_URL || requestUrl).toString();
  return `https://${domain}/cdn-cgi/access/logout?returnTo=${encodeURIComponent(returnTo)}`;
}
