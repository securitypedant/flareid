import type { Env } from "../env.js";

/**
 * Chaining FlareID's sign-out through Cloudflare Access.
 *
 * Access does not take part in OIDC logout - it never calls
 * end_session_endpoint and accepts no front- or back-channel logout - so an
 * Access session outlives FlareID's and silently signs the person back in on
 * their next visit. With CF_TEAM_DOMAIN set, POST /logout ends with a trip
 * through https://<team domain>/cdn-cgi/access/logout?returnTo=<final URL>,
 * which clears the Access session and then lands where FlareID would have.
 */

/** A bare hostname, so a misconfigured value can never turn sign-out into a redirect to an arbitrary URL. */
const HOSTNAME = /^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

export function accessTeamDomain(env: Pick<Env, "CF_TEAM_DOMAIN">): string {
  const domain = (env.CF_TEAM_DOMAIN ?? "").trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/+$/, "");
  return HOSTNAME.test(domain) ? domain : "";
}

/**
 * Where a sign-out should finally send the browser: `finalPath` (an absolute
 * path on this FlareID) as is, or - with CF_TEAM_DOMAIN set - Access's logout
 * with the absolute URL of `finalPath` as returnTo.
 */
export function logoutDestination(env: Pick<Env, "CF_TEAM_DOMAIN" | "ISSUER_URL">, requestUrl: string, finalPath = "/login"): string {
  const domain = accessTeamDomain(env);
  if (!domain) return finalPath;
  const returnTo = new URL(finalPath, env.ISSUER_URL || requestUrl).toString();
  return `https://${domain}/cdn-cgi/access/logout?returnTo=${encodeURIComponent(returnTo)}`;
}
