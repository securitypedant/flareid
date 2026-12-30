# Cloudflare

Connect FlareID to your Cloudflare One (Zero Trust) account to share identity signals both ways: keep Gateway lists in step with the directory, use Cloudflare's risk scores at sign-in, and protect the admin console with Access.

For signing people in to Access applications, see [Cloudflare Access](cloudflare-access.md).

## Connect with Cloudflare

Sign in to Cloudflare and approve FlareID, instead of pasting an API token. FlareID finds the account and the Zero Trust team name, and keeps a refresh token, stored encrypted.

The first time, register FlareID as an OAuth client in Cloudflare. Each FlareID needs its own, because the redirect URL is its hostname.

1. In the Cloudflare dashboard, go to **Manage Account → OAuth clients → Create client**:
   - **Response type:** Code
   - **Grant type:** Authorization Code, Refresh Token
   - **Token authentication method:** Client Secret POST
   - **Redirect URL:** `https://<your FlareID>/admin/integrations/cf-one/oauth/callback`
   - **Scopes** (after **Continue**), all of them. **Access: Apps and Policies Write** is listed twice in Cloudflare; pick the one with the id `access.write`:
     - Access: Apps and Policies Write (`access.write`)
     - Access: Audit Logs Read (`access-audit-log.read`)
     - Access: Groups Write (`access-group.write`)
     - Access: Identity Providers Write (`access-idp.write`)
     - Access: Organizations, Identity Providers, and Groups Write (`access-acct.write`)
     - Access: SCIM Population Write (`access-population.write`)
     - Zero Trust Read (`teams.read`)
     - Zero Trust Write (`teams.write`)
     - Zero Trust: PII Read (`teams-pii.read`)
     - Account Settings Read (`account-settings.read`)
     - Account Analytics Read (`account-analytics.read`)
     - Intel Read (`intel.read`)
     - Firewall Services Write (`firewall-services.write`)
     - Zone WAF Write (`zone-waf.write`)
     - Workers: Metadata Read (`workers-scripts.metadata_read`)
     - Zone Read (`zone.read`)
     - Zone Settings Write (`zone-settings.write`)
2. Copy the client ID and secret. In FlareID, go to **Integrations → Cloudflare**, open the set-up steps under **Connect with Cloudflare**, and save them. You can set them instead as the Worker variables `CF_OAUTH_CLIENT_ID` and `CF_OAUTH_CLIENT_SECRET`, or with `PUT /api/v1/integrations/cloudflare-one/oauth-client`.
3. Select **Connect with Cloudflare**, sign in, pick the account and approve.

**Disconnect** revokes FlareID's access at Cloudflare. You can also remove it in Cloudflare.

## Connect with an API token

1. In the Cloudflare dashboard, create an API token with **Zero Trust: Edit** on the account.
2. In FlareID, go to **Integrations → Cloudflare**.
3. Enter the **Account ID** and **API token**, and save.

A saved token replaces a Connect with Cloudflare connection.

## Set up sign-in to Zero Trust

Once connected, with the team name set, **Set it up for me** on the same page adds FlareID as a Zero Trust login method:

- It creates the OIDC app for Access in FlareID.
- It adds FlareID as an OpenID Connect login method, with SCIM provisioning on.
- It points a SCIM target named **Cloudflare Access** at that login method, so FlareID pushes users and groups to it.

Running it again updates the login method and rotates its client secret. The API equivalent is `POST /api/v1/integrations/cloudflare-one/access-login`. You still choose which Access applications offer the login method; see [Cloudflare Access](cloudflare-access.md).

## List sync

FlareID can keep Cloudflare Gateway lists up to date, so Gateway and Access policies can use them. Tick the lists you want:

| List | Contents |
|---|---|
| **FlareID high risk users** | Email addresses of people the [risk engine](risk.md) rates High. |
| **FlareID medium risk users** | People rated Medium. |
| **FlareID low risk users** | People rated Low. |
| **FlareID deprovisioned** | Email addresses of disabled accounts. |
| **FlareID managed domains** | Your UPN domains, for example as trusted senders in Email Security. |
| **FlareID sign-in failures** | IP addresses with repeated recent sign-in failures. |

You can also sync any group's members to a list: turn it on from the group's page under **Groups**. Lists update on the hourly schedule, or select **Sync now**.

## Access applications

FlareID can pull your account's Cloudflare Access applications (read-only — it never writes Access configuration). FlareID refreshes the mirror hourly (or on demand with **Sync applications now**). Map each app to the static group whose membership grants it:

- **Launchpad**: members of the granting group see the app on their **Applications** page, linked to its protected hostname.
- **Self-service**: switch **Requestable** on and people can ask for the app from **My account → Access**. An approved request simply adds them to the granting group — Access's own policies do the enforcement, so an Access policy should *Include* that group (or a reusable Access group containing it).

When a synced app's Allow policies already select a FlareID group — by IdP group claim (`groups`) or via a reusable Access group — the page names it as a suggestion under **Policies name**. Apps removed from the account drop out on the next sync, along with their pending requests - as does the whole mirror if the connection is re-pointed or disconnected.

This pairs naturally with [Cloudflare Access](cloudflare-access.md): FlareID stays the authority for who people are and which groups they belong to, and Access stays the authority for what they can reach.

## Risk

The [risk engine](risk.md) replaces the old risk watchlist. People it rates High, Medium or Low are in the built-in **User Risk** groups, and the three risk lists above push them to Cloudflare. Cloudflare's own Zero Trust risk level is one of its signals. The **High risk** card under **Security → Risk engine** lists who is High; setting someone there makes them at least High.

## Sign-in checks

With the connection set up, an [authentication policy](policies.md) can also:

- **Risk cap**: refuse sign-in when the person's [risk level](risk.md) is above *low* or *medium*. The level includes Cloudflare's Zero Trust risk score when that signal is on; if Cloudflare can't be reached, the rest of the level still applies.
- **Require a WARP device certificate**: only allow sign-in from devices that present a client certificate. This needs mTLS enforced on the zone.

## Protect the admin console with Access

Optional. Signing in to Zero Trust with FlareID doesn't need this - see [Cloudflare Access](cloudflare-access.md) for that.

With it on, every `/admin` page is refused unless the request came through one Cloudflare Access application, on top of FlareID's own sign-in. A stolen administrator password and second factor are then not enough: Access can also require a managed device or WARP, a location, or a low risk score.

If FlareID is that application's login method, a visit goes: you open `/admin`, Access sends you to sign in with FlareID (its sign-in pages stay public), Access lets you through, and FlareID checks the Access token and its own session. You sign in once.

Set it up in this order:

1. In Zero Trust, add a self-hosted Access application for your FlareID hostname **with the path `admin`**. Protecting the whole hostname blocks FlareID's sign-in pages, and with them every app that signs in through FlareID.
2. Allow your administrators in its policy, and give it a **second login method** as well as FlareID, such as a One-time PIN for a few admin emails. That is your way in if FlareID ever can't sign you in.
3. Copy the application's **AUD tag** and your team name into **Integrations → Cloudflare → Put the admin console behind Access**, then open the console *through* the Access application and save. FlareID refuses to save from a request that didn't come through it, so you can't lock yourself out.

To turn it off, clear both fields and save.
