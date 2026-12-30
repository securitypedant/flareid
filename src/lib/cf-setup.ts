import type { Env } from "../env.js";
import { cfApi, CfApiError, type CfOneConfig } from "./cfone.js";
import { getSetting, setSetting } from "./settings.js";
import { randomToken, sha256Hex } from "./tokens.js";
import { insertClient } from "../services/apps.js";
import { createScimTarget, listScimTargets, updateScimTarget } from "./scim-targets.js";

/**
 * One-click "Use FlareID to sign in to Zero Trust", over the Cloudflare One
 * connection (API token or Connect with Cloudflare). The same three things
 * examples/terraform-access does, from the console:
 *
 *  1. FlareID side: an OIDC client for Access (redirect URI
 *     https://{team}.cloudflareaccess.com/cdn-cgi/access/callback, email,
 *     profile and groups claims, open to everyone).
 *  2. Cloudflare side: FlareID as an OpenID Connect login method, with SCIM
 *     provisioning switched on.
 *  3. FlareID side: a SCIM target pushing users and groups to that login
 *     method's SCIM endpoint.
 *
 * Re-running converges rather than duplicating: the client and login method
 * ids are remembered, the client secret is rotated and handed to Cloudflare in
 * the same step, and the SCIM target is matched by name.
 */

export const ACCESS_LOGIN_NAME = "FlareID";
const CLIENT_NAME = "Cloudflare Access";
const SCIM_TARGET_NAME = "Cloudflare Access";

interface IdpResult {
  id: string;
  scim_config?: { scim_base_url?: string; secret?: string };
}

export interface AccessLoginSetup {
  client_id: string;
  idp_id: string;
  created: boolean;
  scim: "configured" | "kept" | "missing";
}

export async function setupAccessLogin(env: Env, config: CfOneConfig, issuer: string): Promise<AccessLoginSetup> {
  if (!config.accountId || !config.apiToken) throw new Error("Connect your Zero Trust account first.");
  if (!config.team) throw new Error("FlareID needs your Zero Trust team name for the login method's callback URL.");
  const base = issuer.replace(/\/$/, "");
  const callback = `https://${config.team}.cloudflareaccess.com/cdn-cgi/access/callback`;

  // 1. The FlareID client Access signs in through. Its secret is only shown
  // once, so a re-run rotates it and hands the new one straight to Cloudflare.
  const secret = randomToken(24);
  const knownClientId = (await getSetting(env, "cfone.login_client_id")) ?? "";
  const existing = knownClientId ? await env.DB.prepare("SELECT id FROM oauth_clients WHERE client_id = ?").bind(knownClientId).first<{ id: number }>() : null;
  let clientId = knownClientId;
  if (existing) {
    await env.DB.prepare("UPDATE oauth_clients SET client_secret_hash = ?, redirect_uris = ? WHERE id = ?").bind(await sha256Hex(secret), JSON.stringify([callback]), existing.id).run();
  } else {
    const created = await insertClient(env, {
      name: CLIENT_NAME,
      clientType: "confidential",
      redirectUris: [callback],
      seededSecret: secret,
      seededId: `cfaccess_${randomToken(8)}`,
      grantTypes: ["authorization_code"],
      settings: {
        trusted: 1,
        allowedClaims: JSON.stringify(["email", "profile", "groups"]),
        postLogoutRedirectUris: "[]",
        frontchannelLogoutUri: "",
        logoUri: "",
        idTokenAlg: "RS256",
        accessMode: "everyone",
      },
    });
    clientId = created.clientId;
    await setSetting(env, "cfone.login_client_id", clientId);
  }

  // 2. The login method in Zero Trust, with SCIM on.
  const body = JSON.stringify({
    name: ACCESS_LOGIN_NAME,
    type: "oidc",
    config: {
      client_id: clientId,
      client_secret: secret,
      auth_url: `${base}/authorize`,
      token_url: `${base}/token`,
      certs_url: `${base}/jwks.json`,
      scopes: ["openid", "email", "profile", "groups"],
      claims: ["groups", "email"],
      pkce_enabled: true,
    },
    // Cloudflare refuses group_member_deprovision together with automatic
    // identity updates: a group change already updates the identity in place,
    // so there is no session to revoke.
    scim_config: { enabled: true, user_deprovision: true, group_member_deprovision: false, seat_deprovision: false, identity_update_behavior: "automatic" },
  });
  const idps = `/accounts/${config.accountId}/access/identity_providers`;
  const knownIdp = (await getSetting(env, "cfone.login_idp_id")) ?? "";
  let idp: IdpResult | null = null;
  let created = false;
  if (knownIdp) {
    try {
      idp = (await cfApi(env, config, `${idps}/${knownIdp}`, { method: "PUT", body })).result as IdpResult;
    } catch (e) {
      // Deleted in the dashboard since: create it again.
      if (!(e instanceof CfApiError && e.status === 404)) throw e;
    }
  }
  if (!idp) {
    idp = (await cfApi(env, config, idps, { method: "POST", body })).result as IdpResult;
    created = true;
  }
  await setSetting(env, "cfone.login_idp_id", idp.id);

  // 3. FlareID pushes the directory to the login method's SCIM endpoint.
  // Cloudflare returns the SCIM secret when it is generated (on create); an
  // update without one keeps the target FlareID already has.
  const endpoint = idp.scim_config?.scim_base_url ?? "";
  const scimSecret = idp.scim_config?.secret ?? "";
  const target = (await listScimTargets(env)).find((t) => t.name === SCIM_TARGET_NAME);
  let scim: AccessLoginSetup["scim"] = target ? "kept" : "missing";
  if (endpoint && scimSecret) {
    if (target) await updateScimTarget(env, target.id, { endpoint, secret: scimSecret, enabled: true });
    else await createScimTarget(env, { name: SCIM_TARGET_NAME, endpoint, secret: scimSecret, scope: { mode: "all", groupIds: [] }, paceMs: 200, membersPerRequest: 50, syncBatchSize: 50, enabled: true });
    scim = "configured";
  }
  // The target is the Cloudflare Access app's provisioning: linked to the
  // client, it is edited on that app's Provisioning tab rather than standing
  // in the Applications list as a second "Cloudflare Access".
  await env.DB.prepare(
    `UPDATE scim_targets SET app_type = 'oidc', app_id = (SELECT id FROM oauth_clients WHERE client_id = ?1)
     WHERE name = ?2 AND app_type IS NULL
       AND EXISTS (SELECT 1 FROM oauth_clients WHERE client_id = ?1)
       AND NOT EXISTS (SELECT 1 FROM scim_targets t JOIN oauth_clients c ON c.id = t.app_id WHERE t.app_type = 'oidc' AND c.client_id = ?1)`
  )
    .bind(clientId, SCIM_TARGET_NAME)
    .run();
  return { client_id: clientId, idp_id: idp.id, created, scim };
}
