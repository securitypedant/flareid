import { Hono } from "hono";
import type { Env } from "../env.js";
import { getPublicJwks } from "../lib/jwt.js";
import { jwksRotationProbe } from "../lib/signing-keys.js";
import { ACR_VALUES, SUPPORTED_SCOPES } from "../lib/oidc.js";
import { SSF_EVENTS } from "../lib/ssf.js";

export const discovery = new Hono<{ Bindings: Env }>();

/** OIDC discovery, also served as RFC 8414 OAuth authorization-server metadata (which MCP clients look up). */
function discoveryDocument(env: Env) {
  const issuer = env.ISSUER_URL;
  return {
    issuer,
    authorization_endpoint: `${issuer}/authorize`,
    token_endpoint: `${issuer}/token`,
    userinfo_endpoint: `${issuer}/userinfo`,
    jwks_uri: `${issuer}/jwks.json`,
    introspection_endpoint: `${issuer}/introspect`,
    revocation_endpoint: `${issuer}/revoke`,
    end_session_endpoint: `${issuer}/oidc/logout`,
    frontchannel_logout_supported: true,
    frontchannel_logout_session_supported: true,
    backchannel_logout_supported: true,
    backchannel_logout_session_supported: true,
    check_session_iframe: `${issuer}/check_session`,
    registration_endpoint: `${issuer}/connect/register`,
    response_types_supported: ["code"],
    response_modes_supported: ["query", "form_post"],
    device_authorization_endpoint: `${issuer}/device_authorization`,
    grant_types_supported: ["authorization_code", "refresh_token", "client_credentials", "urn:ietf:params:oauth:grant-type:device_code"],
    subject_types_supported: ["public", "pairwise"],
    id_token_signing_alg_values_supported: ["RS256", "ES256"],
    userinfo_signing_alg_values_supported: ["RS256", "ES256"],
    scopes_supported: SUPPORTED_SCOPES,
    claims_supported: [
      "sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "acr", "amr", "azp", "sid", "at_hash",
      "id", "name", "given_name", "family_name", "preferred_username", "email", "email_verified",
      "address", "phone_number", "phone_number_verified",
      "groups", "job_title", "department", "manager", "custom",
    ],
    acr_values_supported: ACR_VALUES,
    prompt_values_supported: ["none", "login", "consent"],
    claims_parameter_supported: true,
    request_parameter_supported: true,
    request_uri_parameter_supported: true,
    // JAR (RFC 9101): only asymmetric object signatures are accepted, and a
    // request_uri must match the client's registered request_uris - we never
    // fetch an arbitrary URL a caller hands us.
    request_object_signing_alg_values_supported: ["RS256", "ES256"],
    require_request_uri_registration: true,
    token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post", "none", "private_key_jwt"],
    introspection_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post"],
    revocation_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post", "none"],
    code_challenge_methods_supported: ["S256"],
  };
}

discovery.get("/.well-known/openid-configuration", (c) => c.json(discoveryDocument(c.env)));
discovery.get("/.well-known/oauth-authorization-server", (c) => c.json(discoveryDocument(c.env)));

discovery.get("/jwks.json", async (c) => {
  await jwksRotationProbe(c.env);
  return c.json({ keys: await getPublicJwks(c.env) });
});

// Shared Signals Framework transmitter metadata (OpenID SSF): receivers read
// this to learn our issuer, signing keys and the events we push.
discovery.get("/.well-known/ssf-configuration", (c) => {
  const issuer = c.env.ISSUER_URL;
  return c.json({
    issuer,
    jwks_uri: `${issuer}/jwks.json`,
    delivery_methods_supported: ["https://schemas.openid.net/secevent/risc/delivery-method/push"],
    events_supported: Object.values(SSF_EVENTS),
    // Stream registration is by API/console, not the spec's stream-management
    // endpoint - the receiver just needs the events it wants named there.
    configuration_endpoint: `${issuer}/api/v1/ssf/streams`,
  });
});
