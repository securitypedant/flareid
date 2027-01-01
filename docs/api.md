# The provisioning API

Everything the admin UI does, without a browser: create the first
administrator, set the primary domain, import users and groups, register
relying parties, configure SCIM.

It exists because the alternative was a deploy script holding a cookie jar,
regexing a `flow_id` out of the login page and parsing a client secret out of a
`<code>` block in the response. That worked until a heading moved.

**Reference:** every operation, with its permission, parameters, request body
and responses, is in [api-reference.md](api-reference.md), generated from the
OpenAPI 3.1 document [openapi.json](openapi.json). Every deployment also serves
that document at `GET /api/v1/openapi.json` (no token needed - it describes
routes, never data), so a client generator or an API explorer can point at it.
Both files are generated from the route definitions with `npm run docs:api`;
the test suite fails if they are stale, and fails if a console action has no
API operation (`test/api-parity.test.ts`).

Base path: `/api/v1`. JSON in, JSON out. Every mutation is idempotent and is
recorded in the audit log against the token that made it. Every authenticated
call, reads included, is also logged as `api.request` with its method, path and
response status; a presented key that is unknown, revoked or expired is logged as
`api.auth_failed` with only its non-secret prefix. Admin → Log → "API keys"
shows both.

## Authentication

`Authorization: Bearer <token>`, where the token is one of two things.

### The bootstrap token

`BOOTSTRAP_TOKEN`, a Worker secret set at deploy time. (The browser page at
`/setup` takes the same token in a form and runs the same setup as
`POST /api/v1/setup` with `complete: true`.) Values starting `replace-me` - the
placeholders in `.dev.vars.example` - are never accepted.

A freshly migrated FlareID has no users and no default password, so there is
nothing to log in as - this is the only way in. It is accepted for every
endpoint **until setup completes**, and after that only by
`POST /api/v1/recovery/admin-reset`.

**Marking setup complete retires it, so `complete: true` must be the last call
a provisioning run makes.** Sending it early means the next request arrives
with a token FlareID stopped accepting one request ago. Leaving setup
incomplete on failure is deliberate: the token still works, so re-running
resumes.

To close the door entirely:

```bash
npx wrangler secret delete BOOTSTRAP_TOKEN
```

### API keys

Minted from **Admin → Integrations → API keys**, or from
`POST /api/v1/api-keys`. Shown once, stored only as a SHA-256 hash. Use these
for anything ongoing.

Permissions are the same ones admin roles use (Security → Roles): one per
area, `<area>:read` or `<area>:write` (write implies read), and `*` for
everything. The areas are `users`, `groups`, `domains`, `schemas`, `import`
(write only), `oidc`, `saml`, `scim`, `email`, `cfone`, `signals`,
`api_keys`, `security`,
`branding`, `signing_keys`, `roles`, `audit` and `performance` (both read
only). Each operation names the permission it needs as `x-permission` in the
spec, and in the reference.

The original scopes keep working, as shorthand:

| Scope | Stands for |
|---|---|
| `directory:read` | `users:read`, `groups:read`, `domains:read`, `schemas:read`, `oidc:read`, `saml:read` |
| `directory:write` | `users:write`, `groups:write`, `domains:write`, `import:write`, and reading clients, SAML apps and schemas |
| `clients:write` | `oidc:write`, `saml:write`, `federation:write` |
| `settings:write` | `security:write`, `branding:write`, `email:write`, `scim:write`, `schemas:write` |
| `admin` | `*`: everything, plus minting further keys |

Some actions need `*` whatever else a key holds, because they reach an
administrator: creating or resetting an administrator in `/setup`, granting
`super_admin` or an admin role group through an import, acting on an account
that holds an admin role (update, delete, password or MFA reset, invite),
changing an admin role group or its members, moving every UPN to another
domain, and resetting every password to the default. A role can only be given
permissions the calling key holds itself, and `*` only by a `*` key.

A failure answers `401` (unknown, revoked or expired token) or `403` (the token
is valid but lacks the scope), with a `message` explaining which.

## Endpoints

The sections below cover the original endpoints in depth, with the scope names
they were written for (still accepted); the exact permission of every route is
in the reference. The API also covers everything else the console
does - in summary:

| Area | Endpoints |
|---|---|
| Users | `POST /users`, `GET`/`PATCH`/`DELETE /users/{username}`, `POST .../reset-password`, `POST .../reset-mfa`, `GET`/`DELETE .../sessions`, `GET .../passkeys`, `DELETE .../passkeys/{credential_id}`, `GET .../apps`, `DELETE .../apps/{client_id}` |
| Groups | `POST /groups`, `GET`/`PATCH`/`DELETE /groups/{id}` (members and managers paged, `?search=`), `POST /groups/bulk` (`requestable_on`/`requestable_off`/`add_members` across a selection), `POST .../freeze`, `POST .../members`, `DELETE .../members/{username}`, `POST .../managers`, `DELETE .../managers/{username}` |
| OIDC clients | `GET`/`PATCH`/`DELETE /clients/{client_id}`, `POST .../rotate-secret` |
| SAML, SCIM | `GET /saml/service-providers/{id}`, `GET /scim/config`, `GET /scim/targets`, `GET /scim/targets/{id}` |
| Federation | `GET`/`POST /federation/idps`, `GET`/`PATCH`/`DELETE /federation/idps/{id}` - upstream identity providers people sign in through |
| Domains | `DELETE /domains/{domain}`, `PUT /domains/{domain}/brand` |
| API keys | `GET /api-keys` (never tokens or hashes), `DELETE /api-keys/{id}` |
| Email | `GET`/`PUT /email`, `POST /email/enabled`, `POST /email/test` |
| Branding | `GET`/`PATCH /branding` (default brand, `custom_css` included), `PUT`/`DELETE /branding/logo`, `GET`/`POST /branding/brands`, `GET`/`PATCH`/`DELETE /branding/brands/{id}`, `PUT`/`DELETE /branding/brands/{id}/logo`, `GET /branding/email-templates`, `PUT`/`DELETE /branding/email-templates/{key}` - see [branding.md](branding.md) |
| Security | `GET /security`, `PUT /security/password-policy`, `.../rate-limit`, `.../session-limits`, `.../audit-retention`, `.../new-user-password`, `.../require-mfa`, `.../breached-passwords`, `.../turnstile`, `POST /security/new-user-password/apply-to-all`; authentication policies (`/security/policies`), factors (`/security/factors`, security questions at `/security/security-questions`), roles (`/security/roles`) and signing keys (`/security/signing-keys`, `POST .../{alg}/rotate`) |
| Monitoring | `GET /audit` (the console's log filters), `GET /audit/export` (NDJSON, or `?format=csv`), `GET /audit/verify` (the tamper-evident chain), `GET /stats` (the overview), `GET /performance` (`configured: false` until `CF_ACCOUNT_ID` and `CF_ANALYTICS_TOKEN` are set) |
| Signals | `GET`/`POST /ssf/streams`, `PATCH`/`DELETE /ssf/streams/{id}`, `POST /ssf/outbox/drain`, `GET`/`POST /ssf/transmitters`, `DELETE /ssf/transmitters/{id}` - Shared Signals Framework, see [observability.md](observability.md) |
| Backup | `GET /backup` (whole-database JSON bundle, admin scope only), `POST /backup/restore` (bootstrap token only, `confirm: true` required) - see [dr.md](dr.md) |

Second factors: `GET /security/factors` lists `totp`, `passkey`,
`email_otp` (email one-time codes) and `security_questions`, each with
`enabled` (the switch) and `usable` (switched on and able to work - email
codes also need email to be configured). `PUT /security/factors/email_otp`
with `{"enabled": true}` is a `400` until email is configured, and
`PUT /security/factors/security_questions` a `400` while fewer questions are
enabled than each person must set. Switching a factor off is a `400` when it
is the last one on while a policy requires a second factor, or the last of
`totp`, `passkey` and `email_otp` while a policy requires one of an
administrator (security questions never count for administrators). Users carry `email_otp_enabled` and
`security_questions_enabled` next to `mfa_enabled` (the authenticator app),
and `POST /users/{username}/reset-mfa` clears all three. `second_factors`
lists every factor a user has enrolled (`totp`, `passkey` - at least one -
`email_otp`, `security_questions`); `GET /stats` counts users with any of them
in `counts.mfa_enrolled` and per factor in `second_factors`.

Security questions: `GET /security/security-questions` returns the settings
(`required`: how many each person sets, default 3; `asked`: how many are
asked at sign-in, default 2) and the catalogue of questions people choose
from; `PUT` changes the settings, and `POST .../questions`,
`PATCH .../questions/{id}` (`{"enabled": false}`) and
`DELETE .../questions/{id}` manage the catalogue (`security:write`). A question
someone has answered cannot be deleted, only disabled; answers are never
exposed (they are stored only as salted hashes).

Breached passwords and bot protection: `GET /security` includes
`breached_password_check` (on by default; `PUT /security/breached-passwords`
with `{"enabled": false}` turns it off) and `turnstile` (`mode`, `active`,
`site_key`, `secret_set`, `secret_from_env`). `PUT /security/turnstile` takes
`mode` (`off` / `on`), `site_key` and `secret`; fields not given keep their
values, the secret is write-only and never returned, and `mode: "on"` is a
`400` until a site key and a secret (or the `TURNSTILE_SECRET_KEY` Worker
secret) are present. A password set through the API that is in a breach is a
`400` naming how often it appeared, unless the request also sends
`allow_breached_password: true`, which is recorded in the audit log.

Request bodies are validated against the schema in the spec: a wrong type is a
`400` with `error: "invalid_request"` and a `message` naming the field.

### `GET /status`

Scope: `directory:read`.

```json
{
  "service": "flareid-idp",
  "api_version": 1,
  "issuer": "https://idp.example.com",
  "app_name": "FlareID",
  "setup_completed": true,
  "default_domain": "example.com",
  "counts": { "users": 31, "groups": 8, "oidc_clients": 1, "domains": 1 }
}
```

### `POST /setup`

Scope: `settings:write` for the settings fields; the `admin` block additionally
requires the `admin` scope (it creates or resets a Super Admin), and is checked
before anything is applied. Two more fields need `admin` as well: `domain`
(creating or re-pointing UPN domains is directory authority; use
`POST /api/v1/domains` with `domains:write` for later changes) and `complete`
(it fixes the issuer and retires the bootstrap token). Every field is
optional; only what is present is applied, in a fixed order - settings, then
the administrator, then `admin_mfa`, then the completion flag. That order
matters: the account is created using whatever
`new_user_password_mode` and `default_password` say, so applying those
afterwards would mint an administrator with the wrong credential.

```json
{
  "domain": "example.com",
  "admin": {
    "username": "admin",
    "password": "optional - generated and returned if omitted",
    "display_name": "Administrator",
    "given_name": "Administrator",
    "family_name": ""
  },
  "default_password": "",
  "new_user_password_mode": "random",
  "app_name": "FlareID",
  "login_subtitle": "Sign in to continue.",
  "login_gradient": { "from": "#f7b733", "to": "#f6821f" },
  "require_mfa": true,
  "admin_mfa": true,
  "password_policy": {
    "minLength": 8,
    "requireUppercase": false,
    "requireLowercase": false,
    "requireNumber": false,
    "requireSymbol": false
  },
  "rate_limit": { "max_attempts": 5, "window_minutes": 15 },
  "cursor_trail": { "enabled": true, "characters": "" },
  "session_limits": { "max_hours": 12, "idle_minutes": 0 },
  "complete": false
}
```

`require_mfa` picks the default policy (everyone no other policy matches):
"Password and a second factor" when true, "Password only" when false.
`admin_mfa` decides whether administrators need a second factor - the
`/setup` page's "Require a second factor for administrators (recommended)"
box. A fresh install requires it (Super Admins are in "Password and a second
factor"), and leaving the field out leaves the policies as they are. `true`
puts Super Admins (back) in that policy. `false` takes them out of every policy
that requires a second factor and makes "Password only" the default, so the
first administrator signs in with the password alone; it is audited
(`admin_mfa_relaxed` on `idp.setup_completed`), and the console's Security >
Policies page warns while any administrator can sign in without a second
factor. `admin_mfa: false` needs the `admin` scope, like the `admin` block,
and with `require_mfa: true` is a `400` (the default
would still require one of them), checked before anything is applied. Either
can be changed later under Security > Policies or
`PATCH /security/policies/{id}`.

`cursor_trail.characters` empty means the default symbols; otherwise its
characters (spaces dropped, at most 64) are cycled in order on the sign-in page.
`session_limits.max_hours` is 1-720; `idle_minutes` is 0 (no inactivity limit)
or 5-10080. Both apply to existing sessions immediately. For either object, an
omitted field keeps its current value.

Answers with what it applied, and the administrator's generated password if one
was generated:

```json
{
  "ok": true,
  "applied": ["domain=example.com", "admin=admin@example.com"],
  "setup_completed": false,
  "admin": { "upn": "admin@example.com", "password": "K7mq..." }
}
```

The administrator is placed in `Super Admins` and kept active explicitly -
imported and admin-created users are `disabled` until activated.

### `POST /directory/import`

Scope: `directory:write`. The main event.

```json
{
  "version": 1,
  "mode": "merge",
  "domain": "example.com",
  "groups": [
    { "name": "Engineering", "description": "Everyone in Engineering" },
    {
      "name": "All Employees",
      "description": "Every employee - dynamic",
      "rule": "{\"all\":[{\"field\":\"employment_type\",\"op\":\"eq\",\"value\":\"full_time\"}]}"
    }
  ],
  "users": [
    {
      "username": "ada.kowalski",
      "display_name": "Ada Kowalski",
      "given_name": "Ada",
      "family_name": "Kowalski",
      "password": null,
      "groups": ["Engineering"],
      "job_title": "Staff Engineer",
      "department": "Engineering",
      "employee_number": "E0007",
      "hire_date": "2021-03-01",
      "employment_status": "active",
      "employment_type": "full_time",
      "location": "London",
      "manager": "nikita.chapman",
      "status": "active",
      "schema": "FlareID HR",
      "attributes": { "cost_center": "CC-100" },
      "super_admin": false
    }
  ]
}
```

The important property of the format: **users carry no domain**. Each one is
identified by `username` - the local part - and the UPN is composed
server-side as `username@domain`, taking `domain` from the bundle or the
instance default. That is what makes one bundle importable onto any deployment.

Other things worth knowing:

- **Imported users land `disabled` by default.** Set `status: "active"` on
  each user you want to be able to sign in straight away.
- **`schema` names the schema the user conforms to** (a `user` schema from
  `GET /schemas`, e.g. `"FlareID HR"`); it defaults to the deployment's
  default schema (`Basic` out of the box). `attributes` sets schema-defined
  attribute values - names matching built-in fields write to those columns;
  anything else becomes a custom attribute. Import merges custom attributes
  rather than clearing ones the schema doesn't define; use
  `POST /schemas/:id/apply` to conform everyone.
- **A group is static or dynamic, never both.** A group listed with a `rule`
  is dynamic: the JSON rule (`{"all":[{"schema","field","op","value"}]}`, ops
  `eq`/`ne`, every condition must match) is evaluated at read time, and its
  membership is exactly the matching users. `schema` is optional and only
  labels where the attribute came from. Explicit members are removed when a
  group becomes dynamic, and a user listing a dynamic group in `groups` is
  reported in `errors` and skipped. `Super Admins` can never be dynamic. For
  static groups, omit `groups` on a user to leave membership alone; send `[]`
  to clear it.
- **Groups are upserted**, whether they appear in `groups` or only as a
  membership, so a bundle does not have to declare the same thing twice.
- `manager` names another user's `username`, resolved in a second pass - so a
  manager may appear later in the bundle, or in an earlier chunk, or already be
  in the database.
- `password` is only used when creating an account. Omitting it on re-import
  leaves whatever the user has chosen since, which is the only safe default.
- `mode: "replace"` deletes every user who is not a Super Admin, and every
  group except the two built-ins, before importing.
- **Maximum 100 users per request.** Each distinct password costs a scrypt
  hash (~100 ms of CPU): a chunk of 100 users with generated passwords takes
  around ten seconds, while 100 users sharing a default password hash it once.
  Chunk; the import is idempotent by username, so chunking is safe.
- With the breached-password check on (the default), explicit passwords are
  checked against Have I Been Pwned (only a 5-character hash prefix is sent)
  when the request carries at most 200 of them - every request, at the current
  cap - and a breached one is reported in `errors` like a policy failure. If
  the service cannot be reached, the passwords are allowed.

```json
{
  "domain": "example.com",
  "mode": "merge",
  "users": { "created": 30, "updated": 0, "skipped": 0 },
  "groups": { "created": 6, "updated": 0 },
  "generated_passwords": { "ada.kowalski@example.com": "..." },
  "managers_resolved": 29,
  "errors": []
}
```

`errors` is per-record and non-fatal: one bad row is reported, the other
ninety-nine still land.

### `POST /directory/reset`

Scope: `directory:write`. `mode: "replace"` with an empty bundle - removes
everything except the administrators and the two built-in groups.

When outbound SCIM is configured, every removed user and group is queued for
deletion at the SCIM target in the same transaction as the local delete, and a
bounded batch is sent straight away; the rest (and any failure) is retried by
every sync and the hourly cron. The response includes `scim` with the counts
and `deprovision_pending`.

### `POST /users/{username}/invite`

Scope: `directory:write`. Emails the user a single-use link: an **invitation**
(7 days; sets a password and activates the account) when the account is not
active, otherwise a **password reset** link (1 hour). Sending a new link voids
every earlier one for that user. Answers `{ "ok": true, "kind": "invite" |
"reset", "to": "<address>" }`; `409` when email is not configured; `403` for a
Super Admin target unless the key has the `admin` scope. The recipient is the
user's `email` if set, otherwise their UPN.

### `GET /users`, `GET /groups`

Scope: `directory:read`. `?limit=` (max 500) and `?offset=`. Users come back
with resolved `manager_upn` and `groups`, and explicitly without
`password_hash`, `password_salt` or `totp_secret`.

### `GET /domains`, `POST /domains`

Scope: `directory:read` / `directory:write`.

```json
{ "domain": "example.com", "set_default": true }
```

### `POST /domains/{domain}/default`

Scope: `directory:write`. Makes an existing domain the default. `404` if it is
not registered.

### `POST /domains/{domain}/apply-to-all`

Scope: **`admin`** (since v3: it rewrites Super Admin UPNs too, and recovery
mail follows the UPN). Rewrites every user's UPN onto this domain, keeping
the local part, and voids outstanding invitation and reset links for the
moved accounts. Answers `{ "updated": n, "conflicts": [...] }`, where a
conflict is two accounts whose local parts would collide.

Rarely needed now that imports take the domain as a parameter, but kept for an
already-provisioned instance that has to move.

### `GET /clients`, `POST /clients`

Scope: `directory:read` / `clients:write`.

```json
{
  "name": "Cloudflare Access",
  "redirect_uris": ["https://team.cloudflareaccess.com/cdn-cgi/access/callback"],
  "client_id": "optional",
  "client_secret": "optional, at least 24 characters",
  "client_type": "confidential | public",
  "trusted": true,
  "allowed_claims": ["profile", "email", "groups"],
  "post_logout_redirect_uris": ["https://app.example.com/signed-out"],
  "frontchannel_logout_uri": "https://app.example.com/logout/frontchannel",
  "backchannel_logout_uri": "https://app.example.com/logout/backchannel",
  "initiate_login_uri": "https://app.example.com/oidc/start"
}
```

- `client_type: "public"` registers a native/SPA client with no secret (omit
  `client_secret`); it must use PKCE (S256) and may redirect to any port on a
  registered loopback URI (RFC 8252).
- `trusted: false` shows the user a consent screen before the first code; a
  user's consent is remembered per scope and withdrawn when they revoke the app.
- `allowed_claims` limits which claim groups the client can ever receive
  (`profile`, `email`, `groups`, `hr`, `custom`); the id_token and `/userinfo`
  release the intersection of the requested scopes and this list. Omitted or
  `null` means every group (the pre-v3 behaviour).
- `post_logout_redirect_uris` are exact-match targets for RP-initiated logout
  at `/oidc/logout` (the discovery document's `end_session_endpoint`); each
  must be `https`, or `http` on a loopback host.
- `frontchannel_logout_uri` (https) is loaded in a hidden iframe, with `iss`
  and `sid`, when a user who signed in to this client signs out of FlareID
  (OpenID Connect Front-Channel Logout 1.0).
- `backchannel_logout_uri` (https) is POSTed a signed `logout_token` instead
  (OpenID Connect Back-Channel Logout 1.0) - for RPs that prefer a
  server-to-server call over the iframe.
- `initiate_login_uri` (https) opts the client in to third-party-initiated
  login: `GET /oidc/init-login?iss=<client_id>` (with optional `login_hint`
  and `target_link_uri`) starts a normal authorization request aimed at that
  URI (OpenID Connect Core §4.1).
- Clients that registered with `jwks` or `jwks_uri` (see `/connect/register`,
  RFC 7591) authenticate at `/token` with `private_key_jwt` assertions
  instead of `client_secret_basic`.

Supplying `client_id` and `client_secret` is what makes a single-pass Terraform
apply possible: Terraform needs the credential to create the Access identity
provider, and cannot read a value out of an application it has not deployed
yet. So it generates the pair, passes it in, and nothing has to flow back.

Both must be present together, and a secret shorter than 24 characters is a
`400`. It used to be silently replaced with a generated one, which left Access
holding a credential FlareID had never heard of and every login failing with
nothing to explain why.

Re-registering the same `client_id` updates it rather than colliding, so
provisioning converges on re-runs. A generated `client_secret` is returned
once; a supplied one is not echoed back.

### `GET /saml/service-providers`, `POST /saml/service-providers`, `DELETE /saml/service-providers/{id}`

Scope: `directory:read` / `clients:write`.

Registers a SAML 2.0 service provider - an application allowed to sign users
in via `/saml/sso`. Keyed on `entity_id`, so re-running provisioning updates
the existing row rather than colliding on the unique index; fields not
supplied keep their values.

```json
{
  "entity_id": "https://team.cloudflareaccess.com",
  "name": "Cloudflare Access",
  "acs_urls": ["https://team.cloudflareaccess.com/cdn-cgi/access/callback"],
  "default_acs_url": "optional - used when the request omits one",
  "nameid_format": "transient | emailAddress | persistent",
  "attribute_map": { "email": "email", "groups": "groups" },
  "sign_response": true,
  "sign_assertion": true,
  "want_authn_requests_signed": false,
  "signing_certs": ["PEM blocks, or bare base64 DER"],
  "slo_url": "https://sp.example.com/saml/slo",
  "encrypt_assertions": false,
  "encryption_cert": "PEM, required when encrypt_assertions is true",
  "subject_id": "'' | subject-id | pairwise-id"
}
```

ACS and SLO endpoints must be `https://` on every write path (form,
metadata, API) - assertions are bearer credentials - and `default_acs_url`
must be one of the registered `acs_urls`.

`slo_url` (https) enables SAML Single Logout at `/saml/slo` (HTTP-Redirect,
signed LogoutRequests only, bound to the browser's session by SessionIndex).
With `encrypt_assertions`, the signed assertion is encrypted to
`encryption_cert` (AES-256-GCM, RSA-OAEP).

`subject_id` releases the SAML subject identifier attribute: `pairwise-id`
(different for every SP) or `subject-id` (the same for every SP), both scoped
to the user's UPN domain.

`POST /saml/service-providers/import-metadata` with `{ "xml": "<EntityDescriptor ...>",
"name": "optional" }`, or `{ "url": "https://..." }` to register the SP's
published metadata (re-read daily), creates or updates the SP from its metadata: entity ID,
HTTP-POST ACS URLs, SLO URL, signing and encryption certificates. Answers
`{ "ok": true, "id", "entity_id", "acs_urls", "slo_url", "encryption" }`.

`attribute_map` maps a SAML attribute name onto a user field; an empty object
falls back to `{"email","name","given_name","family_name","groups"}`.
`want_authn_requests_signed` requires at least one entry in `signing_certs`,
any of which may have signed the request - register two during certificate
rollover.

`DELETE` takes the numeric `id` from the list response, not the entity_id:
entity IDs are URLs and cannot ride inside a path segment.

### `GET /schemas`, `POST /schemas`, `PATCH /schemas/:id`, `DELETE /schemas/:id`, `POST /schemas/:id/apply`

Reads carry `directory:read`; writes carry `settings:write`.

A schema names the attribute vocabulary an object type (`user` or `group`)
conforms to. A fresh deployment ships three provided schemas: user `Basic`
(identity fields only - the default for new users), user `FlareID HR` (the
full built-in HR set), and group `Basic` (the default for new groups). The
list response marks the default with `"default": true`. Provided schemas are
editable but not deletable.

Moving an object to a schema **conforms** it: attributes the target schema
defines keep their values (matched by name, so same-named attributes carry
over), and everything else is cleared. Identity fields (names, UPN) are on
every object and are never cleared. Deleting a schema moves its objects to
the default schema the same way.

```json
// POST /schemas
{
  "object_type": "user",
  "name": "Contractor",
  "description": "Engagement fields for non-employees",
  "attributes": [
    { "name": "cost_center", "label": "Cost center", "type": "string" },
    { "name": "end_date", "label": "Contract end", "type": "date" },
    { "name": "sponsor", "label": "Sponsor", "type": "reference", "ref_object": "user", "required": true }
  ]
}
```

Attribute `type` is `string` (default), `number`, `date`, `boolean`, or
`reference` (with `ref_object`, currently `user`). Names must match
`^[a-z][a-z0-9_]*$` and may not be a claim the IdP asserts itself (`email`,
`groups`, `id`, `name`, `preferred_username`, ...).

`"user_editable": true` lets users change the attribute themselves on
My account. It is refused for references, for `manager`, and for any attribute
a dynamic group's rule matches on (otherwise users could choose their own
groups); the reverse also holds - a rule may not match on an editable
attribute. Attribute names matching
built-in user fields (`job_title`, `department`, `employee_number`,
`hire_date`, `employment_status`, `employment_type`, `location`, and the name
fields) map onto those columns; anything else is stored as a custom
attribute. `PATCH` accepts `name`, `description` and a full `attributes`
replacement. `POST /:id/apply` conforms every object of that type to the
schema (see above) and returns `{ "applied": <count> }`.

Users and groups in `GET /users` / `GET /groups` now include `schema_name`,
`attributes` (the custom-attribute map), and - for groups - `rule`,
`member_count` (rule matches for a dynamic group, assigned members for a
static one) and `explicit_member_count` (always 0 for a dynamic group).

### `GET|POST /scim/targets`, `GET|PATCH|DELETE /scim/targets/{id}`

Scope: `scim:write` (reads: `scim:read` / `settings:read`).

Outbound provisioning is multi-target: one row per downstream SCIM server,
each with its own endpoint, secret, sync scope and tuning - like the OIDC
client and SAML service-provider lists.

```json
{
  "name": "Cloudflare Access",
  "endpoint": "https://api.cloudflare.com/client/v4/accounts/<id>/access/scim/v2",
  "secret": "...",
  "scope": { "mode": "all", "group_ids": [] },
  "tuning": { "pace_ms": 200, "members_per_request": 50, "sync_batch": 50 },
  "enabled": true
}
```

`name` is unique and display-only. The endpoint must be a plain `https:` URL
with no credentials, query or fragment, and must not point at a loopback,
private, link-local or otherwise reserved address (`400` otherwise).
`secret` is write-only: `GET` never returns it (only `secret_set`), and a
blank `secret` on PATCH keeps the stored one. Clearing `endpoint` removes the
credential with it. `tuning` fields not supplied on PATCH keep their values;
`pace_ms` 0-10000, `members_per_request` 1-500, `sync_batch` 10-500. A changed
`scope` re-evaluates everything already pushed after the response. `DELETE`
drops the target's links, push state and queued deprovisions - the objects
already created on the SCIM server are left there. Redirects from the
endpoint are only followed while they stay on the configured origin.

### `POST /scim/config`, `POST /scim/test`, `POST /scim/sync`

Scope: `scim:write`.

`POST /scim/config` is the legacy single-target view: it updates the first
target (creating one named `Default` when none exists) with the same
`endpoint` / `secret` / `scope` / `tuning` body shape as `POST /scim/targets`.

`POST /scim/test` answers `{ ok, status }` for a target's
`GET /Users?count=1`. `POST /scim/sync` runs a full sync in batches of
`sync_batch` users per call, then the groups. The response carries `complete`
and `remainingUsers`: call it again until `complete` is `true` (the hourly
cron also carries an unfinished sync on). Both take an optional
`{ "target_id": N }` body picking the target - without it, the first enabled
one. Syncs are single-flight per target: while another caller or the cron
holds the sync, a call does no work and answers `busy: true` instead of
pushing the same batch twice - poll again rather than treating it as an
error.

### `GET /scim/mappings`, `PUT /scim/mappings`

Scope: `scim:read` / `scim:write`.

The inbound attribute mappings applied when an upstream provisioner writes a
user over the SCIM server API. Each row rewrites one field with an expression
evaluated over the incoming SCIM body; fields with no row keep the standard
attribute mapping. `PUT` replaces the whole set in evaluation order.

```json
{
  "mappings": [
    { "target": "upn", "expression": "lower(name.givenName + \".\" + name.familyName) + \"@example.com\"", "enabled": true },
    { "target": "department", "expression": "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:costCenter" },
    { "target": "custom.pronouns", "expression": "\"she/her\"" }
  ]
}
```

Targets are `upn` (create only), user columns (`display_name`, `given_name`,
`family_name`, `job_title`, `department`, `employee_number`, `hire_date`,
`employment_status`, `employment_type`, `location`), `active`, `manager`,
`emails`, and `custom.<key>` for custom attributes. Expressions accept
attribute paths (`name.givenName`, `emails[type eq "work"].value`, URN
extension attributes), `+` concatenation, literals, and the functions
`lower upper trim concat join coalesce first split eq ne if`. An expression
yielding nothing leaves the field alone on `PATCH` but clears it on `PUT`.

### `GET /scim/correlation`, `PUT /scim/correlation`

Scope: `scim:read` / `scim:write`.

The ordered correlation keys for inbound creates. When a provisioner POSTs a
user whose `userName` is new, the keys are tried in order: the first key
matching exactly one existing user adopts that account (the write applies to
it, answered `200` instead of `201`); a key matching several users answers
`409` as ambiguous. An empty list keeps the default behaviour - every
duplicate is refused.

```json
{ "keys": ["emails", "employee_number", "source_id", "upn"] }
```

Valid keys are `upn` (the incoming `userName`), `emails` (any address on the
incoming list), `employee_number`, and `source_id` (the incoming
`externalId`, stored on the account). A provisioner's `externalId` is kept in
`source_id`, echoed back as `externalId` in user resources, usable as a
mapping target, and resolved in `manager` references alongside the FlareID
UUID, UPNs and contact addresses.

### `GET /scim/mastering`, `PUT /scim/mastering`

Scope: `scim:read` / `scim:write`.

Field mastering declares which user fields the upstream provisioner owns.
Mastered fields are read-only outside inbound SCIM: the console user editor
renders them without inputs, the self-service profile hides them, and the
admin API refuses a `POST`/`PATCH` that names one (`400`). Other write
channels keep the existing value rather than dropping it when the field is
simply absent. Inbound SCIM writes always land.

```json
{ "fields": ["job_title", "department", "manager", "emails", "custom.pronouns"] }
```

Valid fields are `upn`, `emails`, `given_name`, `family_name`,
`display_name`, `job_title`, `department`, `employee_number`, `hire_date`,
`employment_status`, `employment_type`, `location`, `manager`, and
`custom.<key>` for a custom attribute. `PUT` replaces the whole list; an
empty list unmasters everything.

### SCIM 2.0 server (`/scim/v2`)

FlareID also *accepts* provisioning: an HR system or upstream IdP can manage
users and groups over SCIM 2.0 at `/scim/v2` (`Users`, `Groups`,
`ServiceProviderConfig`, `ResourceTypes`, `Schemas`), authenticated with an
API key - `directory:read` for reads, `directory:write` for writes. Filters
support `userName`/`externalId`/`displayName eq "..."`; `PATCH` follows
RFC 7644 and is all-or-nothing. Super Admins (the users and their group
memberships) need an `admin`-scoped key. Inbound writes pass through the
attribute mappings above - on `PATCH` each expression evaluates against the
patch merged onto the current resource, so it can combine the changed
attribute with untouched ones. Inbound creates also pass through the
correlation keys above: a match adopts the existing account instead of
conflicting. Every inbound change is passed on to the outbound SCIM target
when one is configured.

### `GET /ldap/apps`, `POST /ldap/apps`, `POST /ldap/apps/{slug}/rotate`, `DELETE /ldap/apps/{slug}`

Scopes: `directory:read` for `GET`, `clients:write` for the rest.

The LDAP interface's app registrations (LDAP.md). `POST` upserts by `slug`;
the `secret` field appears only when the app is created - rotate to mint a
new one. Group references are by name (`user_groups`, `exposed_groups`); an
unknown name is a `400`. `DELETE` sets `revoked_at` rather than deleting, so
binds and searches stop immediately while the policy stays for reference.

```json
{
  "slug": "grafana",
  "name": "Grafana",
  "user_groups": ["IT Ops"],
  "mfa_mode": "otp_if_enrolled"
}
```

### `GET /ldap/settings`, `POST /ldap/settings`

Scopes: `directory:read` / `settings:write`. Only the fields sent change;
`enabled: true` also generates the domain SID and GUID namespace on first
use. `unscoped_bind_app` chooses which app's policy applies to user binds
whose DN names no app (`alice@example.com`, `NETBIOS\alice`, bare usernames)
- empty denies them.

### `GET|POST /federation/idps`, `GET|PATCH|DELETE /federation/idps/{id}`

Scope: reads `federation:read` (comes with `clients:write`). Writes are
**admin-only** — registering or changing an upstream IdP hands its claims
authority over every account here, the same trust decision as minting an
admin key.

Inbound federation: the upstream identity providers people can sign in
*through* - FlareID as the OIDC relying party / SAML service provider, the
reverse of `/clients` and `/saml/service-providers`. Each enabled provider
puts a "Continue with ..." button on the sign-in page.

```json
{
  "name": "Entra ID",
  "protocol": "oidc",
  "enabled": true,
  "jit": true,
  "jit_domain": "example.com",
  "config": {
    "issuer": "https://login.microsoftonline.com/<tenant>/v2.0",
    "client_id": "...",
    "client_secret": "...",
    "scopes": "openid profile email"
  }
}
```

For OIDC `config` takes `issuer` (https; discovery is fetched and cached),
`client_id`, `client_secret` (write-only: `GET` returns only `secret_set`,
and an omitted secret on PATCH keeps the stored one) and optional `scopes`.
The redirect URI to register upstream is `<origin>/federation/oidc/callback`;
the flow is PKCE-protected and the returned `id_token` is verified against
the provider's JWKS.

For SAML `config` takes `sso_url`, `certificate` (the IdP's signing cert -
responses are verified against it, not against anything the document
embeds), `idp_entity_id`, and optional `nameid_format` and `attr_map`
(upstream attribute name → `email` / `given_name` / `family_name` / `name` /
`preferred_username`). The SP entity ID is `<issuer>/federation/saml/{id}`
and the ACS URL `<origin>/federation/saml/acs/{id}`; responses must be
signed (response or assertion) and pass audience, recipient, issuer and
validity-window checks.

`jit` creates a local account when an upstream identity matches nothing:
first sign-in links a `federated_identities` row either way - by the stored
link, by UPN/email adoption, or by JIT. The JIT account's domain is
`jit_domain`, else the claim's email domain when it is managed, else the
default domain; usernames get a numeric suffix on collision. `DELETE` drops
the provider and its identity links - the local accounts stay.

### `GET /access/requests`, `POST /access/requests/{id}`

Scope: `groups:read` (reads) / `groups:write` (decisions).

The queue behind My account's "Request access" card. People ask for a static
group that allows requests (`requestable` on the group); `GET` defaults to
the pending ones and `status` filters (`pending`, `approved`, `denied`,
`cancelled`, `all`). `POST .../{id}` decides one still waiting:

```json
{ "decision": "approved", "note": "welcome aboard" }
```

An approval writes the membership exactly like `POST /groups/{id}/members`
does - the SCIM push and the admin-role-group guard ride along, so approving
into a role-granting group needs `*` just like the members endpoint.

### `GET|POST /access/campaigns`, `GET /access/campaigns/{id}`, `POST /access/campaigns/{id}/close`, `POST /access/campaigns/{id}/items/{item_id}`

Scope: `groups:read` (reads) / `groups:write` (writes).

Certification campaigns: a periodic review of who should keep a group. `POST
/access/campaigns` starts one over a set of group ids:

```json
{ "name": "Q1 contractors review", "group_ids": [12, 15] }
```

Every assigned membership of the named static groups becomes a review item,
snapshotted at creation - a member added later is not under review, and a
dynamic group in scope contributes nothing (its membership follows a rule,
so change the rule instead). `GET .../{id}` returns the campaign plus its
items; each pending item is decided with:

```json
{ "decision": "certify" }
```

`"revoke"` removes the member immediately. `POST .../{id}/close` ends the
review; items still pending keep their membership and count as unreviewed.

### `GET|PUT /integrations/cloudflare-one`, `POST /integrations/cloudflare-one/sync`

Scope: `cfone:read` (GET) / `cfone:write` (writes).

The Cloudflare One (Zero Trust) connection: `account_id` plus an API token
with Zero Trust Edit, and optionally the `team` name and `access_aud` of the
Access application protecting the admin console (set both and every console
request must carry that application's JWT). `PUT` takes
`{ "account_id", "api_token"?, "team"?, "access_aud"?, "lists"? }` where
`lists` names the gateway-list syncs to run (`watchlist`, `deprovisioned`,
`managed-domains`, `auth-fail-ips`); the token is write-only and never
returned, `api_token_set` reports it. Clearing `account_id` disconnects.
`POST .../sync` runs the sync immediately (the scheduled job runs it anyway)
and answers with the synced and failed list keys. A group's own email list
is its `cf_list_sync` flag on `PATCH /groups/{id}`.

### `PUT|DELETE /users/{username}/watch`

Scope: `cfone:write`.

The risk watchlist: `PUT` with `{ "reason", "ttl_hours"? }` flags a user
(`ttl_hours` 0 or absent keeps the flag until cleared), `DELETE` removes
them. Membership lives in the `Risk watchlist` system group, so it syncs to
SCIM targets and Cloudflare One lists like any group; a burst of failed
sign-ins flags someone automatically for 24h. A policy's `max_risk` cap and
a user page's Cloudflare risk readout use the same connection.

### `POST /api-keys`

Scope: `admin`.

```json
{ "name": "terraform", "scopes": ["directory:write", "clients:write"] }
```

The response is the only time the token is returned.

### `POST /recovery/admin-reset`

**Bootstrap token only**, and the one route it still answers after setup is
complete. Re-creates or re-enables a Super Admin and resets their password,
loudly, in the audit log.

```json
{ "username": "admin", "password": "optional - generated if omitted" }
```

It exists because the alternative, for a locked-out deployment, is hand-editing
D1. Delete the `BOOTSTRAP_TOKEN` secret if you would rather it did not.

## A complete provisioning run

Note the ordering: `complete` last.

```bash
BASE=https://idp.example.com
TOKEN=$BOOTSTRAP_TOKEN

# 1. Domain, administrator, settings - but NOT complete.
curl -sS -X POST "$BASE/api/v1/setup" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"domain":"example.com","admin":{"username":"admin"},
       "default_password":"a-shared-demo-password","new_user_password_mode":"default"}'

# 2. The directory, in chunks of 100.
curl -sS -X POST "$BASE/api/v1/directory/import" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d @directory.json

# 3. A relying party.
curl -sS -X POST "$BASE/api/v1/clients" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"Cloudflare Access",
       "redirect_uris":["https://team.cloudflareaccess.com/cdn-cgi/access/callback"]}'

# 4. A long-lived key for later, while the bootstrap token still works.
curl -sS -X POST "$BASE/api/v1/api-keys" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"ci","scopes":["directory:write"]}'

# 5. Last.
curl -sS -X POST "$BASE/api/v1/setup" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"complete":true}'
```

A worked implementation of exactly this, including chunking and the error
handling, is in the ai-horizon repository as
`scripts/bootstrap-flareid.mjs` and `scripts/lib/flareid-api.mjs`.
