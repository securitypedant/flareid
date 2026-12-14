# Require MFA from automation

Set up multi-factor authentication for a group without touching the console: bind the group to a policy that requires a second factor, and give people an authenticator app secret that FlareID generates. Useful for labs, demos and scripted installs.

Everything here needs an [API key](api.md) with the `admin` scope.

## 1. Require a second factor for a group

```sh
curl -X POST https://idp.example.com/api/v1/security/policies \
  -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"name":"IT Admins need MFA","requirement":"mfa","priority":10,"groups":["IT Admins"]}'
```

- The call is safe to repeat. If a policy with that name exists, it's updated instead: the fields you send change, and `groups` replaces the groups it applies to.
- Lower `priority` wins when several policies match someone.
- `GET /api/v1/security/policies` lists them, with each policy's groups by name and id.

From now on, everyone in **IT Admins** needs a second factor at sign-in. See [Policies](policies.md).

## 2. Give someone an authenticator app

```sh
curl -X POST https://idp.example.com/api/v1/users/itadmin/factors/totp \
  -H "Authorization: Bearer $KEY"
```

```json
{ "factor_id": "totp", "secret": "JBSWY3DP...", "otpauth_uri": "otpauth://totp/...", "rotated": false }
```

- **The secret is shown once.** Turn `otpauth_uri` into a QR code, or type the secret into any authenticator app (standard 6-digit, 30-second codes).
- **It works like a self-enrolled authenticator.** At the next sign-in, the person enters their password and then a code.
- **Calling it again replaces the secret.** The old one stops working; that's the way to get a new one, because secrets can't be read back.
- **Their sessions are signed out**, as after any credential change.

## Check and reset

- `GET /api/v1/users/itadmin/factors` lists the person's second factors, never secrets (needs only `users:read`).
- `DELETE /api/v1/users/itadmin/factors/{type}` removes one factor and leaves the others. The type is `totp`, `email_otp`, `sms_otp`, `security_questions` or `backup_codes`. If a policy still requires a second factor and none is left, they enrol one at their next sign-in.

SMS codes and security questions can't be set up this way: they need a verified phone number or the person's own answers.
