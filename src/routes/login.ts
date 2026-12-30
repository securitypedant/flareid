import { accessLogoutPlan } from "../lib/access-logout.js";
import { canSignIn } from "../lib/admin-roles.js";
import { isFactorEnabled, mfaRequiredFor, secondFactorGate, userHasPasskey, isAdministrator, policyForUser } from "../lib/auth-policy.js";
import { deviceCertVerified } from "../lib/cfone.js";
import { addSignal, assessSignIn, isRiskLevel, noteFailedMfa, noteFailedPassword, riskPolicyFor, RISK_LEVELS, type ApplyOptions } from "../lib/risk.js";
import { breachCount } from "../lib/breached-passwords.js";
import { EMAIL_OTP_MINUTES, loginScope, maskEmail, sendEmailOtp, userHasEmailOtp, verifyEmailOtp } from "../lib/email-otp.js";
import { maskPhone, sendSmsOtp, SMS_OTP_MINUTES, verifySmsOtp } from "../lib/sms-otp.js";
import { challengeQuestions, KBA_MAX_ANSWER, userHasSecurityQuestions, verifyAnswers } from "../lib/security-questions.js";
import type { UserRow } from "../lib/types.js";
import { frontchannelLogoutPage, frontchannelTargets } from "../lib/frontchannel.js";
import { randomToken } from "../lib/tokens.js";
import { authenticationOptions, finishAuthentication } from "../lib/passkeys.js";
import { Hono, type Context } from "hono";
import type { Env } from "../env.js";
import { AUTH_MESSAGES, fieldMsg, loginAppearance, mfaForm, msg, renderAuthMessage, requestLocale, sendLoginForm, type MfaFactors } from "../lib/login-views.js";
import { matchLocale, t, type MessageKey } from "../lib/i18n.js";
import { brandFor, domainFromHint, type Brand } from "../lib/brands.js";
import { accessFor } from "../lib/admin-roles.js";
import { grants } from "../lib/permissions.js";
import { getClientByClientId, getUserById, getUserByLoginIdentifier, getUserGroupIds } from "../lib/db.js";
import { resolveLoginIdentifier } from "../lib/identifier.js";
import { turnstileRefused } from "../lib/turnstile.js";
import { hashPassword, storedHashFormat, upgradePasswordHashIfNeeded, verifyPassword, type StoredPassword } from "../lib/password.js";
import { timed } from "../lib/metrics.js";
import { claimTotpCounter, matchTotpCounter } from "../lib/totp.js";
import { unsealMaybe } from "../lib/sealed.js";
import {
  deleteLoginFlow,
  deletePendingMfa,
  extendPendingMfa,
  getLoginFlow,
  getPendingMfa,
  isSealedFlowId,
  sealLoginFlow,
  storeLoginFlow,
  storePendingMfa,
  type LoginFlow,
} from "../lib/authorize-state.js";
import { clearSessionCookies, createSession, getSession, getSessionUserId, revokeSession } from "../lib/sessions.js";
import { finishOidcAuthorize, respondAuthorize } from "./authorize.js";
import { issueSamlResponse } from "./saml.js";
import { amrSatisfiesMfa, appAccessAllowed, appPolicy, appPostureDenied, appRequiresMfa, getSpById } from "../lib/saml/service-providers.js";
import { buildErrorResponse } from "../lib/saml/messages.js";
import { b64encode } from "../lib/saml/xml.js";
import { samlPostForm } from "../lib/saml/post-form.js";
import { isMfaRequired, isSetupCompleted } from "../lib/settings.js";
import { isSuperAdmin } from "../lib/middleware.js";
import { logAudit } from "../lib/audit.js";
import { withLifetimeApplied } from "../lib/account-lifetime.js";
import { PASSWORD_CHANGE_PATH, passwordChangeHolds } from "../lib/password-state.js";
import { clearLoginAttempts, clearMfaAttempts, getClientIp, loginRateKey, recordLoginAttempt, recordMfaAttempt, recordRateAttempt } from "../lib/rate-limit.js";
import { hasUnusedBackupCodes, verifyAndConsumeBackupCode } from "../lib/backup-codes.js";
import { isDeviceTrusted, trustDevice } from "../lib/trusted-devices.js";
import { secondStepFactors } from "../lib/second-step.js";

export const login = new Hono<{ Bindings: Env }>();

/**
 * Where a direct login may send the browser afterwards: a path on this origin,
 * nothing else. "//evil.test" and "/\\evil.test" are protocol-relative to
 * browsers, so a leading slash alone is not enough. Capped in length, since it
 * rides inside the sealed flow.
 */
export function safeNextPath(next: string | undefined): string {
  if (!next || next.length > 512 || !next.startsWith("/") || next.startsWith("//") || next.startsWith("/\\")) return "/account";
  if (/[\u0000-\u001f\u007f]/.test(next)) return "/account";
  return next;
}

/**
 * A hash of a random password with the deployment's current hasher, verified
 * against on every miss. Computed once per isolate and per hasher: it is a
 * constant, not request state, and hashing it per request would double the
 * cost of every failed sign-in.
 */
const dummyHashes = new Map<string, Promise<StoredPassword>>();
function dummyPasswordHash(env: Env, hasher?: "scrypt" | "pbkdf2"): Promise<StoredPassword> {
  const key = hasher ?? env.PASSWORD_HASHER ?? "scrypt";
  if (!dummyHashes.has(key)) {
    dummyHashes.set(
      key,
      hashPassword(crypto.randomUUID(), { PASSWORD_HASHER: key }).then((h) => ({ password_hash: h.hash, password_salt: h.salt, password_iterations: h.iterations }))
    );
  }
  return dummyHashes.get(key)!;
}

/**
 * The brand an administrator asked to preview with /login?brand_preview=<id>
 * (or "default"): only for a signed-in, active account holding branding:read.
 * Anyone else gets the ordinary sign-in page, so the parameter tells an
 * outsider nothing - not even which brand ids exist.
 */
async function brandPreview(c: Context<{ Bindings: Env }>): Promise<Brand | null> {
  const raw = c.req.query("brand_preview");
  if (!raw) return null;
  const id = raw === "default" ? "default" : /^\d{1,12}$/.test(raw) ? Number(raw) : null;
  if (id === null) return null;
  const userId = await getSessionUserId(c.req.raw, c.env);
  const user = userId ? await getUserById(c.env, userId) : null;
  if (!user || user.status !== "active" || !grants((await accessFor(c.env, user.id)).perms, "branding:read")) return null;
  const brand = await brandFor(c.env, { brandId: id });
  return id !== "default" && brand.id === null ? null : brand;
}

/** Direct login entry point for /account and /admin - not tied to an OIDC request. */
login.get("/login", async (c) => {
  const next = safeNextPath(c.req.query("next"));

  // A preview renders the form for a signed-in administrator, who is otherwise sent on.
  const preview = await brandPreview(c);
  if (preview) {
    const appearance = await loginAppearance(c, { brand: preview });
    const flowId = await sealLoginFlow(c.env, { kind: "direct", next: "/admin/branding", locale: appearance.locale });
    const notice = preview.id === null ? t(appearance.locale, "login.previewDefault") : t(appearance.locale, "login.previewNamed", { name: preview.name });
    return sendLoginForm(c, flowId, appearance, undefined, notice);
  }

  const existingUserId = await getSessionUserId(c.req.raw, c.env);
  if (existingUserId) return c.redirect(next, 302);

  // A fresh deployment: nobody to sign in as until /setup creates someone.
  // (An administrator created over the API before setup completes can sign in,
  // and lands on /admin/setup.)
  if (!(await isSetupCompleted(c.env)) && !(await c.env.DB.prepare("SELECT 1 FROM users LIMIT 1").first())) return c.redirect("/setup", 302);

  // Sealed rather than stored: this page is anonymous, and a KV write per page
  // load let anyone spend the deployment's write quota (see sealLoginFlow).
  // A ?domain= or ?login_hint= brands the page, and rides in the flow so the
  // posts that follow keep the brand.
  // The page's language rides in the flow the same way.
  const brandDomain = domainFromHint(c.req.query("domain")) ?? domainFromHint(c.req.query("login_hint"));
  const appearance = await loginAppearance(c, { domain: brandDomain });
  const flowId = await sealLoginFlow(c.env, { kind: "direct", next, ...(brandDomain ? { brandDomain } : {}), locale: appearance.locale });
  const deniedKey = { "1": "login.error.denied", device: "login.error.device_cert", risk: "login.error.risk" }[c.req.query("denied") ?? ""] as MessageKey | undefined;
  const denied = deniedKey ? msg(deniedKey) : c.req.query("denied") ? msg("login.error.denied") : undefined;
  return sendLoginForm(c, flowId, appearance, denied);
});

/**
 * The sign-in form's language links: the same flow, shown in another
 * language (?lang= also sets the language cookie, in requestLocale). A sealed
 * flow is resealed with the new language - no storage, so still nothing an
 * anonymous request can spend; a stored flow keeps its id, and the cookie
 * carries the choice. An expired or unknown flow starts a fresh sign-in.
 */
login.get("/login/language", async (c) => {
  const lang = matchLocale(c.req.query("lang"));
  const flowId = c.req.query("flow_id") ?? "";
  const flow = await getLoginFlow(c.env, flowId);
  if (!flow || !lang) return c.redirect(lang ? `/login?lang=${encodeURIComponent(lang)}` : "/login", 302);
  const appearance = await loginAppearance(c, { domain: flow.brandDomain, clientId: flow.kind === "oidc" ? flow.request.clientId : null });
  const id = isSealedFlowId(flowId) ? await sealLoginFlow(c.env, { ...flow, locale: appearance.locale }) : flowId;
  return sendLoginForm(c, id, appearance);
});

login.post("/logout", async (c) => {
  const session = await getSession(c.req.raw, c.env);
  // Back-channel first: notifySessionRevoked reads session_clients, which
  // frontchannelTargets then consumes (and deletes) for the iframe page.
  if (session) await revokeSession(c.env, session.id);
  const targets = session ? await frontchannelTargets(c.env, session.id) : [];
  for (const sc of clearSessionCookies()) c.header("Set-Cookie", sc, { append: true });
  // With CF_TEAM_DOMAIN set, the last hop is Cloudflare Access's logout
  // (returnTo = this /login), so an Access session doesn't sign them back in.
  // When Access would refuse to come back here, its logout is loaded in a
  // frame on the interstitial instead (lib/access-logout.ts).
  const { next, frame } = await accessLogoutPlan(c.env, c.req.url);
  if (frame) targets.push(frame);
  if (targets.length) {
    // The iframes finish first; then the page navigates to `next`.
    const { html, frameSrc } = frontchannelLogoutPage(c.get("appName"), targets, next, await requestLocale(c));
    c.header("X-FlareID-Frame-Src", frameSrc);
    return c.html(html);
  }
  // No Clear-Site-Data: Chrome can stall a navigation for a long time clearing
  // the cache, so sign-out appeared to hang. Signed-in pages are sent
  // Cache-Control: no-store (security-headers.ts), so nothing is cached anyway.
  return c.redirect(next, 302);
});

/**
 * What happens at the end of a completed login: most flows end in a redirect
 * (back to the RP with a code, or to wherever a direct login was heading),
 * while a SAML flow ends in an auto-submitting POST form carrying the
 * response to the service provider's ACS.
 */
export type LoginFlowOutcome =
  | { type: "redirect"; to: string; responseMode?: string }
  | { type: "saml-post"; acsUrl: string; samlResponse: string; relayState: string | null };

/** Lets the risk engine's Cloudflare list sync finish after the response. */
function riskDefer(c: { executionCtx: { waitUntil(p: Promise<unknown>): void }; req: { raw: Request } }): ApplyOptions {
  return { defer: (p) => c.executionCtx.waitUntil(p), request: c.req.raw };
}

export async function completeLoginFlow(
  env: Env,
  flow: LoginFlow,
  userId: number,
  amr: string[],
  request: Request,
  user: { mfa_enabled: number; email_otp_enabled: number; sms_otp_enabled?: number; security_questions_enabled: number }
): Promise<{ outcome: LoginFlowOutcome; setCookies: string[] }> {
  // Roles decide whether this account may sign in at all (permission "signin").
  if (!(await canSignIn(env, userId))) return { outcome: { type: "redirect", to: "/login?denied=1" }, setCookies: clearSessionCookies() };

  // Policy-level sign-in conditions, checked before any session is minted:
  // a policy can require a verified WARP device certificate and/or cap the
  // Cloudflare ZT risk level. Both deny rather than downgrade - there is no
  // weaker session for someone who fails posture.
  const policy = await policyForUser(env, userId);
  if (policy?.device_cert && !deviceCertVerified(request)) {
    await logAudit(env, null, "login.denied_device_cert", policy.name, { user_id: userId }, request);
    return { outcome: { type: "redirect", to: "/login?denied=device" }, setCookies: clearSessionCookies() };
  }
  // The risk engine sees every sign-in before a session exists (lib/risk.ts):
  // its signals can raise the level, and the level can stop the sign-in.
  const assessed = await assessSignIn(env, userId, request, { request });
  const { level, policy: riskPolicy } = await riskPolicyFor(env, userId);
  if (riskPolicy?.signIn === "block") {
    const upn = (await getUserById(env, userId))?.upn ?? String(userId);
    await logAudit(env, { id: userId, upn }, "login.denied_user_risk", upn, { level, score: assessed?.score ?? null }, request);
    return { outcome: { type: "redirect", to: "/login?denied=risk" }, setCookies: clearSessionCookies() };
  }
  // A policy's risk cap reads FlareID's level, which includes Cloudflare's
  // Zero Trust level when that signal is on ("info" is below every level).
  if (policy?.max_risk) {
    const cap = policy.max_risk === "info" ? "none" : policy.max_risk;
    if (isRiskLevel(cap) && RISK_LEVELS.indexOf(level) > RISK_LEVELS.indexOf(cap)) {
      const upn = (await getUserById(env, userId))?.upn ?? String(userId);
      await logAudit(env, { id: userId, upn }, "login.denied_risk", policy.name, { level, max: policy.max_risk }, request);
      return { outcome: { type: "redirect", to: "/login?denied=risk" }, setCookies: clearSessionCookies() };
    }
  }

  const { sessionId, setCookies } = await createSession(env, userId, amr, request);

  // Until initial setup is complete, always land on the setup wizard -
  // regardless of whether this login came from an OIDC request or a direct
  // /account visit - nothing else should be usable yet.
  const setupCompleted = await isSetupCompleted(env);
  if (!setupCompleted) {
    return { outcome: { type: "redirect", to: "/admin/setup" }, setCookies };
  }

  // Once setup is done, MFA can be made mandatory - anyone without a second
  // factor enrolled gets forced through setup before reaching their original
  // destination, whether that's a direct /account visit or an OIDC login to a
  // relying party.
  // The user's authentication policy decides; a passkey sign-in (amr "hwk") is
  // already multi-factor.
  const gateUser = { id: userId, mfa_enabled: user.mfa_enabled, email_otp_enabled: user.email_otp_enabled, sms_otp_enabled: user.sms_otp_enabled ?? 0, security_questions_enabled: user.security_questions_enabled };
  if ((await secondFactorGate(env, gateUser, amr)) !== "ok") {
    const resumeFlowId = await storeLoginFlow(env, { ...flow, resumeFor: userId });
    return { outcome: { type: "redirect", to: `/account/mfa/setup?resume=${resumeFlowId}` }, setCookies };
  }

  // "Must change password at next sign-in", or a password past its maximum
  // age: the flow is parked the same way until a new password is chosen.
  const pwUser = await getUserById(env, userId);
  if (pwUser && (await passwordChangeHolds(env, pwUser, amr))) {
    const resumeFlowId = await storeLoginFlow(env, { ...flow, resumeFor: userId });
    return { outcome: { type: "redirect", to: `${PASSWORD_CHANGE_PATH}?resume=${resumeFlowId}` }, setCookies };
  }

  if (flow.kind === "direct") return { outcome: { type: "redirect", to: safeNextPath(flow.next) }, setCookies };

  if (flow.kind === "saml") {
    const sp = await getSpById(env, flow.request.spId);
    const fullUser = await getUserById(env, userId);
    if (!sp || !fullUser) return { outcome: { type: "redirect", to: "/account" }, setCookies };
    // App assignment, re-evaluated after authentication like the signin
    // permission above: the request gets a signed RequestDenied at its ACS.
    if (!appAccessAllowed(sp, await getUserGroupIds(env, fullUser.id), fullUser.id)) {
      await logAudit(env, fullUser, "saml.request_rejected", sp.entity_id, { reason: "app_not_assigned" }, request);
      const samlResponse = b64encode(await buildErrorResponse(env, { acsUrl: flow.request.acsUrl, requestId: flow.request.requestId, statusDetail: "RequestDenied" }));
      return { outcome: { type: "saml-post", acsUrl: flow.request.acsUrl, samlResponse, relayState: flow.request.relayState }, setCookies };
    }
    const spPolicy = await appPolicy(env, sp.policy_id);
    if (await appPostureDenied(env, spPolicy, request, fullUser.id)) {
      await logAudit(env, fullUser, "saml.request_rejected", sp.entity_id, { reason: "posture_policy" }, request);
      const samlResponse = b64encode(await buildErrorResponse(env, { acsUrl: flow.request.acsUrl, requestId: flow.request.requestId, statusDetail: "RequestDenied" }));
      return { outcome: { type: "saml-post", acsUrl: flow.request.acsUrl, samlResponse, relayState: flow.request.relayState }, setCookies };
    }
    // The app demands a factor this sign-in never presented - reachable when
    // the user has no method enrolled, so the pending-MFA step could not run.
    // Withhold the assertion; the SP gets RequestDenied like every denial here.
    if (appRequiresMfa(sp, spPolicy) && !amrSatisfiesMfa(amr, { admin: await isAdministrator(env, fullUser.id) })) {
      await logAudit(env, fullUser, "saml.request_rejected", sp.entity_id, { reason: "mfa_required" }, request);
      const samlResponse = b64encode(await buildErrorResponse(env, { acsUrl: flow.request.acsUrl, requestId: flow.request.requestId, statusDetail: "RequestDenied" }));
      return { outcome: { type: "saml-post", acsUrl: flow.request.acsUrl, samlResponse, relayState: flow.request.relayState }, setCookies };
    }
    const issued = await issueSamlResponse(env, sp, flow.request, fullUser, sessionId, new Date());
    // Already answered (a replayed request): the sign-in still stands, but no second response.
    if (!issued) return { outcome: { type: "redirect", to: "/account" }, setCookies };
    await logAudit(env, fullUser, "saml.assertion_issued", sp.entity_id, { request_id: flow.request.requestId }, request);
    return { outcome: { type: "saml-post", ...issued }, setCookies };
  }

  const { redirectTo } = await finishOidcAuthorize(env, request, flow.request, userId, amr, sessionId);
  return { outcome: { type: "redirect", to: redirectTo, responseMode: flow.request.responseMode }, setCookies };
}

login.post("/login", async (c) => {
  const body = await c.req.parseBody();
  const flowId = String(body.flow_id ?? "");
  // Bounded like the recovery form: the identifier becomes a rate-limit key
  // and an audit target, so its size must not be the caller's choice.
  const upn = String(body.upn ?? "").slice(0, 254);
  const password = String(body.password ?? "").slice(0, 1024);
  const ip = getClientIp(c.req.raw);

  const flow = await getLoginFlow(c.env, flowId);
  if (!flow) return renderAuthMessage(c, 400, AUTH_MESSAGES.expired);
  const appearance = await loginAppearance(c, { domain: flow.brandDomain, locale: flow.locale, clientId: flow.kind === "oidc" ? flow.request.clientId : null });

  // Bot protection, before anything that costs: no account lookup, no
  // password hash, and no count against the account's failure budget - a bot
  // that cannot solve the challenge must not be able to lock its victim out
  // either. Not audited (a flood would fill the log); the Worker log has it.
  if (await turnstileRefused(c, body, "login")) return sendLoginForm(c, flowId, appearance, msg("turnstile.failed"));

  // Resolve first: the bucket must bind to the account, not the spelling, or
  // "admin", " admin" and "admin@x" would each get their own failure budget.
  // Recording before verifying keeps the increment and the limit decision
  // atomic - a burst can never see a stale under-limit count.
  const resolution = await resolveLoginIdentifier(c.env, upn);
  // An account past its active period is inactive from that moment (lib/account-lifetime.ts).
  const user = await withLifetimeApplied(c.env, resolution.user);
  const rateKey = loginRateKey(upn, user);

  if (await recordLoginAttempt(c.env, rateKey, ip)) {
    await logAudit(c.env, null, "login.rate_limited", user ? user.upn : upn.trim().toLowerCase(), { ip }, c.req.raw);
    return sendLoginForm(c, flowId, appearance, msg("common.tooManyAttempts"));
  }

  // An unknown or disabled account still costs a real hash verification, so
  // the response time no longer tells an attacker which usernames exist
  // (previously ~70 ms for a real account against ~5 ms for a miss). And the
  // cost must not depend on the account's stored format - a legacy PBKDF2 row
  // would otherwise verify cheaply and expose the account again. So every
  // failure is padded to one scrypt plus one PBKDF2 verification, whichever
  // of them the real attempt already paid. An account with no usable
  // password (imported, awaiting an invitation) fails instantly without this.
  const usable = user && user.status === "active" && !user.password_hash.startsWith("!");
  const valid = usable ? await timed(c.env, "auth.verify", verifyPassword(password, user)) : false;
  if (!valid) {
    const format = usable ? storedHashFormat(user) : null;
    if (format !== "scrypt") await verifyPassword(password, await dummyPasswordHash(c.env, "scrypt"));
    if (format !== "pbkdf2") await verifyPassword(password, await dummyPasswordHash(c.env, "pbkdf2"));
  }

  if (!valid || !user) {
    // An ambiguous bare name resolves to no user - the audit reason lets an
    // admin see a real user failing because their local part collides, while
    // the sign-in form shows the same generic failure as a wrong password.
    await logAudit(c.env, null, "login.failed", user ? user.upn : upn.trim().toLowerCase(), { ip, ...(resolution.ambiguous ? { reason: "ambiguous_identifier" } : {}) }, c.req.raw);
    // Failed passwords are a risk signal (a burst, or a slow build-up) and feed
    // the per-IP spraying check - lib/risk.ts. Counted in rate_limits, not by
    // scanning audit_log rows an attacker can add to.
    if (user) await noteFailedPassword(c.env, user.id, ip, riskDefer(c));
    return sendLoginForm(c, flowId, appearance, fieldMsg("login.error.credentials"));
  }

  await clearLoginAttempts(c.env, rateKey, ip);
  // Legacy PBKDF2 hashes move to scrypt now, while the password is in hand.
  if (await upgradePasswordHashIfNeeded(c.env, user, password)) {
    await logAudit(c.env, null, "user.password_rehashed", user.upn, undefined, c.req.raw);
  }

  if (!(await isSetupCompleted(c.env)) && !(await isSuperAdmin(c.env, user.id))) {
    return sendLoginForm(c, flowId, appearance, msg("login.error.setupIncomplete"));
  }

  // The risk engine looks at this sign-in now, while the password is in hand
  // (the breached-password check) and before the second step is decided: a
  // level can block the sign-in or ask for a second factor every time.
  if ((await import("../lib/risk.js").then((m) => m.getRiskSettings(c.env))).signals.breached_password.enabled) {
    const breaches = await breachCount(password);
    if (breaches) await addSignal(c.env, user.id, "breached_password", { ip, detail: `The password used appears in ${breaches} known breaches`, dedupeMinutes: 24 * 60 });
  }
  await assessSignIn(c.env, user.id, c.req.raw, riskDefer(c));
  const { level: riskLevel, policy: riskPolicy } = await riskPolicyFor(c.env, user.id);
  if (riskPolicy?.signIn === "block") {
    await logAudit(c.env, user, "login.denied_user_risk", user.upn, { level: riskLevel }, c.req.raw);
    return sendLoginForm(c, flowId, appearance, msg("login.error.risk"));
  }
  const riskWantsStep = riskPolicy?.signIn === "mfa";

  // Second step: the authenticator app when enrolled (unless this device is
  // remembered); otherwise email codes or security questions when enrolled;
  // otherwise a passkey when the user's policy needs a second factor.
  const factors = await secondStepFactors(c.env, user);
  const { totp, passkey, backupCodes, emailOtp, smsOtp, securityQuestions } = factors;
  // The app this flow ends at may demand a second factor on its own
  // (require_mfa), even when the user's policy does not: a password-only
  // sign-in takes the step too, as long as they have a method to answer with.
  const target = flow.kind === "oidc" ? await getClientByClientId(c.env, flow.request.clientId) : flow.kind === "saml" ? await getSpById(c.env, flow.request.spId) : null;
  const targetPolicy = target ? await appPolicy(c.env, target.policy_id) : null;
  const appWantsStep = (target ? appRequiresMfa(target, targetPolicy) : false) && (totp || passkey || backupCodes || emailOtp || smsOtp || securityQuestions);
  // A risk level that asks for a second factor every time skips the
  // remembered-device shortcut too.
  const needsStep = totp
    ? appWantsStep || riskWantsStep || !(await isDeviceTrusted(c.env, c.req.raw, user.id))
    : backupCodes || emailOtp || smsOtp || securityQuestions || appWantsStep || (passkey && (riskWantsStep || (await mfaRequiredFor(c.env, user.id))));
  if (needsStep) {
    const mfaId = await storePendingMfa(c.env, user.id, flowId, appearance.locale);
    // Identified now: the second step wears the person's brand (in the same language).
    const mfaAppearance = await loginAppearance(c, { userId: user.id, locale: appearance.locale });
    // Security questions as the only method: ask them straight away.
    if (securityQuestions && !totp && !emailOtp && !smsOtp && !passkey) {
      const pending = (await getPendingMfa(c.env, mfaId))!;
      const questions = await challengeQuestions(c.env, mfaId, pending);
      if (questions) return c.html(mfaForm(mfaId, mfaAppearance, undefined, factors, undefined, { questions }));
    }
    return c.html(mfaForm(mfaId, mfaAppearance, undefined, factors));
  }

  const amr = totp ? ["pwd", "mfa_remembered_device"] : ["pwd"];
  await deleteLoginFlow(c.env, flowId);
  const { outcome, setCookies } = await completeLoginFlow(c.env, flow, user.id, amr, c.req.raw, user);
  for (const sc of setCookies) c.header("Set-Cookie", sc, { append: true });
  if (totp) await logAudit(c.env, user, "login.mfa_skipped_trusted_device", user.upn, undefined, c.req.raw);
  await logAudit(c.env, user, "login.success", user.upn, { amr }, c.req.raw);
  if (outcome.type === "saml-post") {
    return c.html(samlPostForm(c.get("appName"), outcome.acsUrl, outcome.samlResponse, outcome.relayState));
  }
  return respondAuthorize(c, outcome.to, outcome.responseMode);
});

// Passkey sign-in (discoverable credentials, no username typed).
login.get("/login/passkey/options", async (c) => {
  const flowId = c.req.query("flow_id") ?? "";
  if (!(await isFactorEnabled(c.env, "passkey"))) return c.json({ error: "passkeys are not enabled" }, 403);
  if (!(await getLoginFlow(c.env, flowId))) return c.json({ error: "expired" }, 400);
  const attempt = randomToken(16);
  return c.json({ attempt, options: await authenticationOptions(c.env, attempt) });
});

login.post("/login/passkey", async (c) => {
  const body = await c.req.parseBody();
  const flowId = String(body.flow_id ?? "");
  const flow = await getLoginFlow(c.env, flowId);
  if (!flow) return renderAuthMessage(c, 400, AUTH_MESSAGES.expired);
  const appearance = await loginAppearance(c, { domain: flow.brandDomain, locale: flow.locale, clientId: flow.kind === "oidc" ? flow.request.clientId : null });
  let response: unknown;
  try {
    response = JSON.parse(String(body.response ?? "").slice(0, 16_384));
  } catch {
    response = null;
  }
  const userId = response ? await finishAuthentication(c.env, String(body.attempt ?? ""), response as never) : null;
  const user = userId ? await getUserById(c.env, userId) : null;
  // The factor switch is a gate, not only UI: a disabled passkey factor must
  // not authenticate or enrol, however the request arrived.
  if (!user || user.status !== "active" || !(await isFactorEnabled(c.env, "passkey"))) {
    await logAudit(c.env, null, "login.passkey_failed", undefined, { ip: getClientIp(c.req.raw) }, c.req.raw);
    return sendLoginForm(c, flowId, appearance, msg("login.error.passkey"));
  }
  if (!(await isSetupCompleted(c.env)) && !(await isSuperAdmin(c.env, user.id))) {
    return sendLoginForm(c, flowId, appearance, msg("login.error.setupIncomplete"));
  }
  const amr = ["hwk", "mfa"];
  await deleteLoginFlow(c.env, flowId);
  const { outcome, setCookies } = await completeLoginFlow(c.env, flow, user.id, amr, c.req.raw, user);
  for (const sc of setCookies) c.header("Set-Cookie", sc, { append: true });
  await logAudit(c.env, user, "login.success", user.upn, { amr }, c.req.raw);
  if (outcome.type === "saml-post") return c.html(samlPostForm(c.get("appName"), outcome.acsUrl, outcome.samlResponse, outcome.relayState));
  return respondAuthorize(c, outcome.to, outcome.responseMode);
});

// The second step with a passkey instead of a code.
login.get("/login/mfa/passkey/options", async (c) => {
  const pending = await getPendingMfa(c.env, c.req.query("mfa_id") ?? "");
  if (!pending) return c.json({ error: "expired" }, 400);
  const attempt = randomToken(16);
  return c.json({ attempt, options: await authenticationOptions(c.env, attempt, pending.userId) });
});

login.post("/login/mfa/passkey", async (c) => {
  const body = await c.req.parseBody();
  const mfaId = String(body.mfa_id ?? "");
  const pending = await getPendingMfa(c.env, mfaId);
  if (!pending) return renderAuthMessage(c, 400, AUTH_MESSAGES.expired);
  const flow = await getLoginFlow(c.env, pending.flowId);
  if (!flow) return renderAuthMessage(c, 400, AUTH_MESSAGES.expired);
  const appearance = await loginAppearance(c, { userId: pending.userId, locale: pending.locale });
  let response: unknown;
  try {
    response = JSON.parse(String(body.response ?? "").slice(0, 16_384));
  } catch {
    response = null;
  }
  const provedUser = response ? await finishAuthentication(c.env, String(body.attempt ?? ""), response as never) : null;
  const user = await getUserById(c.env, pending.userId);
  // The same gate at verify time as at offer time: a passkey factor the
  // administrator switched off stops authorizing sign-ins.
  const passkeyAllowed = user !== null && (await isFactorEnabled(c.env, "passkey"));
  if (!user || user.status !== "active" || !passkeyAllowed || provedUser !== pending.userId) {
    await logAudit(c.env, null, "login.mfa_failed", user?.upn, { method: "passkey" }, c.req.raw);
    if (user) await noteFailedMfa(c.env, user.id, getClientIp(c.req.raw), riskDefer(c));
    const factors = user ? await secondStepFactors(c.env, user) : { totp: false, passkey: true };
    return c.html(mfaForm(mfaId, appearance, msg("mfa.error.passkey"), { ...factors, passkey: true }));
  }
  await deletePendingMfa(c.env, mfaId);
  await deleteLoginFlow(c.env, pending.flowId);
  const amr = ["pwd", "hwk", "mfa"];
  const { outcome, setCookies } = await completeLoginFlow(c.env, flow, user.id, amr, c.req.raw, user);
  for (const sc of setCookies) c.header("Set-Cookie", sc, { append: true });
  await logAudit(c.env, user, "login.success", user.upn, { amr }, c.req.raw);
  if (outcome.type === "saml-post") return c.html(samlPostForm(c.get("appName"), outcome.acsUrl, outcome.samlResponse, outcome.relayState));
  return respondAuthorize(c, outcome.to, outcome.responseMode);
});

login.post("/login/mfa", async (c) => {
  const body = await c.req.parseBody();
  const mfaId = String(body.mfa_id ?? "");
  const code = String(body.code ?? "");
  const rememberDevice = !!body.remember_device;
  const ip = getClientIp(c.req.raw);

  const pending = await getPendingMfa(c.env, mfaId);
  if (!pending) return renderAuthMessage(c, 400, AUTH_MESSAGES.expired);

  const user = await getUserById(c.env, pending.userId);
  // The account is re-checked here, not just at the password step: a user
  // deactivated while the challenge was pending must not complete it.
  if (!user || user.status !== "active") {
    await deletePendingMfa(c.env, mfaId);
    return renderAuthMessage(c, 400, AUTH_MESSAGES.expired);
  }
  // Verify-time gate, not just the offer layer: a TOTP factor the
  // administrator switched off must stop authorizing sign-ins - backup
  // codes included (factors.totp is mfa_enabled && isFactorEnabled("totp")).
  const factors = await secondStepFactors(c.env, user);
  if (!user.totp_secret || !factors.totp) {
    return renderAuthMessage(c, 400, { title: msg("mfa.notSetUp.title"), message: msg("mfa.notSetUp.message") }, { locale: pending.locale });
  }
  const appearance = await loginAppearance(c, { userId: pending.userId, locale: pending.locale });

  // The bucket is keyed on the user id, not any submitted string - nothing in
  // the password step can reach this namespace.
  if (await recordMfaAttempt(c.env, user.id, ip)) {
    await logAudit(c.env, null, "login.mfa_rate_limited", user.upn, { ip }, c.req.raw);
    return c.html(mfaForm(mfaId, appearance, msg("common.tooManyAttempts"), { ...(await secondStepFactors(c.env, user)), totp: true }));
  }

  let amr = ["pwd", "mfa"];
  // A code inside its window that was already accepted is a replay, and counts
  // as a failure - the claim only lands while the stored counter is lower.
  const counter = await matchTotpCounter((await unsealMaybe(c.env, user.totp_secret)) ?? "", code);
  if (counter === null || !(await claimTotpCounter(c.env, user.id, counter))) {
    // The authenticator field takes a backup code too - while that factor is on.
    const validBackupCode = factors.backupCodes && (await verifyAndConsumeBackupCode(c.env, user.id, code));
    if (!validBackupCode) {
      await logAudit(c.env, null, "login.mfa_failed", user.upn, { ip }, c.req.raw);
      await noteFailedMfa(c.env, user.id, getClientIp(c.req.raw), riskDefer(c));
      return c.html(mfaForm(mfaId, appearance, fieldMsg("mfa.error.incorrectCode"), { ...(await secondStepFactors(c.env, user)), totp: true }));
    }
    amr = ["pwd", "mfa", "backup_code"];
    await logAudit(c.env, user, "login.mfa_backup_code_used", user.upn, undefined, c.req.raw);
  }

  await clearMfaAttempts(c.env, user.id, ip);

  const flow = await getLoginFlow(c.env, pending.flowId);
  if (!flow) return renderAuthMessage(c, 400, AUTH_MESSAGES.expired);

  await deletePendingMfa(c.env, mfaId);
  await deleteLoginFlow(c.env, pending.flowId);

  const { outcome, setCookies } = await completeLoginFlow(c.env, flow, user.id, amr, c.req.raw, user);
  for (const sc of setCookies) c.header("Set-Cookie", sc, { append: true });

  if (rememberDevice) {
    const deviceCookie = await trustDevice(c.env, c.req.raw, user.id);
    c.header("Set-Cookie", deviceCookie, { append: true });
    await logAudit(c.env, user, "user.device_trusted", user.upn, undefined, c.req.raw);
  }

  await logAudit(c.env, user, "login.success", user.upn, { amr }, c.req.raw);
  if (outcome.type === "saml-post") {
    return c.html(samlPostForm(c.get("appName"), outcome.acsUrl, outcome.samlResponse, outcome.relayState));
  }
  return respondAuthorize(c, outcome.to, outcome.responseMode);
});

// The second step for someone whose second factor is a backup-code set. The
// authenticator field accepts codes too; this route is what a person without
// an authenticator (or with that factor off) submits to.
login.post("/login/mfa/backup-code", async (c) => {
  const body = await c.req.parseBody();
  const mfaId = String(body.mfa_id ?? "");
  const code = String(body.code ?? "");
  const ip = getClientIp(c.req.raw);

  const pending = await getPendingMfa(c.env, mfaId);
  if (!pending) return renderAuthMessage(c, 400, AUTH_MESSAGES.expired);

  const user = await getUserById(c.env, pending.userId);
  if (!user || user.status !== "active") {
    await deletePendingMfa(c.env, mfaId);
    return renderAuthMessage(c, 400, AUTH_MESSAGES.expired);
  }
  const factors = await secondStepFactors(c.env, user);
  if (!factors.backupCodes) {
    return renderAuthMessage(c, 400, { title: msg("mfa.notSetUp.title"), message: msg("mfa.notSetUp.message") }, { locale: pending.locale });
  }
  const appearance = await loginAppearance(c, { userId: pending.userId, locale: pending.locale });

  if (await recordMfaAttempt(c.env, user.id, ip)) {
    await logAudit(c.env, null, "login.mfa_rate_limited", user.upn, { ip }, c.req.raw);
    return c.html(mfaForm(mfaId, appearance, msg("common.tooManyAttempts"), factors));
  }

  if (!(await verifyAndConsumeBackupCode(c.env, user.id, code))) {
    await logAudit(c.env, null, "login.mfa_failed", user.upn, { ip }, c.req.raw);
    await noteFailedMfa(c.env, user.id, getClientIp(c.req.raw), riskDefer(c));
    return c.html(mfaForm(mfaId, appearance, fieldMsg("mfa.error.incorrectCode"), factors));
  }

  await clearMfaAttempts(c.env, user.id, ip);
  await logAudit(c.env, user, "login.mfa_backup_code_used", user.upn, undefined, c.req.raw);

  const flow = await getLoginFlow(c.env, pending.flowId);
  if (!flow) return renderAuthMessage(c, 400, AUTH_MESSAGES.expired);

  await deletePendingMfa(c.env, mfaId);
  await deleteLoginFlow(c.env, pending.flowId);

  const amr = ["pwd", "mfa", "backup_code"];
  const { outcome, setCookies } = await completeLoginFlow(c.env, flow, user.id, amr, c.req.raw, user);
  for (const sc of setCookies) c.header("Set-Cookie", sc, { append: true });

  await logAudit(c.env, user, "login.success", user.upn, { amr }, c.req.raw);
  if (outcome.type === "saml-post") {
    return c.html(samlPostForm(c.get("appName"), outcome.acsUrl, outcome.samlResponse, outcome.relayState));
  }
  return respondAuthorize(c, outcome.to, outcome.responseMode);
});

// The second step with a code sent by email. Sending is a POST of its own, so
// a code goes out only when the person asks for one (and again on "Send a new
// code", within the per-user send budget in email-otp.ts).
login.post("/login/mfa/email/send", async (c) => {
  const body = await c.req.parseBody();
  const mfaId = String(body.mfa_id ?? "");
  const pending = await getPendingMfa(c.env, mfaId);
  if (!pending) return renderAuthMessage(c, 400, AUTH_MESSAGES.expired);
  const user = await getUserById(c.env, pending.userId);
  if (!user || user.status !== "active") {
    await deletePendingMfa(c.env, mfaId);
    return renderAuthMessage(c, 400, AUTH_MESSAGES.expired);
  }
  const appearance = await loginAppearance(c, { userId: pending.userId, locale: pending.locale });
  const factors = await secondStepFactors(c.env, user);
  if (!factors.emailOtp) {
    return c.html(mfaForm(mfaId, appearance, msg("mfa.error.emailUnavailable"), factors), 400);
  }
  const sent = await sendEmailOtp(c.env, user, loginScope(mfaId), "login");
  if (!sent.ok) {
    if (sent.reason === "rate_limited") {
      await logAudit(c.env, null, "login.email_otp_rate_limited", user.upn, { ip: getClientIp(c.req.raw) }, c.req.raw);
      return c.html(mfaForm(mfaId, appearance, msg("mfa.error.tooManyCodes"), factors));
    }
    await logAudit(c.env, null, "login.email_otp_send_failed", user.upn, { error: sent.error }, c.req.raw);
    return c.html(mfaForm(mfaId, appearance, msg("mfa.error.sendFailed"), factors));
  }
  // The code is good for ten minutes; the pending step gets as long.
  await extendPendingMfa(c.env, mfaId, pending, EMAIL_OTP_MINUTES * 60);
  await logAudit(c.env, null, "login.email_otp_sent", user.upn, undefined, c.req.raw);
  return c.html(mfaForm(mfaId, appearance, undefined, factors, { sent: true, to: maskEmail(sent.to), minutes: EMAIL_OTP_MINUTES }));
});

login.post("/login/mfa/email", async (c) => {
  const body = await c.req.parseBody();
  const mfaId = String(body.mfa_id ?? "");
  const code = String(body.code ?? "").slice(0, 32);
  const ip = getClientIp(c.req.raw);

  const pending = await getPendingMfa(c.env, mfaId);
  if (!pending) return renderAuthMessage(c, 400, AUTH_MESSAGES.expired);
  const user = await getUserById(c.env, pending.userId);
  if (!user || user.status !== "active") {
    await deletePendingMfa(c.env, mfaId);
    return renderAuthMessage(c, 400, AUTH_MESSAGES.expired);
  }
  const appearance = await loginAppearance(c, { userId: pending.userId, locale: pending.locale });
  const factors = await secondStepFactors(c.env, user);
  if (!factors.emailOtp) {
    return c.html(mfaForm(mfaId, appearance, msg("mfa.error.emailUnavailable"), factors), 400);
  }

  // The same per-user bucket as the authenticator code: a second method is
  // not a second budget.
  if (await recordMfaAttempt(c.env, user.id, ip)) {
    await logAudit(c.env, null, "login.mfa_rate_limited", user.upn, { ip, method: "email_otp" }, c.req.raw);
    return c.html(mfaForm(mfaId, appearance, msg("common.tooManyAttempts"), factors));
  }

  const result = await verifyEmailOtp(c.env, loginScope(mfaId), user.id, "login", code);
  if (result !== "ok") {
    await logAudit(c.env, null, "login.mfa_failed", user.upn, { ip, method: "email_otp", reason: result }, c.req.raw);
    await noteFailedMfa(c.env, user.id, getClientIp(c.req.raw), riskDefer(c));
    const message = result === "wrong" ? fieldMsg("mfa.error.incorrectCode") : result === "locked" ? msg("mfa.error.codeLocked") : msg("mfa.error.codeExpired");
    return c.html(mfaForm(mfaId, appearance, message, factors, { sent: result === "wrong", minutes: EMAIL_OTP_MINUTES }));
  }

  await clearMfaAttempts(c.env, user.id, ip);
  const flow = await getLoginFlow(c.env, pending.flowId);
  if (!flow) return renderAuthMessage(c, 400, AUTH_MESSAGES.expired);
  await deletePendingMfa(c.env, mfaId);
  await deleteLoginFlow(c.env, pending.flowId);

  const amr = ["pwd", "otp", "mfa"];
  const { outcome, setCookies } = await completeLoginFlow(c.env, flow, user.id, amr, c.req.raw, user);
  for (const sc of setCookies) c.header("Set-Cookie", sc, { append: true });
  await logAudit(c.env, user, "login.success", user.upn, { amr }, c.req.raw);
  if (outcome.type === "saml-post") return c.html(samlPostForm(c.get("appName"), outcome.acsUrl, outcome.samlResponse, outcome.relayState));
  return respondAuthorize(c, outcome.to, outcome.responseMode);
});

// The same second step by text message (sms-otp.ts): a separate code store
// and send budget, delivered to the person's verified phone number.
login.post("/login/mfa/sms/send", async (c) => {
  const body = await c.req.parseBody();
  const mfaId = String(body.mfa_id ?? "");
  const pending = await getPendingMfa(c.env, mfaId);
  if (!pending) return renderAuthMessage(c, 400, AUTH_MESSAGES.expired);
  const user = await getUserById(c.env, pending.userId);
  if (!user || user.status !== "active") {
    await deletePendingMfa(c.env, mfaId);
    return renderAuthMessage(c, 400, AUTH_MESSAGES.expired);
  }
  const appearance = await loginAppearance(c, { userId: pending.userId, locale: pending.locale });
  const factors = await secondStepFactors(c.env, user);
  if (!factors.smsOtp) return c.html(mfaForm(mfaId, appearance, msg("mfa.error.smsUnavailable"), factors), 400);
  const sent = await sendSmsOtp(c.env, user, loginScope(mfaId), "login");
  if (!sent.ok) {
    if (sent.reason === "rate_limited") {
      await logAudit(c.env, null, "login.sms_otp_rate_limited", user.upn, { ip: getClientIp(c.req.raw) }, c.req.raw);
      return c.html(mfaForm(mfaId, appearance, msg("mfa.error.tooManyCodes"), factors));
    }
    await logAudit(c.env, null, "login.sms_otp_send_failed", user.upn, { error: sent.error ?? sent.reason }, c.req.raw);
    return c.html(mfaForm(mfaId, appearance, msg("mfa.error.sendFailed"), factors));
  }
  await extendPendingMfa(c.env, mfaId, pending, SMS_OTP_MINUTES * 60);
  await logAudit(c.env, null, "login.sms_otp_sent", user.upn, undefined, c.req.raw);
  return c.html(mfaForm(mfaId, appearance, undefined, factors, { sent: true, to: maskPhone(sent.to), minutes: SMS_OTP_MINUTES, channel: "sms" }));
});

login.post("/login/mfa/sms", async (c) => {
  const body = await c.req.parseBody();
  const mfaId = String(body.mfa_id ?? "");
  const code = String(body.code ?? "").slice(0, 32);
  const ip = getClientIp(c.req.raw);

  const pending = await getPendingMfa(c.env, mfaId);
  if (!pending) return renderAuthMessage(c, 400, AUTH_MESSAGES.expired);
  const user = await getUserById(c.env, pending.userId);
  if (!user || user.status !== "active") {
    await deletePendingMfa(c.env, mfaId);
    return renderAuthMessage(c, 400, AUTH_MESSAGES.expired);
  }
  const appearance = await loginAppearance(c, { userId: pending.userId, locale: pending.locale });
  const factors = await secondStepFactors(c.env, user);
  if (!factors.smsOtp) return c.html(mfaForm(mfaId, appearance, msg("mfa.error.smsUnavailable"), factors), 400);

  if (await recordMfaAttempt(c.env, user.id, ip)) {
    await logAudit(c.env, null, "login.mfa_rate_limited", user.upn, { ip, method: "sms_otp" }, c.req.raw);
    return c.html(mfaForm(mfaId, appearance, msg("common.tooManyAttempts"), factors));
  }

  const result = await verifySmsOtp(c.env, loginScope(mfaId), user.id, "login", code);
  if (result !== "ok") {
    await logAudit(c.env, null, "login.mfa_failed", user.upn, { ip, method: "sms_otp", reason: result }, c.req.raw);
    await noteFailedMfa(c.env, user.id, getClientIp(c.req.raw), riskDefer(c));
    const message = result === "wrong" ? fieldMsg("mfa.error.incorrectCode") : result === "locked" ? msg("mfa.error.codeLocked") : msg("mfa.error.codeExpired");
    return c.html(mfaForm(mfaId, appearance, message, factors, { sent: result === "wrong", minutes: SMS_OTP_MINUTES, channel: "sms" }));
  }

  await clearMfaAttempts(c.env, user.id, ip);
  const flow = await getLoginFlow(c.env, pending.flowId);
  if (!flow) return renderAuthMessage(c, 400, AUTH_MESSAGES.expired);
  await deletePendingMfa(c.env, mfaId);
  await deleteLoginFlow(c.env, pending.flowId);

  const amr = ["pwd", "sms", "mfa"];
  const { outcome, setCookies } = await completeLoginFlow(c.env, flow, user.id, amr, c.req.raw, user);
  for (const sc of setCookies) c.header("Set-Cookie", sc, { append: true });
  await logAudit(c.env, user, "login.success", user.upn, { amr }, c.req.raw);
  if (outcome.type === "saml-post") return c.html(samlPostForm(c.get("appName"), outcome.acsUrl, outcome.samlResponse, outcome.relayState));
  return respondAuthorize(c, outcome.to, outcome.responseMode);
});

// The second step with security questions. "start" picks the questions for
// this pending step (or shows the ones already picked: they are bound to the
// mfa id, so going back or refreshing cannot swap them for easier ones).
login.post("/login/mfa/questions/start", async (c) => {
  const body = await c.req.parseBody();
  const mfaId = String(body.mfa_id ?? "");
  const pending = await getPendingMfa(c.env, mfaId);
  if (!pending) return renderAuthMessage(c, 400, AUTH_MESSAGES.expired);
  const user = await getUserById(c.env, pending.userId);
  if (!user || user.status !== "active") {
    await deletePendingMfa(c.env, mfaId);
    return renderAuthMessage(c, 400, AUTH_MESSAGES.expired);
  }
  const appearance = await loginAppearance(c, { userId: pending.userId, locale: pending.locale });
  const factors = await secondStepFactors(c.env, user);
  const questions = factors.securityQuestions ? await challengeQuestions(c.env, mfaId, pending) : null;
  if (!questions) {
    return c.html(mfaForm(mfaId, appearance, msg("mfa.error.kbaUnavailable"), { ...factors, securityQuestions: false }), 400);
  }
  return c.html(mfaForm(mfaId, appearance, undefined, factors, undefined, { questions }));
});

login.post("/login/mfa/questions", async (c) => {
  const body = await c.req.parseBody();
  const mfaId = String(body.mfa_id ?? "");
  const ip = getClientIp(c.req.raw);

  const pending = await getPendingMfa(c.env, mfaId);
  if (!pending) return renderAuthMessage(c, 400, AUTH_MESSAGES.expired);
  const user = await getUserById(c.env, pending.userId);
  if (!user || user.status !== "active") {
    await deletePendingMfa(c.env, mfaId);
    return renderAuthMessage(c, 400, AUTH_MESSAGES.expired);
  }
  const appearance = await loginAppearance(c, { userId: pending.userId, locale: pending.locale });
  const factors = await secondStepFactors(c.env, user);
  const bound = pending.kba ? [...pending.kba] : null;
  const questions = factors.securityQuestions ? await challengeQuestions(c.env, mfaId, pending) : null;
  if (!questions) {
    return c.html(mfaForm(mfaId, appearance, msg("mfa.error.kbaUnavailable"), { ...factors, securityQuestions: false }), 400);
  }
  const ids = questions.map((q) => q.id);
  // Answers to questions that were not asked (never picked, or re-picked
  // because the bound ones went stale) are not checked: show the questions.
  if (!bound || ids.length !== bound.length || ids.some((id, i) => bound[i] !== id) || ids.some((id) => body[`answer_${id}`] === undefined)) {
    return c.html(mfaForm(mfaId, appearance, undefined, factors, undefined, { questions }));
  }

  // The same per-user bucket as the authenticator code: a second method is
  // not a second budget, and a wrong set of answers costs an attempt.
  if (await recordMfaAttempt(c.env, user.id, ip)) {
    await logAudit(c.env, null, "login.mfa_rate_limited", user.upn, { ip, method: "security_questions" }, c.req.raw);
    return c.html(mfaForm(mfaId, appearance, msg("common.tooManyAttempts"), factors, undefined, { questions }));
  }

  const answers = Object.fromEntries(ids.map((id) => [id, String(body[`answer_${id}`] ?? "").slice(0, KBA_MAX_ANSWER * 4)]));
  const result = await verifyAnswers(c.env, user.id, ids, answers);
  if (result !== "ok") {
    // Which question was wrong is not said, and the answers are never logged.
    await logAudit(c.env, null, "login.mfa_failed", user.upn, { ip, method: "security_questions", reason: result }, c.req.raw);
    await noteFailedMfa(c.env, user.id, getClientIp(c.req.raw), riskDefer(c));
    return c.html(mfaForm(mfaId, appearance, fieldMsg("mfa.error.kbaWrong"), factors, undefined, { questions }));
  }

  await clearMfaAttempts(c.env, user.id, ip);
  const flow = await getLoginFlow(c.env, pending.flowId);
  if (!flow) return renderAuthMessage(c, 400, AUTH_MESSAGES.expired);
  await deletePendingMfa(c.env, mfaId);
  await deleteLoginFlow(c.env, pending.flowId);

  const amr = ["pwd", "kba", "mfa"];
  const { outcome, setCookies } = await completeLoginFlow(c.env, flow, user.id, amr, c.req.raw, user);
  for (const sc of setCookies) c.header("Set-Cookie", sc, { append: true });
  await logAudit(c.env, user, "login.success", user.upn, { amr }, c.req.raw);
  if (outcome.type === "saml-post") return c.html(samlPostForm(c.get("appName"), outcome.acsUrl, outcome.samlResponse, outcome.relayState));
  return respondAuthorize(c, outcome.to, outcome.responseMode);
});
