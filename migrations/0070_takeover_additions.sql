-- Adding a sign-in method (a passkey, an authenticator app, email codes,
-- security questions) no longer counts towards the account-takeover pattern:
-- it secures the account. Resolve the sticky signals already recorded for it;
-- levels follow at the next hourly recalculation.
UPDATE risk_events
   SET resolved_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), resolved_by = 'adding a sign-in method no longer counts'
 WHERE signal = 'takeover_pattern' AND resolved_at IS NULL
   AND (detail LIKE 'Passkey added within %'
     OR detail LIKE 'Passkey enrolled as second factor within %'
     OR detail LIKE 'Authenticator app enrolled within %'
     OR detail LIKE 'Email codes turned on within %'
     OR detail LIKE 'Security questions set within %');
