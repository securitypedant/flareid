-- Per-user sign-in options, password age, and built-in groups.
--
-- users.must_change_password:   they choose a new password at the next sign-in.
-- users.password_reset_blocked: the self-service "forgot password" link is not sent.
-- users.password_never_expires: exempt from the password policy's maximum age.
-- users.mfa_required:           a second factor is required whatever their policy says.
-- users.password_changed_at:    when the password was last set, for the maximum age.
--                               Backfilled to now: nobody's password is "old" the
--                               moment a maximum age is first switched on.
ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN password_reset_blocked INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN password_never_expires INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN mfa_required INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN password_changed_at TEXT;
UPDATE users SET password_changed_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now');

-- groups.builtin: shipped with the product and cannot be deleted - the four
-- admin role groups and the risk-level groups. The role groups stay ordinary
-- static groups otherwise; the risk groups' membership is still the engine's
-- (groups.system).
ALTER TABLE groups ADD COLUMN builtin INTEGER NOT NULL DEFAULT 0;
UPDATE groups SET builtin = 1 WHERE name IN ('Super Admins', 'Directory Admins', 'Application Admins', 'Auditors') OR system != '';
