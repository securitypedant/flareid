-- Threats: an outcome on every audit entry, and blocked IP addresses.
--
-- audit_log.outcome: 'failure', 'success' or 'info', derived from the action
-- name (lib/audit.ts auditOutcome - keep the two in step). It sits outside
-- the hash chain, so classifying existing rows doesn't disturb verification.
ALTER TABLE audit_log ADD COLUMN outcome TEXT NOT NULL DEFAULT 'info';

UPDATE audit_log SET outcome = 'failure'
 WHERE action LIKE '%fail%' OR action LIKE '%denied%' OR action LIKE '%reject%' OR action LIKE '%refused%'
    OR action LIKE '%rate_limited%' OR action LIKE '%error%' OR action LIKE '%invalid%' OR action LIKE '%unauthorized%'
    OR action LIKE '%forbidden%' OR action LIKE '%\_reuse' ESCAPE '\' OR action = 'federation.no_account';

UPDATE audit_log SET outcome = 'success'
 WHERE outcome = 'info'
   AND (action LIKE '%success%' OR action LIKE '%succeeded%' OR action LIKE '%granted%' OR action LIKE '%approved%'
    OR action LIKE '%issued%' OR action LIKE '%verified%' OR action LIKE '%completed%'
    OR action IN ('oauth.client_credentials', 'oauth.device_token', 'login.mfa_backup_code_used', 'login.mfa_skipped_trusted_device', 'admin.step_up'));

CREATE INDEX idx_audit_log_outcome ON audit_log(outcome, at);

-- blocked_ips: addresses (or IPv6 /64s) FlareID blocks. Enforced at the edge
-- (a WAF custom rule or IP Access Rules, lib/threats.ts) and by the LDAP
-- listener itself. expires_at NULL = permanent.
CREATE TABLE blocked_ips (
  ip TEXT PRIMARY KEY,
  reason TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT 'manual',
  created_by TEXT,
  created_at TEXT NOT NULL,
  expires_at TEXT,
  cf_rule_id TEXT
);
CREATE INDEX idx_blocked_ips_expires ON blocked_ips(expires_at);
