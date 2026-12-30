-- Inbound SCIM sources, source-owned accounts and groups, and account lifetime.
--
-- scim_sources: each upstream system that provisions into FlareID (Okta,
-- Workday...) has a name and its own API key. A write by a key with no row
-- gets one, named after the key, the first time it is used.
CREATE TABLE scim_sources (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  key_id INTEGER UNIQUE REFERENCES api_keys(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  created_by TEXT
);

-- users.source_feed_id:   the source that owns this account (NULL = local).
-- users.source_fields:    JSON list of the fields that source has written;
--                         they are read-only here while it owns the account.
-- users.source_detached:  an administrator took the account back: it is
--                         local again, and the source's writes are refused.
-- users.source_active:    what the source last said (1/0), NULL when it never
--                         said - kept apart from status so an administrator's
--                         reactivation can outlast the source's "inactive".
-- users.status_override:  1 while an administrator's activation stands
--                         against the source's "inactive".
-- users.active_until:     when the account goes inactive on its own (any
--                         account: a contractor, a leaver's grace period).
ALTER TABLE users ADD COLUMN source_feed_id INTEGER REFERENCES scim_sources(id) ON DELETE SET NULL;
ALTER TABLE users ADD COLUMN source_fields TEXT NOT NULL DEFAULT '[]';
ALTER TABLE users ADD COLUMN source_detached INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN source_active INTEGER;
ALTER TABLE users ADD COLUMN status_override INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN active_until TEXT;
CREATE INDEX idx_users_source_feed ON users(source_feed_id);
CREATE INDEX idx_users_active_until ON users(active_until) WHERE active_until IS NOT NULL;

-- Groups a source pushes are owned the same way; group_members.by_source
-- marks the memberships the source placed, which only it may remove.
ALTER TABLE groups ADD COLUMN source_feed_id INTEGER REFERENCES scim_sources(id) ON DELETE SET NULL;
ALTER TABLE groups ADD COLUMN source_detached INTEGER NOT NULL DEFAULT 0;
ALTER TABLE group_members ADD COLUMN by_source INTEGER NOT NULL DEFAULT 0;

-- Accounts already provisioned (they carry the source's own id): give them a
-- source when exactly one feed key exists to name, and the fields every feed
-- sends. The next write from the source records the rest.
INSERT INTO scim_sources (name, key_id, created_at, created_by)
  SELECT name, id, created_at, created_by FROM api_keys
   WHERE revoked_at IS NULL AND name LIKE 'SCIM server feed%'
     AND (SELECT COUNT(*) FROM api_keys WHERE revoked_at IS NULL AND name LIKE 'SCIM server feed%') = 1;
UPDATE users SET source_feed_id = (SELECT MIN(id) FROM scim_sources),
                 source_fields = '["upn","given_name","family_name","display_name","emails"]',
                 source_active = CASE WHEN status = 'active' THEN 1 ELSE 0 END
 WHERE source_id IS NOT NULL AND EXISTS (SELECT 1 FROM scim_sources);
