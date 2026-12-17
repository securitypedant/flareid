-- The user risk engine (lib/risk.ts).
--
-- users.risk_*: the current assessment, stored on the identity. risk_level is
--   'none' | 'low' | 'medium' | 'high'; risk_reasons a JSON array of the top
--   contributions; risk_held 'high' while the High level is held (points
--   decaying away do not lower it - see the "hold High" setting);
--   risk_grace_until a break-glass grace period in which the level does not
--   block (POST /api/v1/admin/reset).
-- risk_events: every signal that fired - points (decaying with the half-life
--   unless sticky), an optional floor level, and when it was resolved (by a
--   fix such as a password change, or by an administrator).
-- risk_manual: an administrator's setting - 'floor' (at least this level) or
--   'pin' (exactly this level, the engine's result ignored) - with expiry.
-- risk_history: every change of level, with what caused it and who.
-- sign_in_geo: where each sign-in came from (request.cf), for the new
--   country, impossible travel, network and new device signals.
ALTER TABLE users ADD COLUMN risk_level TEXT NOT NULL DEFAULT 'none';
ALTER TABLE users ADD COLUMN risk_score REAL NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN risk_reasons TEXT NOT NULL DEFAULT '[]';
ALTER TABLE users ADD COLUMN risk_updated_at TEXT;
ALTER TABLE users ADD COLUMN risk_held TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN risk_grace_until TEXT;

CREATE TABLE risk_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  signal TEXT NOT NULL,
  points REAL NOT NULL DEFAULT 0,
  sticky INTEGER NOT NULL DEFAULT 0,
  floor TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  ip TEXT,
  at TEXT NOT NULL,
  resolved_at TEXT,
  resolved_by TEXT
);
CREATE INDEX idx_risk_events_user ON risk_events(user_id, at);
CREATE INDEX idx_risk_events_at ON risk_events(at);

CREATE TABLE risk_manual (
  user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  mode TEXT NOT NULL,              -- 'floor' | 'pin'
  level TEXT NOT NULL,             -- 'none' | 'low' | 'medium' | 'high'
  reason TEXT NOT NULL DEFAULT '',
  set_by TEXT NOT NULL DEFAULT '',
  set_at TEXT NOT NULL,
  expires_at TEXT
);

CREATE TABLE risk_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  at TEXT NOT NULL,
  from_level TEXT NOT NULL,
  to_level TEXT NOT NULL,
  score REAL NOT NULL DEFAULT 0,
  cause TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_risk_history_user ON risk_history(user_id, at);

CREATE TABLE sign_in_geo (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  at TEXT NOT NULL,
  ip TEXT,
  country TEXT,
  lat REAL,
  lon REAL,
  asn INTEGER,
  as_org TEXT,
  device TEXT
);
CREATE INDEX idx_sign_in_geo_user ON sign_in_geo(user_id, at);

-- The watchlist becomes the engine: flags carry over as manual "at least
-- High" settings (with the same expiry), and the watchlist group becomes the
-- built-in "User Risk: High" group.
INSERT INTO risk_manual (user_id, mode, level, reason, set_by, set_at, expires_at)
  SELECT user_id, 'floor', 'high', reason, CASE source WHEN 'manual' THEN 'watchlist' ELSE source END, flagged_at, expires_at FROM user_watch;
UPDATE groups SET name = 'User Risk: High', system = 'risk:high',
  description = 'People the risk engine rates High. Membership follows the engine; set a person''s risk on their page.'
  WHERE system = 'watchlist';
