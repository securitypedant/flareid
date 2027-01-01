-- Correlation per inbound SCIM source: the ordered match keys (JSON list) a
-- source uses to adopt an existing account. NULL = the source has none of
-- its own and uses the keys set for any source (settings: scim_correlation).
ALTER TABLE scim_sources ADD COLUMN correlation_keys TEXT;
