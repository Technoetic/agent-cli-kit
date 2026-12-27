-- Intentionally defective SQL fixture exercising controls C05, C08, C16-C19, C28-C32.
CREATE ROLE leaky_agent LOGIN;

CREATE TABLE agent_auth.api_keys (
  key_id CHAR(8) PRIMARY KEY,
  api_key_plain TEXT NOT NULL,
  expires_at TIMESTAMPTZ
);

ALTER TABLE app.work_orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.work_orders FORCE ROW LEVEL SECURITY;
CREATE POLICY wo_only_agent ON app.work_orders FOR SELECT TO leaky_agent USING (true);

GRANT SELECT ON app.work_orders TO leaky_agent;
CREATE VIEW agent_api.v1_work_orders WITH (security_invoker = true) AS
  SELECT id, status FROM app.work_orders;

CREATE TRIGGER trg_agent_key_invalidate
  AFTER UPDATE ON agent_auth.api_keys
  FOR EACH ROW EXECUTE FUNCTION agent_auth.notify_key_revoked();

CREATE ROLE bypass_agent LOGIN BYPASSRLS;
ALTER TABLE app.inventory ENABLE ROW LEVEL SECURITY;
SET statement_timeout = '0';
SELECT id FROM app.work_orders FOR UPDATE;

CREATE OR REPLACE FUNCTION app.leaky_definer() RETURNS void
  LANGUAGE sql
  SECURITY DEFINER
  SET search_path = pg_catalog
AS $$ SELECT 1; $$;

CREATE OR REPLACE FUNCTION app.leaky_definer_empty() RETURNS void
  LANGUAGE sql
  SECURITY DEFINER
  SET search_path = ''
AS $$ SELECT 1; $$;

-- C37: fragile current_setting(..., true) without NULLIF and direct GRANT SELECT on MATERIALIZED VIEW
CREATE POLICY wo_fragile_guc ON app.work_orders FOR SELECT TO leaky_agent
  USING (site_code = current_setting('app.site', true));
CREATE MATERIALIZED VIEW app.mv_work_orders AS SELECT id, status FROM app.work_orders;
GRANT SELECT ON app.mv_work_orders TO leaky_agent;
