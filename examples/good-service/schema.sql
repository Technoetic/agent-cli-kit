-- Clean Track B reference schema passing PostgreSQL audit controls (C05, C08, C16-C19, C27-C32, C37); target PostgreSQL 17.12.
CREATE ROLE agk_ro LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS CONNECTION LIMIT 5;
ALTER ROLE agk_ro SET default_transaction_read_only = on;
ALTER ROLE agk_ro SET statement_timeout = '3000ms';
ALTER ROLE agk_ro SET work_mem = '4MB';
ALTER ROLE agk_ro SET lock_timeout = '500ms';
ALTER ROLE agk_ro SET idle_in_transaction_session_timeout = '5000ms';

ALTER TABLE app.work_orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.work_orders FORCE ROW LEVEL SECURITY;
CREATE POLICY wo_app_owner_all ON app.work_orders FOR ALL TO app_owner USING (true) WITH CHECK (true);
CREATE POLICY wo_agent_select ON app.work_orders FOR SELECT TO agk_ro USING (site_code = NULLIF(current_setting('app.site', true), ''));

GRANT SELECT (id, site_code, part_no, status, updated_at_utc) ON app.work_orders TO agk_ro;
CREATE VIEW agent_api.v1_work_orders WITH (security_invoker = true, security_barrier = true) AS
  SELECT id, site_code, part_no, status, updated_at_utc FROM app.work_orders;
GRANT SELECT ON agent_api.v1_work_orders TO agk_ro;

CREATE TABLE agent_auth.api_keys (
  key_id CHAR(8) PRIMARY KEY,
  pepper_version SMALLINT NOT NULL,
  key_digest BYTEA NOT NULL CHECK (octet_length(key_digest) = 32),
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ
);

CREATE TRIGGER trg_agent_key_invalidate
  AFTER UPDATE OR DELETE ON agent_auth.api_keys
  FOR EACH ROW EXECUTE FUNCTION agent_auth.notify_key_revoked();

CREATE OR REPLACE FUNCTION agent_api.work_order_status(p_id integer) RETURNS text
  LANGUAGE sql
  STABLE
  SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp
AS $$
  SELECT status FROM agent_api.v1_work_orders WHERE id = p_id;
$$;
