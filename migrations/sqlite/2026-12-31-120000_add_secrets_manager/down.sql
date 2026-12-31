ALTER TABLE event DROP COLUMN service_account_uuid;
ALTER TABLE event DROP COLUMN project_uuid;
ALTER TABLE event DROP COLUMN secret_uuid;

DROP TABLE IF EXISTS sm_secret_links;
DROP TABLE IF EXISTS sm_secret_versions;
DROP TABLE IF EXISTS sm_access_tokens;
DROP TABLE IF EXISTS sm_access_policies;
DROP TABLE IF EXISTS sm_service_accounts;
DROP TABLE IF EXISTS sm_secrets;
DROP TABLE IF EXISTS sm_projects;
