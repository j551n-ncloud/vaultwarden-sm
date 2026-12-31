-- Only the columns the event log needs. The Secrets Manager tables exist for SQLite only so far.
ALTER TABLE event ADD COLUMN secret_uuid CHAR(36);
ALTER TABLE event ADD COLUMN project_uuid CHAR(36);
ALTER TABLE event ADD COLUMN service_account_uuid CHAR(36);
