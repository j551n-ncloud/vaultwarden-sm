DROP TABLE IF EXISTS sm_organizations;
DROP TABLE IF EXISTS sm_personal_links;
DROP TABLE IF EXISTS sm_group_access_policies;
DROP TABLE IF EXISTS sm_user_access_policies;
ALTER TABLE sm_secret_links DROP COLUMN owner_member_uuid;
