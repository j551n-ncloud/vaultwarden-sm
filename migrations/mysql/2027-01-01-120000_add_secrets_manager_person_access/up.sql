-- All tables of the Secrets Manager. Each statement can run again, so a migration which stopped halfway can go on.
--
-- No foreign key goes to a table of the official project. A column which holds an id of an official table still gets the
-- character set of that column, with its binary collation. The official tables declare none, so they have the default of
-- the day they were made, and two of them can differ. A binary collation wins over theirs in a comparison, so that our
-- column can be joined with each of them, and it compares ids byte for byte. We read the character sets and build those
-- statements with them.
SET @sm_org = (SELECT CONCAT('CHARACTER SET ', character_set_name, ' COLLATE ', character_set_name, '_bin')
    FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'organizations' AND column_name = 'uuid');
SET @sm_member = (SELECT CONCAT('CHARACTER SET ', character_set_name, ' COLLATE ', character_set_name, '_bin')
    FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'users_organizations' AND column_name = 'uuid');
SET @sm_group = (SELECT CONCAT('CHARACTER SET ', character_set_name, ' COLLATE ', character_set_name, '_bin')
    FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'groups' AND column_name = 'uuid');
SET @sm_cipher = (SELECT CONCAT('CHARACTER SET ', character_set_name, ' COLLATE ', character_set_name, '_bin')
    FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'ciphers' AND column_name = 'uuid');

-- What was decided for an organization about the Secrets Manager: on or off, when, and by which membership (NULL for the
-- start of the server). Without a row nothing was decided yet, and it is off.
SET @sm_sql = CONCAT('CREATE TABLE IF NOT EXISTS sm_organizations (
    org_uuid               VARCHAR(40) ', @sm_org, ' NOT NULL,
    enabled                BOOLEAN NOT NULL,
    changed_at             DATETIME(6) NOT NULL,
    changed_by_member_uuid CHAR(36) ', @sm_member, ',
    PRIMARY KEY (org_uuid)
)');
PREPARE sm_statement FROM @sm_sql;
EXECUTE sm_statement;
DEALLOCATE PREPARE sm_statement;

SET @sm_sql = CONCAT('CREATE TABLE IF NOT EXISTS sm_projects (
    uuid       CHAR(36) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    org_uuid   VARCHAR(40) ', @sm_org, ' NOT NULL,
    name       TEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    created_at DATETIME(6) NOT NULL,
    updated_at DATETIME(6) NOT NULL,
    PRIMARY KEY (uuid),
    KEY sm_projects_org_uuid (org_uuid)
)');
PREPARE sm_statement FROM @sm_sql;
EXECUTE sm_statement;
DEALLOCATE PREPARE sm_statement;

SET @sm_sql = CONCAT('CREATE TABLE IF NOT EXISTS sm_secrets (
    uuid         CHAR(36) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    org_uuid     VARCHAR(40) ', @sm_org, ' NOT NULL,
    project_uuid CHAR(36) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin,
    `key`        TEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    value        TEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    note         TEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    created_at   DATETIME(6) NOT NULL,
    updated_at   DATETIME(6) NOT NULL,
    deleted_at   DATETIME(6),
    from_vault   BOOLEAN NOT NULL,
    expiry_date  TEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin,
    PRIMARY KEY (uuid),
    FOREIGN KEY (project_uuid) REFERENCES sm_projects (uuid) ON DELETE SET NULL,
    KEY sm_secrets_org_uuid (org_uuid),
    KEY sm_secrets_project_uuid (project_uuid)
)');
PREPARE sm_statement FROM @sm_sql;
EXECUTE sm_statement;
DEALLOCATE PREPARE sm_statement;

-- Connects a secret to one value of a vault entry. The known dates are those of the entry at the last sync.
SET @sm_sql = CONCAT('CREATE TABLE IF NOT EXISTS sm_secret_links (
    secret_uuid                            CHAR(36) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    cipher_uuid                            CHAR(36) ', @sm_cipher, ' NOT NULL,
    field                                  TEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    field_name                             TEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin,
    kept_different                         BOOLEAN NOT NULL,
    known_updated_at                       DATETIME(6) NOT NULL,
    known_password_date                    DATETIME(6),
    secret_changed_at                      DATETIME(6),
    secret_changed_by_service_account_uuid CHAR(36) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin,
    secret_changed_by_member_uuid          CHAR(36) ', @sm_member, ',
    owner_member_uuid                      CHAR(36) ', @sm_member, ',
    PRIMARY KEY (secret_uuid),
    FOREIGN KEY (secret_uuid) REFERENCES sm_secrets (uuid) ON DELETE CASCADE,
    KEY sm_secret_links_cipher_uuid (cipher_uuid)
)');
PREPARE sm_statement FROM @sm_sql;
EXECUTE sm_statement;
DEALLOCATE PREPARE sm_statement;

-- The membership which each connection to a personal entry was made for, NULL if it never counts. The released image of
-- this fork rewrites connections without `owner_member_uuid` and does not know this table.
SET @sm_sql = CONCAT('CREATE TABLE IF NOT EXISTS sm_personal_links (
    secret_uuid CHAR(36) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    cipher_uuid CHAR(36) ', @sm_cipher, ' NOT NULL,
    user_uuid   CHAR(36) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    member_uuid CHAR(36) ', @sm_member, ',
    PRIMARY KEY (secret_uuid),
    FOREIGN KEY (secret_uuid) REFERENCES sm_secrets (uuid) ON DELETE CASCADE,
    KEY sm_personal_links_cipher_uuid (cipher_uuid),
    KEY sm_personal_links_member_uuid (member_uuid)
)');
PREPARE sm_statement FROM @sm_sql;
EXECUTE sm_statement;
DEALLOCATE PREPARE sm_statement;

SET @sm_sql = CONCAT('CREATE TABLE IF NOT EXISTS sm_service_accounts (
    uuid             CHAR(36) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    org_uuid         VARCHAR(40) ', @sm_org, ' NOT NULL,
    name             TEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    created_at       DATETIME(6) NOT NULL,
    updated_at       DATETIME(6) NOT NULL,
    may_change_vault BOOLEAN NOT NULL,
    PRIMARY KEY (uuid),
    KEY sm_service_accounts_org_uuid (org_uuid)
)');
PREPARE sm_statement FROM @sm_sql;
EXECUTE sm_statement;
DEALLOCATE PREPARE sm_statement;

CREATE TABLE IF NOT EXISTS sm_access_policies (
    service_account_uuid CHAR(36) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    project_uuid         CHAR(36) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    can_write            BOOLEAN NOT NULL,
    PRIMARY KEY (service_account_uuid, project_uuid),
    FOREIGN KEY (service_account_uuid) REFERENCES sm_service_accounts (uuid) ON DELETE CASCADE,
    FOREIGN KEY (project_uuid) REFERENCES sm_projects (uuid) ON DELETE CASCADE,
    KEY sm_access_policies_project_uuid (project_uuid)
);

CREATE TABLE IF NOT EXISTS sm_access_tokens (
    uuid                 CHAR(36) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    service_account_uuid CHAR(36) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    name                 TEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    client_secret_hash   TEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    encrypted_payload    TEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    `key`                TEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    expires_at           DATETIME(6),
    created_at           DATETIME(6) NOT NULL,
    PRIMARY KEY (uuid),
    FOREIGN KEY (service_account_uuid) REFERENCES sm_service_accounts (uuid) ON DELETE CASCADE,
    KEY sm_access_tokens_service_account_uuid (service_account_uuid)
);

-- The editors have no foreign key, so that a version still tells who replaced it after that account is deleted
SET @sm_sql = CONCAT('CREATE TABLE IF NOT EXISTS sm_secret_versions (
    uuid                        CHAR(36) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    secret_uuid                 CHAR(36) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    value                       TEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    version_date                DATETIME(6) NOT NULL,
    editor_service_account_uuid CHAR(36) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin,
    editor_member_uuid          CHAR(36) ', @sm_member, ',
    from_vault                  BOOLEAN NOT NULL,
    expiry_date                 TEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin,
    PRIMARY KEY (uuid),
    FOREIGN KEY (secret_uuid) REFERENCES sm_secrets (uuid) ON DELETE CASCADE,
    KEY sm_secret_versions_secret_uuid (secret_uuid, version_date)
)');
PREPARE sm_statement FROM @sm_sql;
EXECUTE sm_statement;
DEALLOCATE PREPARE sm_statement;

-- What members and groups may do with the secrets of a project
SET @sm_sql = CONCAT('CREATE TABLE IF NOT EXISTS sm_user_access_policies (
    member_uuid  CHAR(36) ', @sm_member, ' NOT NULL,
    project_uuid CHAR(36) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    can_write    BOOLEAN NOT NULL,
    PRIMARY KEY (member_uuid, project_uuid),
    FOREIGN KEY (project_uuid) REFERENCES sm_projects (uuid) ON DELETE CASCADE,
    KEY sm_user_access_policies_project_uuid (project_uuid)
)');
PREPARE sm_statement FROM @sm_sql;
EXECUTE sm_statement;
DEALLOCATE PREPARE sm_statement;

SET @sm_sql = CONCAT('CREATE TABLE IF NOT EXISTS sm_group_access_policies (
    group_uuid   CHAR(36) ', @sm_group, ' NOT NULL,
    project_uuid CHAR(36) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    can_write    BOOLEAN NOT NULL,
    PRIMARY KEY (group_uuid, project_uuid),
    FOREIGN KEY (project_uuid) REFERENCES sm_projects (uuid) ON DELETE CASCADE,
    KEY sm_group_access_policies_project_uuid (project_uuid)
)');
PREPARE sm_statement FROM @sm_sql;
EXECUTE sm_statement;
DEALLOCATE PREPARE sm_statement;
