-- All tables of the Secrets Manager. Only new tables, so the official server still works. No foreign key goes to a table
-- of the official project.
--
-- No column is CHAR: the server compares with a text, and PostgreSQL then casts a CHAR column and can't use its index.

-- What was decided for an organization about the Secrets Manager: on or off, when, and by which membership (NULL for the
-- start of the server). Without a row nothing was decided yet, and it is off.
CREATE TABLE IF NOT EXISTS sm_organizations (
    org_uuid               VARCHAR(40) NOT NULL,
    enabled                BOOLEAN NOT NULL,
    changed_at             TIMESTAMP NOT NULL,
    changed_by_member_uuid VARCHAR(40),
    PRIMARY KEY (org_uuid)
);

CREATE TABLE IF NOT EXISTS sm_projects (
    uuid       VARCHAR(36) NOT NULL,
    org_uuid   VARCHAR(40) NOT NULL,
    name       TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP NOT NULL,
    PRIMARY KEY (uuid)
);

CREATE TABLE IF NOT EXISTS sm_secrets (
    uuid         VARCHAR(36) NOT NULL,
    org_uuid     VARCHAR(40) NOT NULL,
    project_uuid VARCHAR(36),
    key          TEXT NOT NULL,
    value        TEXT NOT NULL,
    note         TEXT NOT NULL,
    created_at   TIMESTAMP NOT NULL,
    updated_at   TIMESTAMP NOT NULL,
    deleted_at   TIMESTAMP,
    from_vault   BOOLEAN NOT NULL,
    expiry_date  TEXT,
    PRIMARY KEY (uuid),
    FOREIGN KEY (project_uuid) REFERENCES sm_projects (uuid) ON DELETE SET NULL
);

-- Connects a secret to one value of a vault entry. The known dates are those of the entry at the last sync.
CREATE TABLE IF NOT EXISTS sm_secret_links (
    secret_uuid                            VARCHAR(36) NOT NULL,
    cipher_uuid                            VARCHAR(40) NOT NULL,
    field                                  TEXT NOT NULL,
    field_name                             TEXT,
    kept_different                         BOOLEAN NOT NULL,
    known_updated_at                       TIMESTAMP NOT NULL,
    known_password_date                    TIMESTAMP,
    secret_changed_at                      TIMESTAMP,
    secret_changed_by_service_account_uuid VARCHAR(36),
    secret_changed_by_member_uuid          VARCHAR(40),
    owner_member_uuid                      VARCHAR(40),
    PRIMARY KEY (secret_uuid),
    FOREIGN KEY (secret_uuid) REFERENCES sm_secrets (uuid) ON DELETE CASCADE
);

-- The membership which each connection to a personal entry was made for, NULL if it never counts. The released image of
-- this fork rewrites connections without `owner_member_uuid` and does not know this table.
CREATE TABLE IF NOT EXISTS sm_personal_links (
    secret_uuid VARCHAR(36) NOT NULL,
    cipher_uuid VARCHAR(40) NOT NULL,
    user_uuid   VARCHAR(40) NOT NULL,
    member_uuid VARCHAR(40),
    PRIMARY KEY (secret_uuid),
    FOREIGN KEY (secret_uuid) REFERENCES sm_secrets (uuid) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS sm_service_accounts (
    uuid             VARCHAR(36) NOT NULL,
    org_uuid         VARCHAR(40) NOT NULL,
    name             TEXT NOT NULL,
    created_at       TIMESTAMP NOT NULL,
    updated_at       TIMESTAMP NOT NULL,
    may_change_vault BOOLEAN NOT NULL,
    PRIMARY KEY (uuid)
);

CREATE TABLE IF NOT EXISTS sm_access_policies (
    service_account_uuid VARCHAR(36) NOT NULL,
    project_uuid         VARCHAR(36) NOT NULL,
    can_write            BOOLEAN NOT NULL,
    PRIMARY KEY (service_account_uuid, project_uuid),
    FOREIGN KEY (service_account_uuid) REFERENCES sm_service_accounts (uuid) ON DELETE CASCADE,
    FOREIGN KEY (project_uuid) REFERENCES sm_projects (uuid) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS sm_access_tokens (
    uuid                 VARCHAR(36) NOT NULL,
    service_account_uuid VARCHAR(36) NOT NULL,
    name                 TEXT NOT NULL,
    client_secret_hash   TEXT NOT NULL,
    encrypted_payload    TEXT NOT NULL,
    key                  TEXT NOT NULL,
    expires_at           TIMESTAMP,
    created_at           TIMESTAMP NOT NULL,
    PRIMARY KEY (uuid),
    FOREIGN KEY (service_account_uuid) REFERENCES sm_service_accounts (uuid) ON DELETE CASCADE
);

-- The editors have no foreign key, so that a version still tells who replaced it after that account is deleted
CREATE TABLE IF NOT EXISTS sm_secret_versions (
    uuid                        VARCHAR(36) NOT NULL,
    secret_uuid                 VARCHAR(36) NOT NULL,
    value                       TEXT NOT NULL,
    version_date                TIMESTAMP NOT NULL,
    editor_service_account_uuid VARCHAR(36),
    editor_member_uuid          VARCHAR(40),
    from_vault                  BOOLEAN NOT NULL,
    expiry_date                 TEXT,
    PRIMARY KEY (uuid),
    FOREIGN KEY (secret_uuid) REFERENCES sm_secrets (uuid) ON DELETE CASCADE
);

-- What members and groups may do with the secrets of a project
CREATE TABLE IF NOT EXISTS sm_user_access_policies (
    member_uuid  VARCHAR(40) NOT NULL,
    project_uuid VARCHAR(36) NOT NULL,
    can_write    BOOLEAN NOT NULL,
    PRIMARY KEY (member_uuid, project_uuid),
    FOREIGN KEY (project_uuid) REFERENCES sm_projects (uuid) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS sm_group_access_policies (
    group_uuid   VARCHAR(36) NOT NULL,
    project_uuid VARCHAR(36) NOT NULL,
    can_write    BOOLEAN NOT NULL,
    PRIMARY KEY (group_uuid, project_uuid),
    FOREIGN KEY (project_uuid) REFERENCES sm_projects (uuid) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS sm_projects_org_uuid ON sm_projects (org_uuid);
CREATE INDEX IF NOT EXISTS sm_secrets_org_uuid ON sm_secrets (org_uuid);
CREATE INDEX IF NOT EXISTS sm_secrets_project_uuid ON sm_secrets (project_uuid);
CREATE INDEX IF NOT EXISTS sm_secret_links_cipher_uuid ON sm_secret_links (cipher_uuid);
CREATE INDEX IF NOT EXISTS sm_personal_links_cipher_uuid ON sm_personal_links (cipher_uuid);
CREATE INDEX IF NOT EXISTS sm_personal_links_member_uuid ON sm_personal_links (member_uuid);
CREATE INDEX IF NOT EXISTS sm_service_accounts_org_uuid ON sm_service_accounts (org_uuid);
CREATE INDEX IF NOT EXISTS sm_access_policies_project_uuid ON sm_access_policies (project_uuid);
CREATE INDEX IF NOT EXISTS sm_access_tokens_service_account_uuid ON sm_access_tokens (service_account_uuid);
CREATE INDEX IF NOT EXISTS sm_secret_versions_secret_uuid ON sm_secret_versions (secret_uuid, version_date);
CREATE INDEX IF NOT EXISTS sm_user_access_policies_project_uuid ON sm_user_access_policies (project_uuid);
CREATE INDEX IF NOT EXISTS sm_group_access_policies_project_uuid ON sm_group_access_policies (project_uuid);
