CREATE TABLE sm_projects (
    uuid          TEXT     NOT NULL PRIMARY KEY,
    org_uuid      TEXT     NOT NULL REFERENCES organizations (uuid) ON DELETE CASCADE,
    name          TEXT     NOT NULL,
    created_at    DATETIME NOT NULL,
    updated_at    DATETIME NOT NULL
);

CREATE TABLE sm_secrets (
    uuid          TEXT     NOT NULL PRIMARY KEY,
    org_uuid      TEXT     NOT NULL REFERENCES organizations (uuid) ON DELETE CASCADE,
    project_uuid  TEXT     REFERENCES sm_projects (uuid) ON DELETE SET NULL,
    key           TEXT     NOT NULL,
    value         TEXT     NOT NULL,
    note          TEXT     NOT NULL,
    created_at    DATETIME NOT NULL,
    updated_at    DATETIME NOT NULL,
    deleted_at    DATETIME,
    from_vault    BOOLEAN  NOT NULL,
    expiry_date   TEXT
);

-- Connects a secret to one value of a vault entry. The known dates are those of the entry at the last sync.
CREATE TABLE sm_secret_links (
    secret_uuid                            TEXT     NOT NULL PRIMARY KEY REFERENCES sm_secrets (uuid) ON DELETE CASCADE,
    cipher_uuid                            TEXT     NOT NULL REFERENCES ciphers (uuid) ON DELETE CASCADE,
    field                                  TEXT     NOT NULL,
    field_name                             TEXT,
    kept_different                         BOOLEAN  NOT NULL,
    known_updated_at                       DATETIME NOT NULL,
    known_password_date                    DATETIME,
    secret_changed_at                      DATETIME,
    secret_changed_by_service_account_uuid TEXT,
    secret_changed_by_member_uuid          TEXT,
    field_position                         INTEGER,
    known_fields                           TEXT
);

CREATE TABLE sm_service_accounts (
    uuid             TEXT     NOT NULL PRIMARY KEY,
    org_uuid         TEXT     NOT NULL REFERENCES organizations (uuid) ON DELETE CASCADE,
    name             TEXT     NOT NULL,
    created_at       DATETIME NOT NULL,
    updated_at       DATETIME NOT NULL,
    may_change_vault BOOLEAN  NOT NULL
);

CREATE TABLE sm_access_policies (
    service_account_uuid TEXT    NOT NULL REFERENCES sm_service_accounts (uuid) ON DELETE CASCADE,
    project_uuid         TEXT    NOT NULL REFERENCES sm_projects (uuid) ON DELETE CASCADE,
    can_write            BOOLEAN NOT NULL,
    PRIMARY KEY (service_account_uuid, project_uuid)
);

CREATE TABLE sm_access_tokens (
    uuid                 TEXT     NOT NULL PRIMARY KEY,
    service_account_uuid TEXT     NOT NULL REFERENCES sm_service_accounts (uuid) ON DELETE CASCADE,
    name                 TEXT     NOT NULL,
    client_secret_hash   TEXT     NOT NULL,
    encrypted_payload    TEXT     NOT NULL,
    key                  TEXT     NOT NULL,
    expires_at           DATETIME,
    created_at           DATETIME NOT NULL
);

-- The editors have no foreign key, so that a version still tells who replaced it after that account is deleted
CREATE TABLE sm_secret_versions (
    uuid                        TEXT     NOT NULL PRIMARY KEY,
    secret_uuid                 TEXT     NOT NULL REFERENCES sm_secrets (uuid) ON DELETE CASCADE,
    value                       TEXT     NOT NULL,
    version_date                DATETIME NOT NULL,
    editor_service_account_uuid TEXT,
    editor_member_uuid          TEXT,
    from_vault                  BOOLEAN  NOT NULL,
    expiry_date                 TEXT
);

CREATE INDEX sm_projects_org_uuid ON sm_projects (org_uuid);
CREATE INDEX sm_secrets_org_uuid ON sm_secrets (org_uuid);
CREATE INDEX sm_secrets_project_uuid ON sm_secrets (project_uuid);
CREATE INDEX sm_secret_links_cipher_uuid ON sm_secret_links (cipher_uuid);
CREATE INDEX sm_service_accounts_org_uuid ON sm_service_accounts (org_uuid);
-- The primary key already covers the lookups by machine account
CREATE INDEX sm_access_policies_project_uuid ON sm_access_policies (project_uuid);
CREATE INDEX sm_access_tokens_service_account_uuid ON sm_access_tokens (service_account_uuid);
CREATE INDEX sm_secret_versions_secret_uuid ON sm_secret_versions (secret_uuid, version_date);

ALTER TABLE event ADD COLUMN secret_uuid TEXT;
ALTER TABLE event ADD COLUMN project_uuid TEXT;
ALTER TABLE event ADD COLUMN service_account_uuid TEXT;
