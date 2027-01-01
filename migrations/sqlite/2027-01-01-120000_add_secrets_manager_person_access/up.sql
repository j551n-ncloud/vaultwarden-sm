-- What members and groups may do with the secrets of a project. Only new tables, so the official server still works.
-- None of them refers to a table of the official project, so that nothing of ours is part of its deletes.
CREATE TABLE sm_user_access_policies (
    member_uuid  TEXT    NOT NULL,
    project_uuid TEXT    NOT NULL REFERENCES sm_projects (uuid) ON DELETE CASCADE,
    can_write    BOOLEAN NOT NULL,
    PRIMARY KEY (member_uuid, project_uuid)
);

CREATE TABLE sm_group_access_policies (
    group_uuid   TEXT    NOT NULL,
    project_uuid TEXT    NOT NULL REFERENCES sm_projects (uuid) ON DELETE CASCADE,
    can_write    BOOLEAN NOT NULL,
    PRIMARY KEY (group_uuid, project_uuid)
);

-- The primary keys already cover the lookups by member and group
CREATE INDEX sm_user_access_policies_project_uuid ON sm_user_access_policies (project_uuid);
CREATE INDEX sm_group_access_policies_project_uuid ON sm_group_access_policies (project_uuid);

-- A connection to a personal entry counts only for the membership it was made for. Which one that was is not stored for
-- those which exist already. They get the membership the owner of the entry has in that organization at the moment of
-- this migration. Without one they get none, and never count.
ALTER TABLE sm_secret_links ADD COLUMN owner_member_uuid TEXT;

UPDATE sm_secret_links SET owner_member_uuid = (
    SELECT users_organizations.uuid FROM sm_secrets, ciphers, users_organizations
    WHERE sm_secrets.uuid = sm_secret_links.secret_uuid
        AND ciphers.uuid = sm_secret_links.cipher_uuid
        AND users_organizations.org_uuid = sm_secrets.org_uuid
        AND users_organizations.user_uuid = ciphers.user_uuid
);

-- The membership which each connection to a personal entry was made for, NULL if it never counts. The released image of
-- this fork rewrites connections without `owner_member_uuid` and does not know this table, so it can be restored.
CREATE TABLE sm_personal_links (
    secret_uuid TEXT NOT NULL PRIMARY KEY REFERENCES sm_secrets (uuid) ON DELETE CASCADE,
    cipher_uuid TEXT NOT NULL,
    user_uuid   TEXT NOT NULL,
    member_uuid TEXT
);

CREATE INDEX sm_personal_links_cipher_uuid ON sm_personal_links (cipher_uuid);
CREATE INDEX sm_personal_links_member_uuid ON sm_personal_links (member_uuid);

INSERT INTO sm_personal_links (secret_uuid, cipher_uuid, user_uuid, member_uuid)
SELECT sm_secret_links.secret_uuid, sm_secret_links.cipher_uuid, ciphers.user_uuid, sm_secret_links.owner_member_uuid
FROM sm_secret_links, ciphers
WHERE ciphers.uuid = sm_secret_links.cipher_uuid AND ciphers.organization_uuid IS NULL
    AND ciphers.user_uuid IS NOT NULL;

-- What was decided for an organization about the Secrets Manager: on or off, when, and by which membership (NULL for this
-- migration and the start of the server). Without a row nothing was decided yet, and it is off.
CREATE TABLE sm_organizations (
    org_uuid               TEXT     NOT NULL PRIMARY KEY,
    enabled                BOOLEAN  NOT NULL,
    changed_at             DATETIME NOT NULL,
    changed_by_member_uuid TEXT
);

-- On for those which use it already
INSERT INTO sm_organizations (org_uuid, enabled, changed_at)
SELECT uuid, TRUE, CURRENT_TIMESTAMP FROM organizations
WHERE uuid IN (SELECT org_uuid FROM sm_projects)
    OR uuid IN (SELECT org_uuid FROM sm_secrets)
    OR uuid IN (SELECT org_uuid FROM sm_service_accounts);
