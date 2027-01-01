-- What members and groups may do with the secrets of a project. Only new tables, so the official server still works.
CREATE TABLE sm_user_access_policies (
    member_uuid  TEXT    NOT NULL REFERENCES users_organizations (uuid) ON DELETE CASCADE,
    project_uuid TEXT    NOT NULL REFERENCES sm_projects (uuid) ON DELETE CASCADE,
    can_write    BOOLEAN NOT NULL,
    PRIMARY KEY (member_uuid, project_uuid)
);

CREATE TABLE sm_group_access_policies (
    group_uuid   TEXT    NOT NULL REFERENCES groups (uuid) ON DELETE CASCADE,
    project_uuid TEXT    NOT NULL REFERENCES sm_projects (uuid) ON DELETE CASCADE,
    can_write    BOOLEAN NOT NULL,
    PRIMARY KEY (group_uuid, project_uuid)
);

-- The primary keys already cover the lookups by member and group
CREATE INDEX sm_user_access_policies_project_uuid ON sm_user_access_policies (project_uuid);
CREATE INDEX sm_group_access_policies_project_uuid ON sm_group_access_policies (project_uuid);
