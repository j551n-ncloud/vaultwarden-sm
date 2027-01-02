-- Who the Secrets Manager is given to, of the members who are no Owner or Admin. Without a row a member is not allowed. It
-- refers to no table of the official project, so that nothing of ours is part of its deletes.
CREATE TABLE IF NOT EXISTS sm_member_access (
    membership_uuid VARCHAR(40) NOT NULL,
    org_uuid        VARCHAR(40) NOT NULL,
    allowed         BOOLEAN NOT NULL,
    PRIMARY KEY (membership_uuid)
);

-- Allowed for those who have an entry already, directly or through a group, so that nobody loses access by the update
INSERT INTO sm_member_access (membership_uuid, org_uuid, allowed)
SELECT users_organizations.uuid, users_organizations.org_uuid, TRUE FROM users_organizations
WHERE EXISTS (
        SELECT 1 FROM sm_user_access_policies, sm_projects
        WHERE sm_user_access_policies.member_uuid = users_organizations.uuid
            AND sm_projects.uuid = sm_user_access_policies.project_uuid
            AND sm_projects.org_uuid = users_organizations.org_uuid
    )
    OR EXISTS (
        SELECT 1 FROM sm_group_access_policies, sm_projects, groups_users
        WHERE groups_users.users_organizations_uuid = users_organizations.uuid
            AND sm_group_access_policies.group_uuid = groups_users.groups_uuid
            AND sm_projects.uuid = sm_group_access_policies.project_uuid
            AND sm_projects.org_uuid = users_organizations.org_uuid
    )
ON CONFLICT (membership_uuid) DO NOTHING;
