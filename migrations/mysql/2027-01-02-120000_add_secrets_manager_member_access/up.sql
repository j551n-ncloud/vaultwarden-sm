-- Who the Secrets Manager is given to, of the members who are no Owner or Admin. Without a row a member is not allowed. It
-- refers to no table of the official project, and its ids get the character sets of the columns they come from, like
-- those of the other tables of the Secrets Manager. Each statement can run again.
SET @sm_org = (SELECT CONCAT('CHARACTER SET ', character_set_name, ' COLLATE ', character_set_name, '_bin')
    FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'organizations' AND column_name = 'uuid');
SET @sm_member = (SELECT CONCAT('CHARACTER SET ', character_set_name, ' COLLATE ', character_set_name, '_bin')
    FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = 'users_organizations' AND column_name = 'uuid');

SET @sm_sql = CONCAT('CREATE TABLE IF NOT EXISTS sm_member_access (
    membership_uuid CHAR(36) ', @sm_member, ' NOT NULL,
    org_uuid        VARCHAR(40) ', @sm_org, ' NOT NULL,
    allowed         BOOLEAN NOT NULL,
    PRIMARY KEY (membership_uuid)
)');
PREPARE sm_statement FROM @sm_sql;
EXECUTE sm_statement;
DEALLOCATE PREPARE sm_statement;

-- Allowed for those who have an entry already, directly or through a group, so that nobody loses access by the update
INSERT IGNORE INTO sm_member_access (membership_uuid, org_uuid, allowed)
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
    );
