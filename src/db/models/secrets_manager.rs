//! Secrets Manager: projects, secrets, machine accounts and their access tokens.
//!
//! The names, values and notes are encrypted by the clients with the organization key, the server only stores them.
//! The API follows the AGPL parts of Bitwarden's server. The access rules in [`SmPrincipal`] are our own, they are not
//! derived from Bitwarden's commercially licensed modules.
//!
//! It works on SQLite, MySQL, MariaDB and PostgreSQL. Its transactions are in `sm_db.rs`.
//!
//! Each organization switches it on for itself, see [`SmSwitch`]. While it is off for one, [`SmPrincipal`] gives nobody
//! anything there. The writes ask it inside their transaction, so nothing is written for an organization which is off.

use std::collections::{HashMap, HashSet, hash_map::Entry};

use chrono::{NaiveDateTime, TimeDelta, Utc};
use derive_more::{AsRef, Deref, Display, From};
use diesel::{
    dsl::{exists, select},
    prelude::*,
    result::Error as DieselError,
    sql_types::Bool,
};
use serde_json::{Value, json};

use crate::{
    CONFIG,
    api::ApiResult,
    crypto,
    db::{
        DbConn, DbConnInner,
        schema::{
            ciphers, event, groups, groups_users, organizations, sm_access_policies, sm_access_tokens,
            sm_group_access_policies, sm_member_access, sm_organizations, sm_personal_links, sm_projects,
            sm_secret_links, sm_secret_versions, sm_secrets, sm_service_accounts, sm_user_access_policies, users,
            users_organizations,
        },
    },
    error::MapResult,
    util::{format_date, get_uuid},
};
use macros::UuidFromParam;

use super::{
    CipherId, Event, GroupId, Membership, MembershipId, MembershipStatus, MembershipType, OrganizationId, UserId,
    sm_db::{
        SmTxError, sm_body_id, sm_is_sqlite, sm_lock_cipher, sm_lock_group, sm_lock_member,
        sm_next_statement_read_committed, sm_read, sm_result, sm_write, sm_write_even_if_off,
    },
    sm_secret_link::{SmConnection, SmLinkRequest, SmSecretLink, SmVaultPassword},
};

/// For a write of a machine account whose access token stopped working during the request.
pub const SM_TOKEN_GONE: &str = "The access token was revoked or is expired";

/// Whether the entries of groups count, see `ORG_GROUPS_ENABLED`.
pub fn sm_groups_enabled() -> bool {
    #[cfg(test)]
    if let Some(enabled) = test_flag::GROUPS_ENABLED.get() {
        return enabled;
    }
    CONFIG.org_groups_enabled()
}

#[cfg(test)]
pub mod test_flag {
    thread_local! {
        /// Overrides ORG_GROUPS_ENABLED for the tests running on this thread.
        pub static GROUPS_ENABLED: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
        /// How often the levels of a member were loaded on this thread.
        pub static LEVELS_LOADED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }
}

/// The result of a write which rolls back with `RollbackTransaction` when it can't do all it was asked to, and which
/// does nothing for an organization which is off.
fn all_or_nothing(result: Result<Option<()>, SmTxError>, error: &str) -> ApiResult<bool> {
    match result {
        Ok(done) => Ok(done.is_some()),
        Err(SmTxError::Db(DieselError::RollbackTransaction)) => Ok(false),
        Err(e) => Err(e.into_error(error)),
    }
}

/// Nothing of the password manager may depend on the Secrets Manager: where an official operation asks or cleans up
/// here, an error is only logged, and the operation goes on as if there was nothing.
pub(super) fn or_log<T: Default>(result: QueryResult<T>, what: &str) -> T {
    result.unwrap_or_else(|e| {
        error!("Secrets Manager: {what} failed: {e}");
        T::default()
    })
}

/// What was decided for one organization. Without a row nothing was decided, and its Secrets Manager is off. A row which
/// says off keeps it off, whatever the organization has stored, see [`switch_on_what_is_used`].
#[derive(Insertable)]
#[diesel(table_name = sm_organizations)]
pub struct SmSwitch {
    pub org_uuid: OrganizationId,
    pub enabled: bool,
    pub changed_at: NaiveDateTime,
    /// The Owner who decided, `None` for the migration and the start of the server
    pub changed_by_member_uuid: Option<MembershipId>,
}

impl SmSwitch {
    fn new(org_uuid: OrganizationId, enabled: bool, changed_by_member_uuid: Option<MembershipId>) -> Self {
        Self {
            org_uuid,
            enabled,
            changed_at: Utc::now().naive_utc(),
            changed_by_member_uuid,
        }
    }

    /// Within a transaction which has written before.
    fn store(&self, conn: &mut DbConnInner) -> QueryResult<()> {
        // The row stays the same one: PostgreSQL would not find a new one after waiting for the lock of the old one
        let row = sm_organizations::table.filter(sm_organizations::org_uuid.eq(&self.org_uuid));
        let changed = diesel::update(row)
            .set((
                sm_organizations::enabled.eq(self.enabled),
                sm_organizations::changed_at.eq(self.changed_at),
                sm_organizations::changed_by_member_uuid.eq(&self.changed_by_member_uuid),
            ))
            .execute(conn)?;
        if changed == 0 {
            diesel::insert_into(sm_organizations::table).values(self).execute(conn)?;
        }
        Ok(())
    }
}

/// What came of [`SmSwitch::set`].
#[derive(Debug, PartialEq, Eq)]
pub enum SmSwitched {
    /// Not an Owner
    Refused,
    /// It was like that already
    Unchanged,
    /// With the members of the organization, who have to sync
    Done(Vec<UserId>),
}

/// Within a transaction.
fn is_on_in(org_uuid: &OrganizationId, conn: &mut DbConnInner) -> QueryResult<bool> {
    let found: Option<OrganizationId> = sm_organizations::table
        .inner_join(organizations::table.on(organizations::uuid.eq(sm_organizations::org_uuid)))
        .filter(sm_organizations::org_uuid.eq(org_uuid))
        .filter(sm_organizations::enabled.eq(true))
        .select(sm_organizations::org_uuid)
        .first(conn)
        .optional()?;
    // The database may ignore case
    Ok(found.as_ref() == Some(org_uuid))
}

fn confirmed_admin(
    principal: &SmPrincipal,
    org_uuid: &OrganizationId,
    conn: &mut DbConnInner,
) -> QueryResult<Option<Membership>> {
    let SmPrincipal::User(user_uuid) = principal else {
        return Ok(None);
    };
    let membership: Option<Membership> = users_organizations::table
        .filter(users_organizations::user_uuid.eq(user_uuid))
        .filter(users_organizations::org_uuid.eq(org_uuid))
        .first(conn)
        .optional()?;
    Ok(membership.filter(|m| m.org_uuid == *org_uuid && m.is_secrets_manager_admin()))
}

impl SmSwitch {
    /// On an error it is off. This is on the way of the sync of the password manager, which never fails because of it.
    pub async fn is_on(org_uuid: &OrganizationId, conn: &DbConn) -> bool {
        conn.run(move |conn| or_log(is_on_in(org_uuid, conn), "Checking whether it is on")).await
    }

    /// Whether any organization has it on.
    pub async fn is_any_on(conn: &DbConn) -> bool {
        conn.run(move |conn| {
            or_log(
                select(exists(
                    sm_organizations::table
                        .inner_join(organizations::table.on(organizations::uuid.eq(sm_organizations::org_uuid)))
                        .filter(sm_organizations::enabled.eq(true))
                        .select(sm_organizations::org_uuid),
                ))
                .get_result(conn),
                "Checking whether it is on",
            )
        })
        .await
    }

    /// For the switch itself, also while it is off: `None` for everybody but Owners and Admins.
    pub async fn read(principal: &SmPrincipal, org_uuid: &OrganizationId, conn: &DbConn) -> ApiResult<Option<bool>> {
        conn.run(move |conn| {
            sm_read(conn, |conn| {
                if confirmed_admin(principal, org_uuid, conn)?.is_none() {
                    return Ok(None);
                }
                is_on_in(org_uuid, conn).map(Some)
            })
            .map_res("Error loading the Secrets Manager switch")
        })
        .await
    }

    /// Switches it on or off, only for an Owner. The event is saved together with the change, or neither is.
    /// The decision is stored also if nothing was decided before and it stays off. Only a change of whether it is on has
    /// an event. Nothing else is changed or deleted.
    pub async fn set(
        principal: &SmPrincipal,
        org_uuid: &OrganizationId,
        enabled: bool,
        mut event: Option<Event>,
        conn: &DbConn,
    ) -> ApiResult<SmSwitched> {
        let is_logged = event.is_some();
        let mut is_event_failed = false;
        let failed = &mut is_event_failed;
        let switched = conn
            .run(move |conn| {
                sm_write_even_if_off(conn, &[org_uuid], |conn| {
                    *failed = false;
                    let member = confirmed_admin(principal, org_uuid, conn)?;
                    let Some(owner) = member.filter(|m| m.atype == MembershipType::Owner) else {
                        return Ok(SmSwitched::Refused);
                    };
                    let decided: Option<bool> = sm_organizations::table
                        .filter(sm_organizations::org_uuid.eq(org_uuid))
                        .select(sm_organizations::enabled)
                        .first(conn)
                        .optional()?;
                    if decided == Some(enabled) {
                        return Ok(SmSwitched::Unchanged);
                    }
                    Self::new(org_uuid.clone(), enabled, Some(owner.uuid)).store(conn)?;
                    // Nothing was decided and it stays off
                    if decided.is_none() && !enabled {
                        return Ok(SmSwitched::Unchanged);
                    }
                    // Dated under the lock, so that it is listed after what was read before the switch
                    if let Some(event) = &mut event
                        && let Err(e) = {
                            event.event_date = Utc::now().naive_utc();
                            diesel::insert_into(event::table).values(&*event).execute(conn)
                        }
                    {
                        *failed = true;
                        return Err(e);
                    }
                    let members = users_organizations::table
                        .filter(users_organizations::org_uuid.eq(org_uuid))
                        .select(users_organizations::user_uuid)
                        .load(conn)?;
                    Ok(SmSwitched::Done(members))
                })
            })
            .await;
        match switched {
            Err(SmTxError::Db(e)) if is_event_failed => {
                let log =
                    format!("The event of the Secrets Manager switch can't be saved, so nothing is changed: {e:#?}");
                err_code!("The event log can't be written right now. Try again.", log, 503)
            }
            switched => {
                // Without the event log, which is off by default, the server log is the only trace
                if !is_logged
                    && matches!(switched, Ok(SmSwitched::Done(_)))
                    && let SmPrincipal::User(user_uuid) = principal
                {
                    let state = if enabled {
                        "on"
                    } else {
                        "off"
                    };
                    info!("Secrets Manager: switched {state} for the organization {org_uuid} by the user {user_uuid}");
                }
                switched.map_err(|e| e.into_error("Error saving the Secrets Manager switch"))
            }
        }
    }

    /// Without an event, for tests.
    #[cfg(test)]
    pub async fn test_set(org_uuid: &OrganizationId, enabled: bool, conn: &DbConn) {
        conn.run(move |conn| Self::new(org_uuid.clone(), enabled, None).store(conn).unwrap()).await;
    }
}

fn project_exists(uuid: &SmProjectId, org_uuid: &OrganizationId, conn: &mut DbConnInner) -> QueryResult<bool> {
    let found: Option<(SmProjectId, OrganizationId)> = sm_projects::table
        .filter(sm_projects::uuid.eq(uuid))
        .filter(sm_projects::org_uuid.eq(org_uuid))
        .select((sm_projects::uuid, sm_projects::org_uuid))
        .first(conn)
        .optional()?;
    // The database may ignore case or trailing spaces
    Ok(found.is_some_and(|(found, org)| found == *uuid && org == *org_uuid))
}

/// Always later than before, even if the clock isn't, so that a revision date is never used twice.
fn next_revision(previous: NaiveDateTime) -> NaiveDateTime {
    Utc::now().naive_utc().max(previous + TimeDelta::microseconds(1))
}

macro_rules! sm_id {
    ($($name:ident),+) => {$(
        #[derive(
            Clone,
            Debug,
            AsRef,
            Deref,
            DieselNewType,
            Display,
            From,
            Hash,
            PartialEq,
            Eq,
            Serialize,
            UuidFromParam,
        )]
        #[deref(forward)]
        #[from(forward)]
        pub struct $name(String);

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                sm_body_id(deserializer)
            }
        }
    )+};
}

sm_id!(SmProjectId, SmSecretId, SmSecretVersionId, SmServiceAccountId, SmAccessTokenId);

#[derive(Identifiable, Queryable, Insertable)]
#[diesel(table_name = sm_projects)]
#[diesel(primary_key(uuid))]
pub struct SmProject {
    pub uuid: SmProjectId,
    pub org_uuid: OrganizationId,
    pub name: String,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
}

#[derive(Clone, PartialEq, Eq, Identifiable, Queryable, Insertable)]
#[diesel(table_name = sm_secrets)]
#[diesel(primary_key(uuid))]
pub struct SmSecret {
    pub uuid: SmSecretId,
    pub org_uuid: OrganizationId,
    pub project_uuid: Option<SmProjectId>,
    pub key: String,
    pub value: String,
    pub note: String,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
    /// When it was moved to the trash
    pub deleted_at: Option<NaiveDateTime>,
    /// Whether a person took the value from the connected vault entry
    pub from_vault: bool,
    /// When the value runs out, encrypted by the client which wrote it
    pub expiry_date: Option<String>,
}

/// A secret without its value and note, for lists.
#[derive(Queryable, Selectable)]
#[diesel(table_name = sm_secrets)]
pub struct SmSecretInfo {
    pub uuid: SmSecretId,
    pub org_uuid: OrganizationId,
    pub project_uuid: Option<SmProjectId>,
    pub key: String,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
    pub expiry_date: Option<String>,
}

/// What to change about a secret. `None` leaves it as it is stored, so that two clients which change different things
/// don't undo each other's change.
#[derive(Clone, Default)]
pub struct SmSecretChange {
    pub project: SmProjectChange,
    pub key: Option<String>,
    pub value: Option<String>,
    /// Of the `value`. Without one a new value has none, the old date was about the old value.
    pub expiry_date: Option<String>,
    pub note: Option<String>,
    /// The `updated_at` of what the client has. The change is refused if there is a newer one.
    pub last_known_revision: Option<NaiveDateTime>,
    pub link: SmLinkChange,
    /// Whether the value was in the vault when it was a value of this secret before. It is with a new `link` anyway.
    pub from_vault: bool,
    /// Only a machine account can have this, with a `value`
    pub vault_password: Option<SmVaultPassword>,
    /// Puts the value of this version back, with its expiry date. It is read in the transaction of the write, so that
    /// one which is gone by then changes nothing. Instead of `value`, `expiry_date` and `from_vault`.
    pub restore_version: Option<SmSecretVersionId>,
}

#[derive(Clone, Default)]
pub enum SmLinkChange {
    /// With a new value, the secret has something the vault doesn't have
    #[default]
    Keep,
    Disconnect,
    /// Connects the secret, or confirms that both sides are settled now. The caller checks the access to the entry.
    Sync(SmLinkRequest),
}

#[derive(Clone, Default)]
pub enum SmProjectChange {
    #[default]
    Keep,
    /// Without one it is in no project afterwards. The caller checks the access to the new project.
    MoveTo(Option<SmProjectId>),
}

#[derive(Debug, PartialEq, Eq)]
pub enum SmUpdate {
    Done,
    /// It was like that already
    Unchanged,
    /// Deleted, in the trash or in another project than when the access was checked
    Gone,
    /// Changed since the revision the client knows
    Conflict,
    /// The same for the vault entry it is to be connected to
    EntryConflict,
    /// The old password of the entry would not fit into its history, which only MySQL limits
    EntryTooLarge,
    /// The access token of the machine account stopped working during the request
    Unauthorized,
    /// The version to restore doesn't exist anymore, or is of another secret
    VersionGone,
}

/// A change which is saved, with all the answer needs about it. Read in the transaction of the write, so that nothing
/// can turn the answer into an error after the commit.
pub struct SmWritten {
    /// [`SmUpdate::Done`] or [`SmUpdate::Unchanged`]
    pub result: SmUpdate,
    /// The vault entry, if that was changed too. The caller then has to tell its users.
    pub changed_entry: Option<CipherId>,
    pub view: SmSecretView,
}

/// A value the secret had before. The date and the editor are of the change which replaced it.
#[derive(Identifiable, Queryable, Insertable)]
#[diesel(table_name = sm_secret_versions)]
#[diesel(primary_key(uuid))]
pub struct SmSecretVersion {
    pub uuid: SmSecretVersionId,
    pub secret_uuid: SmSecretId,
    pub value: String,
    pub version_date: NaiveDateTime,
    pub editor_service_account_uuid: Option<SmServiceAccountId>,
    pub editor_member_uuid: Option<MembershipId>,
    /// Like for the secret
    pub from_vault: bool,
    pub expiry_date: Option<String>,
}

/// Who changed a secret, for its versions.
#[derive(Clone, Debug, Default)]
pub struct SmEditor {
    pub service_account_uuid: Option<SmServiceAccountId>,
    pub member_uuid: Option<MembershipId>,
}

/// A machine account. The API calls it a service account, like upstream.
#[derive(Identifiable, Queryable, Insertable)]
#[diesel(table_name = sm_service_accounts)]
#[diesel(primary_key(uuid))]
pub struct SmServiceAccount {
    pub uuid: SmServiceAccountId,
    pub org_uuid: OrganizationId,
    pub name: String,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,
    /// Whether it may change the password of the vault entries which the secrets it may write are connected to
    pub may_change_vault: bool,
}

/// Lets a machine account read the secrets of a project, and also write them with `can_write`.
#[derive(Clone, Identifiable, Queryable, Insertable)]
#[diesel(table_name = sm_access_policies)]
#[diesel(primary_key(service_account_uuid, project_uuid))]
pub struct SmAccessPolicy {
    pub service_account_uuid: SmServiceAccountId,
    pub project_uuid: SmProjectId,
    pub can_write: bool,
}

/// All that an Owner or Admin allows a machine account.
#[derive(Clone, Default)]
pub struct SmGrantedAccess {
    pub policies: Vec<SmAccessPolicy>,
    pub may_change_vault: bool,
}

#[derive(Identifiable, Queryable, Insertable)]
#[diesel(table_name = sm_access_tokens)]
#[diesel(primary_key(uuid))]
pub struct SmAccessToken {
    pub uuid: SmAccessTokenId,
    pub service_account_uuid: SmServiceAccountId,
    pub name: String,
    pub client_secret_hash: String,
    /// The organization key, wrapped by a key only the holder of the token can derive
    pub encrypted_payload: String,
    /// The key which wraps `encrypted_payload`, itself wrapped by the organization key
    pub key: String,
    pub expires_at: Option<NaiveDateTime>,
    pub created_at: NaiveDateTime,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SmAccess {
    pub read: bool,
    pub write: bool,
}

impl SmAccess {
    pub const NONE: Self = Self {
        read: false,
        write: false,
    };
    pub const FULL: Self = Self {
        read: true,
        write: true,
    };

    fn level(can_write: bool) -> Self {
        Self {
            read: true,
            write: can_write,
        }
    }

    /// A connected secret is read only for a member, whatever the level: its value is tied to a vault entry which the
    /// member may not be able to write.
    pub fn for_secret(self, is_member: bool, is_connected: bool) -> Self {
        Self {
            read: self.read,
            write: self.write && !(is_member && is_connected),
        }
    }
}

/// Who is asking. All access decisions go through [`SmPrincipal::access_to`] and [`SmPrincipal::is_admin_of`].
#[derive(Clone, Debug)]
pub enum SmPrincipal {
    User(UserId),
    Machine {
        service_account_uuid: SmServiceAccountId,
        org_uuid: OrganizationId,
        /// The access token of the request. A write checks again that it still works.
        access_token_uuid: SmAccessTokenId,
    },
}

impl SmPrincipal {
    /// Whether this is a confirmed Owner or Admin of the organization. A machine account never is.
    pub async fn is_admin_of(&self, org_uuid: &OrganizationId, conn: &DbConn) -> bool {
        conn.run(move |conn| or_log(self.is_admin_in(org_uuid, conn), "Checking for an Admin")).await
    }

    /// Whether the access token of a machine account still exists, isn't expired, and its account still exists. The
    /// request was checked with it before, but it can be revoked while the request is handled. Within a transaction.
    fn is_session_valid_in(&self, conn: &mut DbConnInner) -> QueryResult<bool> {
        let Self::Machine {
            service_account_uuid,
            org_uuid,
            access_token_uuid,
        } = self
        else {
            return Ok(true);
        };
        let token: Option<SmAccessToken> = sm_access_tokens::table
            .filter(sm_access_tokens::uuid.eq(access_token_uuid))
            .filter(sm_access_tokens::service_account_uuid.eq(service_account_uuid))
            .first(conn)
            .optional()?;
        Ok(token.is_some_and(|token| !token.is_expired())
            && SmServiceAccount::org_of(service_account_uuid, conn)?.as_ref() == Some(org_uuid))
    }

    /// [`Self::is_admin_of`] within a transaction.
    fn is_admin_in(&self, org_uuid: &OrganizationId, conn: &mut DbConnInner) -> QueryResult<bool> {
        Ok(is_on_in(org_uuid, conn)? && confirmed_admin(self, org_uuid, conn)?.is_some())
    }

    /// Whether this is a confirmed member of the organization, or a machine account of it. Also while it is off.
    pub async fn is_of(&self, org_uuid: &OrganizationId, conn: &DbConn) -> bool {
        match self {
            Self::User(user_uuid) => Membership::find_confirmed_by_user_and_org(user_uuid, org_uuid, conn)
                .await
                .is_some_and(|membership| membership.org_uuid == *org_uuid),
            Self::Machine {
                org_uuid: own_org,
                ..
            } => own_org == org_uuid,
        }
    }

    /// Whether there can be anything in the organization this may access, to refuse others before loading any of it.
    /// What it may access there is still up to [`Self::access_to`].
    pub async fn belongs_to(&self, org_uuid: &OrganizationId, conn: &DbConn) -> bool {
        conn.run(move |conn| or_log(self.belongs_to_in(org_uuid, conn), "Checking the membership")).await
    }

    fn belongs_to_in(&self, org_uuid: &OrganizationId, conn: &mut DbConnInner) -> QueryResult<bool> {
        Ok(match self {
            Self::User(user_uuid) => {
                self.is_admin_in(org_uuid, conn)? || !member_levels_in(user_uuid, org_uuid, conn)?.is_empty()
            }
            Self::Machine {
                org_uuid: own_org,
                ..
            } => own_org == org_uuid && is_on_in(org_uuid, conn)?,
        })
    }

    pub async fn as_editor_in(&self, org_uuid: &OrganizationId, conn: &DbConn) -> SmEditor {
        match self {
            Self::User(user_uuid) => SmEditor {
                service_account_uuid: None,
                member_uuid: Membership::find_by_user_and_org(user_uuid, org_uuid, conn).await.map(|m| m.uuid),
            },
            Self::Machine {
                service_account_uuid,
                ..
            } => SmEditor {
                service_account_uuid: Some(service_account_uuid.clone()),
                member_uuid: None,
            },
        }
    }

    /// Whether it is a machine account which may change connected vault entries. Persons do that in their own vault.
    pub async fn may_change_vault(&self, conn: &DbConn) -> bool {
        match self {
            Self::User(_) => false,
            Self::Machine {
                service_account_uuid,
                ..
            } => SmServiceAccount::find_by_uuid(service_account_uuid, conn).await.is_some_and(|a| a.may_change_vault),
        }
    }

    /// Whether it is a person who isn't an Owner or Admin there. What such a person may do has more limits, and they
    /// get to know less.
    pub async fn is_member_in(&self, org_uuid: &OrganizationId, conn: &DbConn) -> bool {
        matches!(self, Self::User(_)) && !self.is_admin_of(org_uuid, conn).await
    }

    /// The access to one secret. Every decision about a secret goes through this.
    pub async fn access_to_secret(&self, secret: &SmSecret, conn: &DbConn) -> SmAccess {
        conn.run(move |conn| or_log(self.access_to_secret_in(secret, conn), "Checking the access to a secret")).await
    }

    fn access_to_secret_in(&self, secret: &SmSecret, conn: &mut DbConnInner) -> QueryResult<SmAccess> {
        let access = self.access_to_in(&secret.org_uuid, secret.project_uuid.as_ref(), conn)?;
        if !access.write || !matches!(self, Self::User(_)) || self.is_admin_in(&secret.org_uuid, conn)? {
            return Ok(access);
        }
        Ok(access.for_secret(true, SmSecretLink::is_stored(&secret.uuid, conn)?))
    }

    /// The access to the secrets of a project, or to the secrets without a project for `None`:
    /// - An Owner or Admin has full access to everything in their own organization.
    /// - Any other confirmed member has the highest of their own entry for that project and the entries of their
    ///   groups. Without an entry, or without a project, they have none. For one secret see [`Self::access_to_secret`].
    /// - A machine account has the access its policy for that project grants, within its own organization. Without a
    ///   policy, or without a project, it has none.
    pub async fn access_to(
        &self,
        org_uuid: &OrganizationId,
        project_uuid: Option<&SmProjectId>,
        conn: &DbConn,
    ) -> SmAccess {
        conn.run(move |conn| or_log(self.access_to_in(org_uuid, project_uuid, conn), "Checking the access")).await
    }

    fn access_to_in(
        &self,
        org_uuid: &OrganizationId,
        project_uuid: Option<&SmProjectId>,
        conn: &mut DbConnInner,
    ) -> QueryResult<SmAccess> {
        Ok(match self {
            Self::User(_) if self.is_admin_in(org_uuid, conn)? => SmAccess::FULL,
            Self::User(user_uuid) => {
                let Some(project_uuid) = project_uuid else {
                    return Ok(SmAccess::NONE);
                };
                let levels = member_levels_in(user_uuid, org_uuid, conn)?;
                levels.get(project_uuid).map_or(SmAccess::NONE, |can_write| SmAccess::level(*can_write))
            }
            Self::Machine {
                service_account_uuid,
                org_uuid: own_org,
                ..
            } => {
                let Some(project_uuid) = project_uuid else {
                    return Ok(SmAccess::NONE);
                };
                // The project itself has to be in that organization too, not just the secret
                if own_org != org_uuid || !is_on_in(org_uuid, conn)? || !project_exists(project_uuid, own_org, conn)? {
                    return Ok(SmAccess::NONE);
                }
                let can_write: Option<bool> = sm_access_policies::table
                    .filter(sm_access_policies::service_account_uuid.eq(service_account_uuid))
                    .filter(sm_access_policies::project_uuid.eq(project_uuid))
                    .select(sm_access_policies::can_write)
                    .first(conn)
                    .optional()?;
                can_write.map_or(SmAccess::NONE, SmAccess::level)
            }
        })
    }
}

#[cfg(test)]
impl SmPrincipal {
    /// A machine account with a token of its own, which its writes look for.
    pub async fn test_machine(uuid: &SmServiceAccountId, org_uuid: &OrganizationId, conn: &DbConn) -> Self {
        let text = || "2.token".to_owned();
        let token = SmAccessToken::new(uuid.clone(), text(), text(), text(), None).0;
        assert!(token.insert(SmActor::Unchecked, conn).await.unwrap());
        Self::Machine {
            service_account_uuid: uuid.clone(),
            org_uuid: org_uuid.clone(),
            access_token_uuid: token.uuid,
        }
    }
}

/// Who a write is for. What they may do is checked again inside the transaction of the write, since it can have changed
/// since the request was checked. The decisions are those of [`SmPrincipal`].
#[derive(Clone, Copy)]
pub enum SmActor<'a> {
    Of(&'a SmPrincipal),
    /// For tests of what the writes do
    #[cfg(test)]
    Unchecked,
}

impl<'a> SmActor<'a> {
    fn is_session_valid(self, conn: &mut DbConnInner) -> QueryResult<bool> {
        match self {
            Self::Of(principal) => principal.is_session_valid_in(conn),
            #[cfg(test)]
            Self::Unchecked => Ok(true),
        }
    }

    /// Loaded once for all the secrets of one organization which a bulk request is about, within its transaction.
    fn rights_in(self, org_uuid: &OrganizationId, conn: &mut DbConnInner) -> QueryResult<SmRights<'a>> {
        Ok(match self {
            Self::Of(principal @ SmPrincipal::User(user_uuid)) => {
                if principal.is_admin_in(org_uuid, conn)? {
                    SmRights::Everything
                } else {
                    SmRights::Member(member_levels_in(user_uuid, org_uuid, conn)?)
                }
            }
            Self::Of(
                principal @ SmPrincipal::Machine {
                    ..
                },
            ) => SmRights::Machine(principal),
            #[cfg(test)]
            Self::Unchecked => SmRights::Everything,
        })
    }

    fn is_admin(self, org_uuid: &OrganizationId, conn: &mut DbConnInner) -> QueryResult<bool> {
        match self {
            Self::Of(principal) => principal.is_admin_in(org_uuid, conn),
            #[cfg(test)]
            Self::Unchecked => Ok(true),
        }
    }

    fn access_to(
        self,
        org_uuid: &OrganizationId,
        project_uuid: Option<&SmProjectId>,
        conn: &mut DbConnInner,
    ) -> QueryResult<SmAccess> {
        match self {
            Self::Of(principal) => principal.access_to_in(org_uuid, project_uuid, conn),
            #[cfg(test)]
            Self::Unchecked => Ok(SmAccess::FULL),
        }
    }
}

/// What the actor of a bulk request may do in one organization, see [`SmActor::rights_in`].
#[allow(variant_size_differences, reason = "one per bulk request and organization")]
enum SmRights<'a> {
    Everything,
    /// The levels of a member, see [`member_levels`]
    Member(HashMap<SmProjectId, bool>),
    Machine(&'a SmPrincipal),
}

impl SmRights<'_> {
    /// An Owner or Admin.
    fn is_admin(&self) -> bool {
        matches!(self, Self::Everything)
    }

    /// The decision of [`SmPrincipal::access_to`].
    fn access_to(
        &self,
        org_uuid: &OrganizationId,
        project_uuid: Option<&SmProjectId>,
        conn: &mut DbConnInner,
    ) -> QueryResult<SmAccess> {
        Ok(match self {
            Self::Everything => SmAccess::FULL,
            Self::Member(levels) => project_uuid
                .and_then(|project| levels.get(project))
                .map_or(SmAccess::NONE, |can_write| SmAccess::level(*can_write)),
            Self::Machine(principal) => principal.access_to_in(org_uuid, project_uuid, conn)?,
        })
    }

    /// The decision of [`SmPrincipal::access_to_secret`].
    fn access_to_secret(&self, secret: &SmSecret, conn: &mut DbConnInner) -> QueryResult<SmAccess> {
        let access = self.access_to(&secret.org_uuid, secret.project_uuid.as_ref(), conn)?;
        if !access.write || !matches!(self, Self::Member(_)) {
            return Ok(access);
        }
        Ok(access.for_secret(true, SmSecretLink::is_stored(&secret.uuid, conn)?))
    }

    fn may_write(&self, secret: &SmSecret, conn: &mut DbConnInner) -> QueryResult<bool> {
        Ok(self.access_to_secret(secret, conn)?.write)
    }

    /// Whether anything at all may be restored: by an Admin, or a member who can write a project.
    fn can_restore(&self) -> bool {
        match self {
            Self::Everything => true,
            Self::Member(levels) => levels.values().any(|can_write| *can_write),
            Self::Machine(_) => false,
        }
    }
}

/// The check box "This user can access Secrets Manager" of a member who is no Owner or Admin (those always have it).
/// Without it their entries count for nothing, see [`member_levels_in`], which every decision about a member goes
/// through. It refers to no table of the official project, and nothing of the password manager depends on it.
pub struct SmMemberAccess;

impl SmMemberAccess {
    /// The check box of a member as the member list shows it, whatever their status: set for Owners and Admins, and
    /// for nobody while the organization is off. On an error it is not set, the member list never fails because of it.
    pub async fn is_checked(member: &Membership, conn: &DbConn) -> bool {
        conn.run(move |conn| {
            let checked = is_on_in(&member.org_uuid, conn).and_then(|is_on| {
                if !is_on || member.atype >= MembershipType::Admin {
                    return Ok(is_on);
                }
                Self::stored(&member.uuid, &member.org_uuid, conn).map(|stored| stored == Some(true))
            });
            or_log(checked, "Loading whether a member is allowed")
        })
        .await
    }

    /// The memberships of the organization whose check box is set, Owners and Admins among them. Only for display.
    pub async fn checked_in(org_uuid: &OrganizationId, conn: &DbConn) -> HashSet<MembershipId> {
        conn.run(move |conn| {
            let members: QueryResult<Vec<(MembershipId, i32)>> = users_organizations::table
                .filter(users_organizations::org_uuid.eq(org_uuid))
                .select((users_organizations::uuid, users_organizations::atype))
                .load(conn);
            let allowed: QueryResult<Vec<MembershipId>> = sm_member_access::table
                .filter(sm_member_access::org_uuid.eq(org_uuid))
                .filter(sm_member_access::allowed.eq(true))
                .select(sm_member_access::membership_uuid)
                .load(conn);
            let checked = members.and_then(|members| {
                let allowed: HashSet<MembershipId> = allowed?.into_iter().collect();
                Ok(members
                    .into_iter()
                    .filter(|(uuid, atype)| *atype >= MembershipType::Admin || allowed.contains(uuid))
                    .map(|(uuid, _)| uuid)
                    .collect())
            });
            or_log(checked, "Loading who is allowed")
        })
        .await
    }

    /// What is stored for a membership, `None` without a row. Within a transaction.
    fn stored(
        member_uuid: &MembershipId,
        org_uuid: &OrganizationId,
        conn: &mut DbConnInner,
    ) -> QueryResult<Option<bool>> {
        sm_member_access::table
            .filter(sm_member_access::membership_uuid.eq(member_uuid))
            .filter(sm_member_access::org_uuid.eq(org_uuid))
            .select(sm_member_access::allowed)
            .first(conn)
            .optional()
    }

    /// Sets or clears the check box, with its event: both are saved, or neither. Returns the person if it changed.
    /// Nothing happens for an Owner or Admin, for a membership which is gone, and while the organization is off, so
    /// that what is stored stays. Who may do this is up to the routes of the members.
    pub async fn set(
        member_uuid: &MembershipId,
        org_uuid: &OrganizationId,
        allowed: bool,
        event: Option<Event>,
        conn: &DbConn,
    ) -> ApiResult<Option<UserId>> {
        let mut is_event_failed = false;
        let failed = &mut is_event_failed;
        let changed = conn
            .run(move |conn| {
                sm_write(conn, &[org_uuid], |conn, _| {
                    *failed = false;
                    if !is_on_in(org_uuid, conn)? {
                        return Ok(None);
                    }
                    // Before anything of ours is read or changed
                    sm_lock_member(conn, member_uuid)?;
                    let member: Option<(UserId, i32)> = users_organizations::table
                        .filter(users_organizations::uuid.eq(member_uuid))
                        .filter(users_organizations::org_uuid.eq(org_uuid))
                        .select((users_organizations::user_uuid, users_organizations::atype))
                        .first(conn)
                        .optional()?;
                    let Some((user_uuid, atype)) = member else {
                        return Ok(None);
                    };
                    if atype >= MembershipType::Admin
                        || Self::stored(member_uuid, org_uuid, conn)?.unwrap_or(false) == allowed
                    {
                        return Ok(None);
                    }
                    diesel::delete(sm_member_access::table.filter(sm_member_access::membership_uuid.eq(member_uuid)))
                        .execute(conn)?;
                    diesel::insert_into(sm_member_access::table)
                        .values((
                            sm_member_access::membership_uuid.eq(member_uuid),
                            sm_member_access::org_uuid.eq(org_uuid),
                            sm_member_access::allowed.eq(allowed),
                        ))
                        .execute(conn)?;
                    if let Some(event) = &event
                        && let Err(e) = diesel::insert_into(event::table).values(event).execute(conn)
                    {
                        *failed = true;
                        return Err(e);
                    }
                    Ok(Some(user_uuid))
                })
            })
            .await;
        match changed {
            Err(SmTxError::Db(e)) if is_event_failed => {
                let log = format!("The event of a change of access can't be saved, so nothing is changed: {e:#?}");
                err_code!("The event log can't be written right now. Try again.", log, 503)
            }
            changed => sm_result(changed, None, "Error saving whether a member is allowed"),
        }
    }
}

/// The projects a person has a level for as a confirmed member of the organization, and whether they may write there:
/// the highest of their own entry and those of their groups. None unless the member is allowed (see [`SmMemberAccess`]). Entries only count while membership, group and project
/// exist and are all of that organization, so that a row which was left behind gives nothing.
///
/// This is on the way of the sync of the password manager, so on an error it is none.
pub(super) async fn member_levels(
    user_uuid: &UserId,
    org_uuid: &OrganizationId,
    conn: &DbConn,
) -> HashMap<SmProjectId, bool> {
    conn.run(move |conn| or_log(member_levels_in(user_uuid, org_uuid, conn), "Loading the access of a member")).await
}

fn member_levels_in(
    user_uuid: &UserId,
    org_uuid: &OrganizationId,
    conn: &mut DbConnInner,
) -> QueryResult<HashMap<SmProjectId, bool>> {
    #[cfg(test)]
    test_flag::LEVELS_LOADED.set(test_flag::LEVELS_LOADED.get() + 1);
    if !is_on_in(org_uuid, conn)? {
        return Ok(HashMap::new());
    }
    // Without the check box no entry counts, also none of a group
    let allowed: bool = select(exists(
        users_organizations::table
            .inner_join(sm_member_access::table.on(sm_member_access::membership_uuid.eq(users_organizations::uuid)))
            .filter(users_organizations::user_uuid.eq(user_uuid))
            .filter(users_organizations::org_uuid.eq(org_uuid))
            .filter(sm_member_access::org_uuid.eq(org_uuid))
            .filter(sm_member_access::allowed.eq(true))
            .select(users_organizations::uuid),
    ))
    .get_result(conn)?;
    if !allowed {
        return Ok(HashMap::new());
    }
    let confirmed = MembershipStatus::Confirmed as i32;
    let mut entries: Vec<(SmProjectId, bool)> = sm_user_access_policies::table
        .inner_join(users_organizations::table.on(users_organizations::uuid.eq(sm_user_access_policies::member_uuid)))
        .inner_join(
            sm_projects::table.on(sm_projects::uuid
                .eq(sm_user_access_policies::project_uuid)
                .and(sm_projects::org_uuid.eq(users_organizations::org_uuid))),
        )
        .filter(users_organizations::user_uuid.eq(user_uuid))
        .filter(users_organizations::org_uuid.eq(org_uuid))
        .filter(users_organizations::status.eq(confirmed))
        .select((sm_user_access_policies::project_uuid, sm_user_access_policies::can_write))
        .load(conn)?;
    if sm_groups_enabled() {
        let of_groups: Vec<(SmProjectId, bool)> = sm_group_access_policies::table
            .inner_join(groups::table.on(groups::uuid.eq(sm_group_access_policies::group_uuid)))
            .inner_join(groups_users::table.on(groups_users::groups_uuid.eq(groups::uuid)))
            .inner_join(
                users_organizations::table.on(users_organizations::uuid
                    .eq(groups_users::users_organizations_uuid)
                    .and(users_organizations::org_uuid.eq(groups::organizations_uuid))),
            )
            .inner_join(
                sm_projects::table.on(sm_projects::uuid
                    .eq(sm_group_access_policies::project_uuid)
                    .and(sm_projects::org_uuid.eq(groups::organizations_uuid))),
            )
            .filter(users_organizations::user_uuid.eq(user_uuid))
            .filter(users_organizations::org_uuid.eq(org_uuid))
            .filter(users_organizations::status.eq(confirmed))
            .select((sm_group_access_policies::project_uuid, sm_group_access_policies::can_write))
            .load(conn)?;
        entries.extend(of_groups);
    }

    let mut levels = HashMap::new();
    for (project_uuid, can_write) in entries {
        *levels.entry(project_uuid).or_insert(false) |= can_write;
    }
    Ok(levels)
}

/// Who an entry of a project is for.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum SmSubject {
    Member(MembershipId),
    Group(GroupId),
}

impl SmSubject {
    /// The name of a group, or the email of the user of a membership, whatever its status, as the member list of the
    /// organization gives it. `None` if it isn't in the organization, or is a group while groups are off. Within a
    /// transaction.
    fn current_name(
        &self,
        org_uuid: &OrganizationId,
        with_groups: bool,
        conn: &mut DbConnInner,
    ) -> QueryResult<Option<String>> {
        match self {
            Self::Member(uuid) => users_organizations::table
                .inner_join(users::table.on(users::uuid.eq(users_organizations::user_uuid)))
                .filter(users_organizations::uuid.eq(uuid))
                .filter(users_organizations::org_uuid.eq(org_uuid))
                .select((users_organizations::uuid, users::email))
                .first::<(MembershipId, String)>(conn)
                .optional()
                // The database may ignore case
                .map(|found| found.filter(|(found, _)| found == uuid).map(|(_, email)| email)),
            Self::Group(uuid) if with_groups => groups::table
                .filter(groups::uuid.eq(uuid))
                .filter(groups::organizations_uuid.eq(org_uuid))
                .select((groups::uuid, groups::name))
                .first::<(GroupId, String)>(conn)
                .optional()
                .map(|found| found.filter(|(found, _)| found == uuid).map(|(_, name)| name)),
            Self::Group(_) => Ok(None),
        }
    }

    /// Emails without regard to case, group names exactly.
    fn is_name(&self, current: &str, expected: &str) -> bool {
        match self {
            Self::Member(_) => current.to_lowercase() == expected.to_lowercase(),
            Self::Group(_) => current == expected,
        }
    }

    /// The people whose access an entry for this is about. Within a transaction.
    fn user_ids_in(&self, org_uuid: &OrganizationId, conn: &mut DbConnInner) -> QueryResult<Vec<UserId>> {
        let members = users_organizations::table.filter(users_organizations::org_uuid.eq(org_uuid));
        match self {
            Self::Member(uuid) => {
                members.filter(users_organizations::uuid.eq(uuid)).select(users_organizations::user_uuid).load(conn)
            }
            Self::Group(uuid) => members
                .filter(
                    users_organizations::uuid.eq_any(
                        groups_users::table
                            .filter(groups_users::groups_uuid.eq(uuid))
                            .select(groups_users::users_organizations_uuid),
                    ),
                )
                .select(users_organizations::user_uuid)
                .load(conn),
        }
    }
}

/// The entries of members and groups for one project, with whether they may write.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SmProjectAccess {
    pub entries: HashMap<SmSubject, bool>,
}

impl SmProjectAccess {
    /// Stands for exactly these entries, in whatever order. Like [`SmGrantedAccess::version`], it isn't stored.
    pub fn version(&self) -> String {
        let mut lines: Vec<String> = self
            .entries
            .iter()
            .map(|(subject, can_write)| match subject {
                SmSubject::Member(uuid) => format!("user {uuid} {}\n", u8::from(*can_write)),
                SmSubject::Group(uuid) => format!("group {uuid} {}\n", u8::from(*can_write)),
            })
            .collect();
        lines.sort_unstable();
        crypto::sha256_hex(lines.concat().as_bytes())
    }

    /// Those which were added, removed or changed from `self` to `new`.
    pub fn changed(&self, new: &Self) -> HashSet<SmSubject> {
        self.entries
            .keys()
            .chain(new.entries.keys())
            .filter(|subject| self.entries.get(subject) != new.entries.get(subject))
            .cloned()
            .collect()
    }

    /// Entries of groups are left out while groups are off.
    pub async fn find(project: &SmProject, conn: &DbConn) -> Self {
        let with_groups = sm_groups_enabled();
        conn.run(move |conn| {
            sm_read(conn, |conn| {
                // SQLite reads the entries also while it is off, the caller asks before
                if !sm_is_sqlite(conn) && !is_on_in(&project.org_uuid, conn)? {
                    return Ok(Self::default());
                }
                Self::load(project, with_groups, conn)
            })
            .expect("Error loading the entries of a project")
        })
        .await
    }

    fn load(project: &SmProject, with_groups: bool, conn: &mut DbConnInner) -> Result<Self, DieselError> {
        let members: Vec<(MembershipId, bool)> = sm_user_access_policies::table
            .inner_join(
                users_organizations::table.on(users_organizations::uuid.eq(sm_user_access_policies::member_uuid)),
            )
            .filter(sm_user_access_policies::project_uuid.eq(&project.uuid))
            .filter(users_organizations::org_uuid.eq(&project.org_uuid))
            .select((sm_user_access_policies::member_uuid, sm_user_access_policies::can_write))
            .load(conn)?;
        let mut entries: HashMap<SmSubject, bool> =
            members.into_iter().map(|(uuid, can_write)| (SmSubject::Member(uuid), can_write)).collect();
        if with_groups {
            let of_groups: Vec<(GroupId, bool)> = sm_group_access_policies::table
                .inner_join(groups::table.on(groups::uuid.eq(sm_group_access_policies::group_uuid)))
                .filter(sm_group_access_policies::project_uuid.eq(&project.uuid))
                .filter(groups::organizations_uuid.eq(&project.org_uuid))
                .select((sm_group_access_policies::group_uuid, sm_group_access_policies::can_write))
                .load(conn)?;
            entries.extend(of_groups.into_iter().map(|(uuid, can_write)| (SmSubject::Group(uuid), can_write)));
        }
        Ok(Self {
            entries,
        })
    }

    /// Replaces all entries of the project, unless they aren't the `last_known_version` anymore. While groups are off,
    /// those of groups stay as they are. [`SmUpdate::Gone`] if the actor isn't an Admin anymore, the project was
    /// deleted, or a member or group isn't of its organization.
    ///
    /// `expected_names` are the names the client showed for some of the entries: of a group its name, of a member the
    /// email. If one isn't the current one, it is a [`SmUpdate::Conflict`] too.
    ///
    /// `event_of` makes the event of one changed entry. It is saved together with the entries, or neither is.
    ///
    /// `expected_names` are of the entries, and of those which the client says it takes away. The latter change
    /// nothing about what is written, but each of them has to exist with that name.
    ///
    /// Returns the entries from before and the people whose entry changed, or why nothing was changed.
    pub async fn replace(
        &self,
        actor: SmActor<'_>,
        project: &SmProject,
        last_known_version: Option<String>,
        expected_names: HashMap<SmSubject, String>,
        event_of: impl Fn(&SmSubject) -> Option<Event> + Send,
        conn: &DbConn,
    ) -> ApiResult<Result<(Self, HashSet<UserId>), SmUpdate>> {
        let with_groups = sm_groups_enabled();
        // Locked in this order
        let mut members = Vec::new();
        let mut groups_of_entries = Vec::new();
        for subject in self.entries.keys() {
            match subject {
                SmSubject::Member(uuid) => members.push(uuid.clone()),
                SmSubject::Group(uuid) if with_groups => groups_of_entries.push(uuid.clone()),
                SmSubject::Group(_) => {}
            }
        }
        members.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        groups_of_entries.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));

        let mut is_event_failed = false;
        let failed = &mut is_event_failed;
        let replaced = conn
            .run(move |conn| {
                sm_write(conn, &[&project.org_uuid], |conn, _| {
                    *failed = false;
                    // Before anything of ours is read or changed
                    for uuid in &members {
                        sm_lock_member(conn, uuid)?;
                    }
                    for uuid in &groups_of_entries {
                        sm_lock_group(conn, uuid)?;
                    }
                    // A write without an effect, whose count says whether the project is still there
                    let claimed = diesel::update(
                        sm_projects::table
                            .filter(sm_projects::uuid.eq(&project.uuid))
                            .filter(sm_projects::org_uuid.eq(&project.org_uuid)),
                    )
                    .set(sm_projects::updated_at.eq(sm_projects::updated_at))
                    .execute(conn)?;
                    if claimed != 1 || !actor.is_admin(&project.org_uuid, conn)? {
                        return Ok(Err(SmUpdate::Gone));
                    }
                    let stored = Self::load(project, with_groups, conn)?;
                    if last_known_version.as_ref().is_some_and(|known| *known != stored.version()) {
                        return Ok(Err(SmUpdate::Conflict));
                    }
                    for subject in self.entries.keys() {
                        let Some(name) = subject.current_name(&project.org_uuid, with_groups, conn)? else {
                            return Ok(Err(SmUpdate::Gone));
                        };
                        if expected_names.get(subject).is_some_and(|expected| !subject.is_name(&name, expected)) {
                            return Ok(Err(SmUpdate::Conflict));
                        }
                    }
                    // Those which are taken away. A stored entry isn't needed, somebody else can have removed it.
                    for (subject, expected) in &expected_names {
                        if self.entries.contains_key(subject) {
                            continue;
                        }
                        let name = subject.current_name(&project.org_uuid, with_groups, conn)?;
                        if !name.is_some_and(|name| subject.is_name(&name, expected)) {
                            return Ok(Err(SmUpdate::Conflict));
                        }
                    }

                    diesel::delete(
                        sm_user_access_policies::table.filter(sm_user_access_policies::project_uuid.eq(&project.uuid)),
                    )
                    .execute(conn)?;
                    if with_groups {
                        diesel::delete(
                            sm_group_access_policies::table
                                .filter(sm_group_access_policies::project_uuid.eq(&project.uuid)),
                        )
                        .execute(conn)?;
                    }
                    for (subject, can_write) in &self.entries {
                        match subject {
                            SmSubject::Member(uuid) => diesel::insert_into(sm_user_access_policies::table)
                                .values((
                                    sm_user_access_policies::member_uuid.eq(uuid),
                                    sm_user_access_policies::project_uuid.eq(&project.uuid),
                                    sm_user_access_policies::can_write.eq(*can_write),
                                ))
                                .execute(conn)?,
                            SmSubject::Group(uuid) => diesel::insert_into(sm_group_access_policies::table)
                                .values((
                                    sm_group_access_policies::group_uuid.eq(uuid),
                                    sm_group_access_policies::project_uuid.eq(&project.uuid),
                                    sm_group_access_policies::can_write.eq(*can_write),
                                ))
                                .execute(conn)?,
                        };
                    }
                    let changed = stored.changed(self);
                    for event in changed.iter().filter_map(&event_of) {
                        if let Err(e) = diesel::insert_into(event::table).values(&event).execute(conn) {
                            *failed = true;
                            return Err(e);
                        }
                    }
                    let mut people = HashSet::new();
                    for subject in &changed {
                        people.extend(subject.user_ids_in(&project.org_uuid, conn)?);
                    }
                    Ok(Ok((stored, people)))
                })
            })
            .await;
        match replaced {
            Err(SmTxError::Db(e)) if is_event_failed => {
                let log = format!("The event of a change of access can't be saved, so nothing is changed: {e:#?}");
                err_code!("The event log can't be written right now. Try again.", log, 503)
            }
            replaced => sm_result(replaced, Err(SmUpdate::Gone), "Error saving the entries of a project"),
        }
    }
}

/// Removes the rows of ours whose member, group or organization is gone. No foreign key does that, and the official
/// server knows nothing of them.
fn sweep(conn: &mut DbConnInner) {
    let members = || users_organizations::table.select(users_organizations::uuid);
    let removed = |result: QueryResult<usize>, what: &str| match result {
        Ok(0) => {}
        Ok(count) => info!("Secrets Manager: {what}: {count} rows"),
        Err(e) => error!("Secrets Manager: {what} failed: {e}"),
    };
    // Each of these asks a table of the official project, without a lock there
    sm_next_statement_read_committed(conn);
    removed(
        diesel::delete(sm_user_access_policies::table.filter(sm_user_access_policies::member_uuid.ne_all(members())))
            .execute(conn),
        "Removing the entries of members who are gone",
    );
    sm_next_statement_read_committed(conn);
    removed(
        diesel::delete(sm_member_access::table.filter(sm_member_access::membership_uuid.ne_all(members())))
            .execute(conn),
        "Removing the check boxes of members who are gone",
    );
    sm_next_statement_read_committed(conn);
    removed(
        diesel::delete(
            sm_group_access_policies::table
                .filter(sm_group_access_policies::group_uuid.ne_all(groups::table.select(groups::uuid))),
        )
        .execute(conn),
        "Removing the entries of groups which are gone",
    );

    let orgs = || organizations::table.select(organizations::uuid);
    // Each table on its own, so that one which fails doesn't keep the others
    let mut gone = HashSet::new();
    for found in [
        sm_organizations::table
            .select(sm_organizations::org_uuid)
            .filter(sm_organizations::org_uuid.ne_all(orgs()))
            .load::<OrganizationId>(conn),
        sm_projects::table.select(sm_projects::org_uuid).filter(sm_projects::org_uuid.ne_all(orgs())).load(conn),
        sm_secrets::table.select(sm_secrets::org_uuid).filter(sm_secrets::org_uuid.ne_all(orgs())).load(conn),
        sm_service_accounts::table
            .select(sm_service_accounts::org_uuid)
            .filter(sm_service_accounts::org_uuid.ne_all(orgs()))
            .load(conn),
    ] {
        gone.extend(or_log(found, "Looking for organizations which are gone"));
    }
    for org_uuid in gone {
        info!("Secrets Manager: removing the data of the organization {org_uuid}, which is gone");
        delete_organization_data(&org_uuid, conn);
    }

    // A connection to a personal entry goes with its membership, as when our server removes a member
    let personal = ciphers::table.filter(ciphers::organization_uuid.is_null()).select(ciphers::uuid);
    sm_next_statement_read_committed(conn);
    removed(
        diesel::delete(
            sm_secret_links::table
                .filter(sm_secret_links::owner_member_uuid.is_not_null())
                .filter(sm_secret_links::owner_member_uuid.assume_not_null().ne_all(members()))
                .filter(sm_secret_links::cipher_uuid.eq_any(personal)),
        )
        .execute(conn),
        "Removing the connections of members who are gone",
    );
    sm_next_statement_read_committed(conn);
    removed(
        diesel::delete(
            sm_secret_links::table.filter(sm_secret_links::cipher_uuid.ne_all(ciphers::table.select(ciphers::uuid))),
        )
        .execute(conn),
        "Removing the connections to entries which are gone",
    );
    // Of an entry which was shared the connection stays, but without a name of somebody who is gone
    sm_next_statement_read_committed(conn);
    removed(
        diesel::update(
            sm_secret_links::table
                .filter(sm_secret_links::owner_member_uuid.is_not_null())
                .filter(sm_secret_links::owner_member_uuid.assume_not_null().ne_all(members())),
        )
        .set(sm_secret_links::owner_member_uuid.eq(None::<MembershipId>))
        .execute(conn),
        "Forgetting owners who are gone",
    );
    removed(
        diesel::delete(sm_personal_links::table.filter(
            sm_personal_links::secret_uuid.ne_all(sm_secret_links::table.select(sm_secret_links::secret_uuid)),
        ))
        .execute(conn),
        "Removing records without a connection",
    );
    // An entry of the organization has no owner. Its record can still name a membership which is gone. Was the entry
    // shared while that one counted, the person has no membership now and the connection counts like any other. Who left
    // and joined again may have shared it since, so that one stays as it is, as does a record without a membership.
    let shared = || ciphers::table.filter(ciphers::organization_uuid.is_not_null()).select(ciphers::uuid);
    forget_records_of_shared_entries(conn);
    sm_next_statement_read_committed(conn);
    // Such a record stays, as one for a connection which never counts
    removed(
        diesel::update(
            sm_personal_links::table
                .filter(sm_personal_links::cipher_uuid.ne_all(shared()))
                .filter(sm_personal_links::member_uuid.is_not_null())
                .filter(sm_personal_links::member_uuid.assume_not_null().ne_all(members())),
        )
        .set(sm_personal_links::member_uuid.eq(None::<MembershipId>))
        .execute(conn),
        "Marking connections of members who are gone",
    );
}

/// See its place in [`sweep`].
fn forget_records_of_shared_entries(conn: &mut DbConnInner) {
    let members = users_organizations::table.select(users_organizations::uuid);
    let shared = ciphers::table.filter(ciphers::organization_uuid.is_not_null()).select(ciphers::uuid);
    sm_next_statement_read_committed(conn);
    let found: Vec<(SmSecretId, OrganizationId, UserId)> = or_log(
        sm_personal_links::table
            .inner_join(sm_secrets::table.on(sm_secrets::uuid.eq(sm_personal_links::secret_uuid)))
            .filter(sm_personal_links::member_uuid.is_not_null())
            .filter(sm_personal_links::member_uuid.assume_not_null().ne_all(members))
            .filter(sm_personal_links::cipher_uuid.eq_any(shared))
            .select((sm_personal_links::secret_uuid, sm_secrets::org_uuid, sm_personal_links::user_uuid))
            .load(conn),
        "Looking for the records of shared entries",
    );
    for (secret_uuid, org_uuid, user_uuid) in found {
        sm_next_statement_read_committed(conn);
        let is_member: QueryResult<bool> = select(exists(
            users_organizations::table
                .filter(users_organizations::org_uuid.eq(&org_uuid))
                .filter(users_organizations::user_uuid.eq(&user_uuid))
                .select(users_organizations::uuid),
        ))
        .get_result(conn);
        // On an error it stays, the next start tries again
        if or_log(is_member.map(|is_member| Some(!is_member)), "Looking for a member") == Some(true) {
            let forgotten =
                diesel::delete(sm_personal_links::table.filter(sm_personal_links::secret_uuid.eq(&secret_uuid)))
                    .execute(conn);
            or_log(forgotten, "Forgetting the record of a shared entry");
        }
    }
}

/// Switches on every organization which nothing was decided about and which has a project, a secret, also one in the
/// trash, or a machine account. The migration did that for those of its moment, but the released image of this fork can
/// have added more since, and it knows no switch. Within a transaction which has written before.
fn switch_on_what_is_used(conn: &mut DbConnInner) -> QueryResult<()> {
    let undecided: Vec<OrganizationId> = organizations::table
        .select(organizations::uuid)
        .filter(organizations::uuid.ne_all(sm_organizations::table.select(sm_organizations::org_uuid)))
        .filter(
            organizations::uuid
                .eq_any(sm_projects::table.select(sm_projects::org_uuid))
                .or(organizations::uuid.eq_any(sm_secrets::table.select(sm_secrets::org_uuid)))
                .or(organizations::uuid.eq_any(sm_service_accounts::table.select(sm_service_accounts::org_uuid))),
        )
        .load(conn)?;
    for org_uuid in undecided {
        info!("Secrets Manager: on for the organization {org_uuid}, which uses it already");
        SmSwitch::new(org_uuid, true, None).store(conn)?;
    }
    Ok(())
}

/// The migration of the person access changed while it was not released, and a database which ran an earlier form of it
/// is not brought up to date. Finds that at the start, before a request fails with an error of the database. The error is
/// the one of the database. `Ok` also if the database can't be asked at all.
pub async fn sm_check_schema(conn: &DbConn) -> Result<(), String> {
    const COLUMNS: [&str; 6] = [
        "SELECT membership_uuid, org_uuid, allowed FROM sm_member_access",
        "SELECT member_uuid, project_uuid, can_write FROM sm_user_access_policies",
        "SELECT group_uuid, project_uuid, can_write FROM sm_group_access_policies",
        "SELECT owner_member_uuid FROM sm_secret_links",
        "SELECT secret_uuid, cipher_uuid, user_uuid, member_uuid FROM sm_personal_links",
        "SELECT org_uuid, enabled, changed_at, changed_by_member_uuid FROM sm_organizations",
    ];
    conn.run(|conn| {
        for query in COLUMNS {
            if let Err(e) = diesel::sql_query(format!("{query} WHERE 1 = 0")).execute(conn) {
                // Only if the database answers otherwise, so that an outage isn't taken for an old schema
                return match diesel::sql_query("SELECT uuid FROM users WHERE 1 = 0").execute(conn) {
                    Ok(_) => Err(e.to_string()),
                    Err(_) => Ok(()),
                };
            }
        }
        Ok(())
    })
    .await
}

/// At each start of the server, for what happened while another image ran on this database: the official one, or the
/// released one of this fork. Never fatal.
pub async fn sm_repair_at_start(conn: &DbConn) {
    conn.run(move |conn| {
        sweep(conn);
        // After the sweep, which removes what is left of organizations which are gone. Those have no row to lock.
        if let Err(e) = sm_write_even_if_off(conn, &[], switch_on_what_is_used) {
            error!("Secrets Manager: switching on what is used already failed: {e:?}");
        }
        let orgs: Vec<OrganizationId> =
            or_log(sm_organizations::table.select(sm_organizations::org_uuid).load(conn), "Loading the organizations");
        let orgs: Vec<&OrganizationId> = orgs.iter().collect();
        // Also the connections of organizations which are off, they are there again when it is on
        if let Err(e) = sm_write_even_if_off(conn, &orgs, SmSecretLink::repair) {
            error!("Secrets Manager: repairing the connections to personal entries failed: {e:?}");
        }
    })
    .await;
}

/// For a membership which is deleted. Explicit, since not every connection enforces the foreign keys.
pub(super) fn delete_entries_of_member(member_uuid: &MembershipId, conn: &mut DbConnInner) {
    sm_next_statement_read_committed(conn);
    let deleted =
        diesel::delete(sm_user_access_policies::table.filter(sm_user_access_policies::member_uuid.eq(member_uuid)))
            .execute(conn);
    or_log(deleted, "Removing the access of a member");
    sm_next_statement_read_committed(conn);
    let deleted =
        diesel::delete(sm_member_access::table.filter(sm_member_access::membership_uuid.eq(member_uuid))).execute(conn);
    or_log(deleted, "Removing the check box of a member");
}

/// The same for a group.
pub(super) async fn delete_entries_of_group(group_uuid: &GroupId, conn: &DbConn) {
    conn.run(move |conn| {
        sm_next_statement_read_committed(conn);
        let deleted =
            diesel::delete(sm_group_access_policies::table.filter(sm_group_access_policies::group_uuid.eq(group_uuid)))
                .execute(conn);
        or_log(deleted, "Removing the access of a group");
    })
    .await;
}

impl SmProject {
    pub fn new(org_uuid: OrganizationId, name: String) -> Self {
        let now = Utc::now().naive_utc();
        Self {
            uuid: SmProjectId(get_uuid()),
            org_uuid,
            name,
            created_at: now,
            updated_at: now,
        }
    }

    pub fn to_json(&self, access: SmAccess) -> Value {
        json!({
            "id": self.uuid,
            "organizationId": self.org_uuid,
            "name": self.name,
            "creationDate": format_date(&self.created_at),
            "revisionDate": format_date(&self.updated_at),
            "read": access.read,
            "write": access.write,
            "object": "project",
        })
    }

    /// Returns `false` and saves nothing if the actor isn't an Admin of its organization anymore.
    pub async fn insert(&self, actor: SmActor<'_>, conn: &DbConn) -> ApiResult<bool> {
        conn.run(move |conn| {
            let saved = sm_write(conn, &[&self.org_uuid], |conn, _| {
                if !actor.is_admin(&self.org_uuid, conn)? {
                    return Ok(false);
                }
                diesel::insert_into(sm_projects::table).values(self).execute(conn)?;
                Ok(true)
            });
            sm_result(saved, false, "Error saving project")
        })
        .await
    }

    pub async fn find_by_uuid(uuid: &SmProjectId, conn: &DbConn) -> Option<Self> {
        conn.run(move |conn| {
            let found: Option<Self> = sm_projects::table.filter(sm_projects::uuid.eq(uuid)).first(conn).ok();
            found.filter(|project| project.uuid == *uuid)
        })
        .await
    }

    pub async fn find_by_uuid_and_org(uuid: &SmProjectId, org_uuid: &OrganizationId, conn: &DbConn) -> Option<Self> {
        conn.run(move |conn| {
            let found: Option<Self> = sm_projects::table
                .filter(sm_projects::uuid.eq(uuid))
                .filter(sm_projects::org_uuid.eq(org_uuid))
                .first(conn)
                .ok();
            found.filter(|project| project.uuid == *uuid && project.org_uuid == *org_uuid)
        })
        .await
    }

    pub async fn find_by_org(org_uuid: &OrganizationId, conn: &DbConn) -> Vec<Self> {
        conn.run(move |conn| {
            sm_projects::table
                .filter(sm_projects::org_uuid.eq(org_uuid))
                .order(sm_projects::created_at.asc())
                .load(conn)
                .expect("Error loading projects")
        })
        .await
    }

    /// Returns `false` if it was deleted in the meantime, or the actor isn't an Admin anymore.
    pub async fn rename(&mut self, actor: SmActor<'_>, name: String, conn: &DbConn) -> ApiResult<bool> {
        self.name = name;
        self.updated_at = Utc::now().naive_utc();
        let project = &*self;
        conn.run(move |conn| {
            let renamed = sm_write(conn, &[&project.org_uuid], |conn, _| {
                if !actor.is_admin(&project.org_uuid, conn)? {
                    return Ok(false);
                }
                diesel::update(sm_projects::table.filter(sm_projects::uuid.eq(&project.uuid)))
                    .set((sm_projects::name.eq(&project.name), sm_projects::updated_at.eq(project.updated_at)))
                    .execute(conn)
                    .map(|count| count == 1)
            });
            sm_result(renamed, false, "Error renaming project")
        })
        .await
    }

    /// Deletes all of them or, on an error, none. Their secrets stay, without a project, so only Owners and Admins can
    /// reach them from then on. Returns the ones which still existed, and the people who lost an entry for one of them.
    /// Leaves out those of organizations the actor isn't an Admin of anymore.
    pub async fn delete(
        actor: SmActor<'_>,
        projects: &[Self],
        conn: &DbConn,
    ) -> ApiResult<(HashSet<SmProjectId>, HashSet<UserId>)> {
        conn.run(move |conn| {
            let orgs: Vec<&OrganizationId> = projects.iter().map(|project| &project.org_uuid).collect();
            let result = sm_write(conn, &orgs, |conn, on| {
                let mut deleted = HashSet::new();
                let mut people = HashSet::new();
                for project in projects {
                    if !on.contains(&project.org_uuid) || !actor.is_admin(&project.org_uuid, conn)? {
                        continue;
                    }
                    let uuid = &project.uuid;
                    diesel::delete(sm_access_policies::table.filter(sm_access_policies::project_uuid.eq(uuid)))
                        .execute(conn)?;
                    people.extend(Self::people_with_entries(project, conn)?);
                    diesel::delete(
                        sm_user_access_policies::table.filter(sm_user_access_policies::project_uuid.eq(uuid)),
                    )
                    .execute(conn)?;
                    diesel::delete(
                        sm_group_access_policies::table.filter(sm_group_access_policies::project_uuid.eq(uuid)),
                    )
                    .execute(conn)?;
                    let secrets: Vec<SmSecretId> = sm_secrets::table
                        .filter(sm_secrets::project_uuid.eq(uuid))
                        .select(sm_secrets::uuid)
                        .load(conn)?;
                    for secret in &secrets {
                        diesel::update(sm_secrets::table.filter(sm_secrets::uuid.eq(secret)))
                            .set(sm_secrets::project_uuid.eq(None::<SmProjectId>))
                            .execute(conn)?;
                        SmSecret::raise_revision(secret, conn)?;
                    }
                    if diesel::delete(sm_projects::table.filter(sm_projects::uuid.eq(uuid))).execute(conn)? > 0 {
                        deleted.insert(uuid.clone());
                    }
                }
                Ok((deleted, people))
            });
            sm_result(result, Default::default(), "Error deleting projects")
        })
        .await
    }

    /// Those with an entry of their own or of one of their groups. Only of the organization of the project: a row which
    /// points elsewhere gives nothing, so nobody there loses anything.
    fn people_with_entries(project: &Self, conn: &mut DbConnInner) -> Result<Vec<UserId>, DieselError> {
        let members = sm_user_access_policies::table
            .filter(sm_user_access_policies::project_uuid.eq(&project.uuid))
            .select(sm_user_access_policies::member_uuid);
        let policies = sm_group_access_policies::table
            .filter(sm_group_access_policies::project_uuid.eq(&project.uuid))
            .select(sm_group_access_policies::group_uuid);
        let own_groups = groups::table
            .filter(groups::uuid.eq_any(policies))
            .filter(groups::organizations_uuid.eq(&project.org_uuid))
            .select(groups::uuid);
        let in_groups = groups_users::table
            .filter(groups_users::groups_uuid.eq_any(own_groups))
            .select(groups_users::users_organizations_uuid);
        users_organizations::table
            .filter(users_organizations::org_uuid.eq(&project.org_uuid))
            .filter(users_organizations::uuid.eq_any(members).or(users_organizations::uuid.eq_any(in_groups)))
            .select(users_organizations::user_uuid)
            .load(conn)
    }
}

/// NULL safe, so that no project only matches no project.
macro_rules! is_in_project {
    ($project:expr) => {
        sm_secrets::project_uuid
            .is_null()
            .and($project.is_none().into_sql::<Bool>())
            .or(sm_secrets::project_uuid.eq($project))
    };
}

impl SmSecretInfo {
    pub fn to_json(&self, project: Option<&SmProject>, access: SmAccess) -> Value {
        let projects: Vec<Value> = project.iter().map(|p| json!({"id": p.uuid, "name": p.name})).collect();
        json!({
            "id": self.uuid,
            "organizationId": self.org_uuid,
            "key": self.key,
            "creationDate": format_date(&self.created_at),
            "revisionDate": format_date(&self.updated_at),
            "expiryDate": self.expiry_date,
            "projects": projects,
            "read": access.read,
            "write": access.write,
        })
    }

    /// Not in the trash.
    fn find_by_org_in(
        org_uuid: &OrganizationId,
        only_project: Option<&SmProjectId>,
        conn: &mut DbConnInner,
    ) -> QueryResult<Vec<Self>> {
        let secrets = sm_secrets::table
            .filter(sm_secrets::org_uuid.eq(org_uuid))
            .filter(sm_secrets::deleted_at.is_null())
            .order(sm_secrets::created_at.asc())
            .select(Self::as_select());
        match only_project {
            Some(project_uuid) => secrets.filter(sm_secrets::project_uuid.eq(project_uuid)).load(conn),
            None => secrets.load(conn),
        }
    }

    fn find_trashed_by_org_in(org_uuid: &OrganizationId, conn: &mut DbConnInner) -> QueryResult<Vec<Self>> {
        sm_secrets::table
            .filter(sm_secrets::org_uuid.eq(org_uuid))
            .filter(sm_secrets::deleted_at.is_not_null())
            .order(sm_secrets::deleted_at.asc())
            .select(Self::as_select())
            .load(conn)
    }

    #[cfg(test)]
    pub async fn find_by_org(
        org_uuid: &OrganizationId,
        only_project: Option<&SmProjectId>,
        conn: &DbConn,
    ) -> Vec<Self> {
        conn.run(move |conn| Self::find_by_org_in(org_uuid, only_project, conn).unwrap()).await
    }

    #[cfg(test)]
    pub async fn find_trashed_by_org(org_uuid: &OrganizationId, conn: &DbConn) -> Vec<Self> {
        conn.run(move |conn| Self::find_trashed_by_org_in(org_uuid, conn).unwrap()).await
    }
}

/// The secrets of an organization which somebody gets listed, with all that is said about them, as it was at one moment.
#[derive(Default)]
pub struct SmListing {
    pub secrets: Vec<(SmSecretInfo, SmAccess)>,
    pub projects: Vec<SmProject>,
    pub connections: HashMap<SmSecretId, SmConnection>,
    /// Only for a member: the secrets which have a connection
    pub member_connected: Option<HashSet<SmSecretId>>,
}

/// Which secrets to list.
#[derive(Clone, Copy)]
pub enum SmListed<'a> {
    All,
    InProject(&'a SmProjectId),
    /// For a member only those they can restore: of projects they can write, and not connected
    Trash,
}

impl SmListing {
    pub async fn load(
        principal: &SmPrincipal,
        org_uuid: &OrganizationId,
        listed: SmListed<'_>,
        conn: &DbConn,
    ) -> ApiResult<Self> {
        conn.run(move |conn| {
            sm_read(conn, |conn| Self::load_in(principal, org_uuid, listed, conn)).map_res("Error loading secrets")
        })
        .await
    }

    fn load_in(
        principal: &SmPrincipal,
        org_uuid: &OrganizationId,
        listed: SmListed<'_>,
        conn: &mut DbConnInner,
    ) -> QueryResult<Self> {
        let rights = SmActor::Of(principal).rights_in(org_uuid, conn)?;
        let belongs = match &rights {
            SmRights::Everything => true,
            SmRights::Member(levels) => !levels.is_empty(),
            SmRights::Machine(_) => principal.belongs_to_in(org_uuid, conn)?,
        };
        if !belongs {
            return Ok(Self::default());
        }
        let is_member = matches!(principal, SmPrincipal::User(_)) && !rights.is_admin();
        let mut member_connected = is_member.then(|| SmSecretLink::secrets_in_org(org_uuid, conn)).transpose()?;
        let all = match listed {
            SmListed::All => SmSecretInfo::find_by_org_in(org_uuid, None, conn)?,
            SmListed::InProject(project) => SmSecretInfo::find_by_org_in(org_uuid, Some(project), conn)?,
            SmListed::Trash => SmSecretInfo::find_trashed_by_org_in(org_uuid, conn)?,
        };
        let mut access_by_project: HashMap<Option<SmProjectId>, SmAccess> = HashMap::new();
        let mut secrets = Vec::new();
        for secret in all {
            let access = if let Some(access) = access_by_project.get(&secret.project_uuid) {
                *access
            } else {
                let access = rights.access_to(org_uuid, secret.project_uuid.as_ref(), conn)?;
                access_by_project.insert(secret.project_uuid.clone(), access);
                access
            };
            let is_listed = match (listed, &member_connected) {
                (SmListed::Trash, Some(connected)) => access.for_secret(true, connected.contains(&secret.uuid)).write,
                _ => access.read,
            };
            if is_listed {
                secrets.push((secret, access));
            }
        }
        let connections = match listed {
            SmListed::All => SmConnection::find_by_org_in(org_uuid, None, conn)?,
            SmListed::InProject(project) => SmConnection::find_by_org_in(org_uuid, Some(project), conn)?,
            // They only matter again after a restore
            SmListed::Trash => {
                // None of the listed ones of a member is connected
                if let Some(connected) = &mut member_connected {
                    connected.clear();
                }
                HashMap::new()
            }
        };
        let projects = sm_projects::table
            .filter(sm_projects::org_uuid.eq(org_uuid))
            .order(sm_projects::created_at.asc())
            .load(conn)?;
        Ok(Self {
            secrets,
            projects,
            connections,
            member_connected,
        })
    }
}

/// What the answers about one secret say besides the secret, as it was at one moment.
pub struct SmSecretView {
    pub connection: Option<SmConnection>,
    /// Only for a member: whether the secret has a connection at all
    pub member_connected: Option<bool>,
    pub project: Option<SmProject>,
}

impl SmSecretView {
    /// For the answer of a write by `actor`, within its transaction. `None` for the actor of tests.
    fn of_actor(actor: SmActor<'_>, secret: &SmSecret, conn: &mut DbConnInner) -> QueryResult<Option<Self>> {
        match actor {
            SmActor::Of(principal) => Self::load_in(principal, secret, conn).map(Some),
            #[cfg(test)]
            SmActor::Unchecked => Ok(None),
        }
    }

    fn load_in(principal: &SmPrincipal, secret: &SmSecret, conn: &mut DbConnInner) -> QueryResult<Self> {
        let is_member = matches!(principal, SmPrincipal::User(_)) && !principal.is_admin_in(&secret.org_uuid, conn)?;
        let project = match &secret.project_uuid {
            Some(id) => sm_projects::table
                .filter(sm_projects::uuid.eq(id))
                .filter(sm_projects::org_uuid.eq(&secret.org_uuid))
                .first(conn)
                .optional()?,
            None => None,
        };
        Ok(Self {
            connection: SmConnection::find(&secret.uuid, conn)?,
            member_connected: is_member.then(|| SmSecretLink::is_stored(&secret.uuid, conn)).transpose()?,
            project,
        })
    }
}

/// A secret to hand out: the access is decided on the same state of the database which is returned, so that it can't
/// give out what was written after the access was gone, for example in another project.
pub struct SmSecretRead {
    pub secret: SmSecret,
    pub access: SmAccess,
    pub view: SmSecretView,
    pub is_admin: bool,
    /// Only if asked for, the newest first
    pub versions: Vec<SmSecretVersion>,
}

impl SmSecretRead {
    /// [`Self::load_all`] for one secret.
    pub async fn load(
        principal: &SmPrincipal,
        uuid: &SmSecretId,
        with_versions: bool,
        event_of: impl Fn(&SmSecret) -> Option<Event> + Send,
        conn: &DbConn,
    ) -> ApiResult<Option<Self>> {
        let read = Self::load_all(principal, &[uuid], with_versions, event_of, conn).await?;
        Ok(read.and_then(|mut read| read.pop()))
    }

    /// Several secrets, in the order asked for. `None` if even one of them isn't there or may not be read, which nobody
    /// can while its organization is off. Not in the trash.
    ///
    /// The events of `event_of` are saved in the same transaction, which first keeps everybody else from writing. So
    /// nothing is handed out without its event, and nothing after an organization was switched off.
    pub async fn load_all(
        principal: &SmPrincipal,
        uuids: &[&SmSecretId],
        with_versions: bool,
        event_of: impl Fn(&SmSecret) -> Option<Event> + Send,
        conn: &DbConn,
    ) -> ApiResult<Option<Vec<Self>>> {
        if uuids.is_empty() {
            return Ok(Some(Vec::new()));
        }
        let is_logged = CONFIG.org_events_enabled();
        let mut is_event_failed = false;
        let mut is_locked = false;
        let (failed, locked) = (&mut is_event_failed, &mut is_locked);
        let read = conn
            .run(move |conn| {
                let mut read_in = |conn: &mut DbConnInner| -> QueryResult<Option<Vec<Self>>> {
                    *failed = false;
                    *locked = true;
                    // What a person may do is loaded once for each organization
                    let mut rights_of = HashMap::new();
                    let mut reads = Vec::with_capacity(uuids.len());
                    for &uuid in uuids {
                        let secret: Option<SmSecret> = sm_secrets::table
                            .filter(sm_secrets::uuid.eq(uuid))
                            .filter(sm_secrets::deleted_at.is_null())
                            .first(conn)
                            .optional()?;
                        // The database may ignore trailing spaces
                        let Some(secret) = secret.filter(|secret| secret.uuid == *uuid) else {
                            return Ok(None);
                        };
                        let rights = match rights_of.entry(secret.org_uuid.clone()) {
                            Entry::Occupied(entry) => entry.into_mut(),
                            Entry::Vacant(entry) => {
                                entry.insert(SmActor::Of(principal).rights_in(&secret.org_uuid, conn)?)
                            }
                        };
                        let access = rights.access_to_secret(&secret, conn)?;
                        if !access.read {
                            return Ok(None);
                        }
                        let versions = if with_versions {
                            sm_secret_versions::table
                                .filter(sm_secret_versions::secret_uuid.eq(uuid))
                                .order(sm_secret_versions::version_date.desc())
                                .load(conn)?
                        } else {
                            Vec::new()
                        };
                        reads.push(Self {
                            access,
                            view: SmSecretView::load_in(principal, &secret, conn)?,
                            is_admin: rights.is_admin(),
                            versions,
                            secret,
                        });
                    }
                    // Only now that all of them are allowed
                    for event in reads.iter().filter_map(|read| event_of(&read.secret)) {
                        diesel::insert_into(event::table)
                            .values(&event)
                            .execute(conn)
                            .inspect_err(|_| *failed = true)?;
                    }
                    Ok(Some(reads))
                };
                // Without an event nothing is written, so nothing is locked
                if !is_logged {
                    return sm_read(conn, read_in).map_err(SmTxError::Db);
                }
                // The events make this a write of the organizations, which never change for a secret
                let org_uuids: Vec<OrganizationId> = sm_secrets::table
                    .filter(sm_secrets::uuid.eq_any(uuids.iter().copied()))
                    .select(sm_secrets::org_uuid)
                    .distinct()
                    .load(conn)
                    .map_err(SmTxError::Db)?;
                if org_uuids.is_empty() {
                    return Ok(None);
                }
                let orgs: Vec<&OrganizationId> = org_uuids.iter().collect();
                sm_write(conn, &orgs, |conn, _| read_in(conn)).map(Option::flatten)
            })
            .await;
        match read {
            Ok(read) => Ok(read),
            // Also if the lock for it could not be had, which is no lock timeout on SQLite
            Err(SmTxError::Db(e)) if is_event_failed || (is_logged && !is_locked) => {
                let log = format!("The event of a read can't be saved, so nothing is handed out: {e:#?}");
                err_code!("The event log can't be written right now. Try again.", log, 503)
            }
            Err(e) => Err(e.into_error("Error loading a secret")),
        }
    }
}

/// The parent locks of a change of a secret: on the entry it is connected to, and on the one it is going to be
/// connected to. Not on an entry which a machine account may change: a lock which is upgraded later can deadlock, and
/// that write checks the revision of the entry itself.
fn lock_entries(uuid: &SmSecretId, change: &SmSecretChange, conn: &mut DbConnInner) -> QueryResult<()> {
    let target = match &change.link {
        SmLinkChange::Disconnect => return Ok(()),
        SmLinkChange::Sync(request) => Some(request.cipher_uuid.clone()),
        SmLinkChange::Keep if change.vault_password.is_some() => return Ok(()),
        SmLinkChange::Keep => None,
    };
    let mut ciphers: Vec<CipherId> = SmSecretLink::cipher_of(uuid, conn)?.into_iter().chain(target).collect();
    ciphers.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    ciphers.dedup();
    for cipher in &ciphers {
        sm_lock_cipher(conn, cipher)?;
    }
    Ok(())
}

impl SmSecret {
    pub fn new(
        org_uuid: OrganizationId,
        project_uuid: Option<SmProjectId>,
        key: String,
        value: String,
        note: String,
    ) -> Self {
        let now = Utc::now().naive_utc();
        Self {
            uuid: SmSecretId(get_uuid()),
            org_uuid,
            project_uuid,
            key,
            value,
            note,
            created_at: now,
            updated_at: now,
            deleted_at: None,
            from_vault: false,
            expiry_date: None,
        }
    }

    /// Without the value and the note, they only leave the server together with an event.
    pub fn to_json(&self, project: Option<&SmProject>, access: SmAccess) -> Value {
        let info = SmSecretInfo {
            uuid: self.uuid.clone(),
            org_uuid: self.org_uuid.clone(),
            project_uuid: self.project_uuid.clone(),
            key: self.key.clone(),
            created_at: self.created_at,
            updated_at: self.updated_at,
            expiry_date: self.expiry_date.clone(),
        };
        let mut json = info.to_json(project, access);
        json["object"] = Value::String("secret".to_owned());
        json
    }

    /// With its connection, or not at all: it can be refused like in [`Self::update`]. [`SmUpdate::Gone`] if the actor
    /// may not write the project anymore, or it was deleted.
    pub async fn insert_with_view(
        &self,
        principal: &SmPrincipal,
        link: Option<SmLinkRequest>,
        conn: &DbConn,
    ) -> ApiResult<Result<SmSecretView, SmUpdate>> {
        let (result, view) = self.insert_by(SmActor::Of(principal), link, conn).await?;
        Ok(view.filter(|_| result == SmUpdate::Done).ok_or(result))
    }

    /// [`Self::insert_with_view`] without an answer.
    #[cfg(test)]
    pub async fn insert(&self, actor: SmActor<'_>, link: Option<SmLinkRequest>, conn: &DbConn) -> ApiResult<SmUpdate> {
        Ok(self.insert_by(actor, link, conn).await?.0)
    }

    async fn insert_by(
        &self,
        actor: SmActor<'_>,
        link: Option<SmLinkRequest>,
        conn: &DbConn,
    ) -> ApiResult<(SmUpdate, Option<SmSecretView>)> {
        conn.run(move |conn| {
            let mut result = SmUpdate::Done;
            let mut view = None;
            let inserted = sm_write(conn, &[&self.org_uuid], |conn, _| {
                result = SmUpdate::Done;
                view = None;
                if let Some(link) = &link {
                    sm_lock_cipher(conn, &link.cipher_uuid)?;
                }
                if !actor.is_session_valid(conn)? {
                    result = SmUpdate::Unauthorized;
                    return Err(DieselError::RollbackTransaction);
                }
                let project_uuid = self.project_uuid.as_ref();
                let is_project_gone = match project_uuid {
                    Some(project) => !project_exists(project, &self.org_uuid, conn)?,
                    None => false,
                };
                if is_project_gone
                    || !actor.access_to(&self.org_uuid, project_uuid, conn)?.write
                    || (link.is_some() && !actor.is_admin(&self.org_uuid, conn)?)
                {
                    result = SmUpdate::Gone;
                    return Err(DieselError::RollbackTransaction);
                }
                diesel::insert_into(sm_secrets::table).values(self).execute(conn)?;
                if let Some(link) = link.clone() {
                    match SmSecretLink::new(&self.uuid, &self.org_uuid, link, conn)? {
                        Ok(link) => link.connect(conn)?,
                        Err(refused) => {
                            result = refused;
                            return Err(DieselError::RollbackTransaction);
                        }
                    }
                }
                view = SmSecretView::of_actor(actor, self, conn)?;
                Ok(())
            });
            if matches!(inserted, Ok(None)) {
                result = SmUpdate::Gone;
            }
            all_or_nothing(inserted, "Error saving secret")?;
            Ok((result, view))
        })
        .await
    }

    /// All of the organization, also those in the trash.
    pub async fn count_in(org_uuid: &OrganizationId, conn: &DbConn) -> ApiResult<i64> {
        conn.run(move |conn| {
            sm_secrets::table
                .filter(sm_secrets::org_uuid.eq(org_uuid))
                .count()
                .get_result(conn)
                .map_res("Error counting secrets")
        })
        .await
    }

    /// Also of one in the trash.
    pub async fn org_of(uuid: &SmSecretId, conn: &DbConn) -> Option<OrganizationId> {
        conn.run(move |conn| {
            let found: Option<(SmSecretId, OrganizationId)> = sm_secrets::table
                .filter(sm_secrets::uuid.eq(uuid))
                .select((sm_secrets::uuid, sm_secrets::org_uuid))
                .first(conn)
                .ok();
            found.filter(|(found, _)| found == uuid).map(|(_, org_uuid)| org_uuid)
        })
        .await
    }

    /// Not in the trash.
    pub async fn find_by_uuid(uuid: &SmSecretId, conn: &DbConn) -> Option<Self> {
        conn.run(move |conn| {
            let found: Option<Self> = sm_secrets::table
                .filter(sm_secrets::uuid.eq(uuid))
                .filter(sm_secrets::deleted_at.is_null())
                .first(conn)
                .ok();
            found.filter(|secret| secret.uuid == *uuid)
        })
        .await
    }

    /// Changes the secret as it is stored right now, `self` is only the copy the access was checked for. A value which
    /// this replaces is kept as a version. Unless it is [`SmUpdate::Done`], nothing about the secret was changed.
    pub async fn update_with_view(
        &mut self,
        principal: &SmPrincipal,
        change: SmSecretChange,
        editor: SmEditor,
        conn: &DbConn,
    ) -> ApiResult<Result<SmWritten, SmUpdate>> {
        let (result, changed_entry, view) = self.update_by(SmActor::Of(principal), change, editor, conn).await?;
        Ok(match view {
            Some(view) => Ok(SmWritten {
                result,
                changed_entry,
                view,
            }),
            None => Err(result),
        })
    }

    /// [`Self::update_with_view`] without an answer. Also returns the vault entry if that was changed too.
    #[cfg(test)]
    pub async fn update(
        &mut self,
        actor: SmActor<'_>,
        change: SmSecretChange,
        editor: SmEditor,
        conn: &DbConn,
    ) -> ApiResult<(SmUpdate, Option<CipherId>)> {
        let (result, changed_entry, _) = self.update_by(actor, change, editor, conn).await?;
        Ok((result, changed_entry))
    }

    /// There is a view exactly if it is saved, or was like that already, and the actor isn't the one of tests.
    async fn update_by(
        &mut self,
        actor: SmActor<'_>,
        change: SmSecretChange,
        editor: SmEditor,
        conn: &DbConn,
    ) -> ApiResult<(SmUpdate, Option<CipherId>, Option<SmSecretView>)> {
        let checked = &*self;
        let updated = conn
            .run(move |conn| {
                let updated = sm_write(conn, &[&checked.org_uuid], |conn, _| {
                    lock_entries(&checked.uuid, &change, conn)?;
                    // The body can run again, and it takes the change apart
                    let mut change = change.clone();
                    let editor = editor.clone();
                    // A write without an effect, whose count says whether the secret is still where the access was
                    // checked. No other write of ours changes it until the end.
                    let claimed = diesel::update(
                        sm_secrets::table
                            .filter(sm_secrets::uuid.eq(&checked.uuid))
                            .filter(sm_secrets::deleted_at.is_null())
                            .filter(is_in_project!(checked.project_uuid.as_ref())),
                    )
                    .set(sm_secrets::deleted_at.eq(None::<NaiveDateTime>))
                    .execute(conn)?;
                    if !actor.is_session_valid(conn)? {
                        return Ok(Err(SmUpdate::Unauthorized));
                    }
                    if claimed != 1 {
                        return Ok(Err(SmUpdate::Gone));
                    }
                    let row = sm_secrets::table.filter(sm_secrets::uuid.eq(&checked.uuid));
                    let stored: Self = row.first(conn)?;
                    // Access can be gone by now, or the secret connected, which makes it read only for a member
                    let rights = actor.rights_in(&stored.org_uuid, conn)?;
                    if !rights.may_write(&stored, conn)?
                        || (!matches!(change.link, SmLinkChange::Keep) && !rights.is_admin())
                    {
                        return Ok(Err(SmUpdate::Gone));
                    }
                    if let SmProjectChange::MoveTo(target) = &change.project {
                        let is_gone = match target {
                            Some(target) => !project_exists(target, &stored.org_uuid, conn)?,
                            None => false,
                        };
                        if is_gone || !rights.access_to(&stored.org_uuid, target.as_ref(), conn)?.write {
                            return Ok(Err(SmUpdate::Gone));
                        }
                    }
                    // As precise as the clients get it
                    if change.last_known_revision.is_some_and(|r| format_date(&r) != format_date(&stored.updated_at)) {
                        return Ok(Err(SmUpdate::Conflict));
                    }
                    if let Some(uuid) = &change.restore_version {
                        let version: Option<SmSecretVersion> = sm_secret_versions::table
                            .filter(sm_secret_versions::uuid.eq(uuid))
                            .filter(sm_secret_versions::secret_uuid.eq(&checked.uuid))
                            .first(conn)
                            .optional()?;
                        let Some(version) = version.filter(|version| version.uuid == *uuid) else {
                            return Ok(Err(SmUpdate::VersionGone));
                        };
                        change.value = Some(version.value);
                        change.expiry_date = version.expiry_date;
                        change.from_vault = version.from_vault;
                    }

                    let connection = SmConnection::find(&checked.uuid, conn)?;
                    let mut new_link = None;
                    let mut disconnect = false;
                    match change.link {
                        SmLinkChange::Keep => {}
                        SmLinkChange::Disconnect => disconnect = true,
                        SmLinkChange::Sync(request) => {
                            match SmSecretLink::new(&checked.uuid, &stored.org_uuid, request, conn)? {
                                Ok(link) => new_link = Some(link),
                                Err(refused) => return Ok(Err(refused)),
                            }
                        }
                    }

                    let mut secret = stored.clone();
                    if let SmProjectChange::MoveTo(project_uuid) = change.project {
                        secret.project_uuid = project_uuid;
                    }
                    if let Some(key) = change.key {
                        secret.key = key;
                    }
                    if let Some(value) = change.value {
                        secret.from_vault = if value == stored.value {
                            stored.from_vault || new_link.is_some()
                        } else {
                            change.from_vault || new_link.is_some()
                        };
                        secret.value = value;
                        secret.expiry_date = change.expiry_date;
                    }
                    if let Some(note) = change.note {
                        secret.note = note;
                    }
                    let now = next_revision(stored.updated_at);

                    let mut is_link_changed = false;
                    let mut changed_entry = None;
                    if let Some(link) = new_link {
                        is_link_changed = !connection.is_some_and(|c| c.is_to_same_value(&link));
                        link.connect(conn)?;
                    } else if disconnect {
                        is_link_changed = SmSecretLink::disconnect(&secret.uuid, conn)?;
                    } else if let Some(connection) = connection
                        && secret.value != stored.value
                    {
                        // Never without a new value: that is what makes the version and the event
                        if let (Some(account), Some(password)) = (&editor.service_account_uuid, change.vault_password) {
                            // Nothing is written yet
                            match connection.change_vault(&secret.org_uuid, account, password, conn)? {
                                Ok(changed) => changed_entry = changed,
                                Err(refused) => return Ok(Err(refused)),
                            }
                        }
                        if changed_entry.is_none() {
                            connection.store_secret_change(now, &editor, conn)?;
                        }
                    }

                    if secret == stored && !is_link_changed {
                        let view = SmSecretView::of_actor(actor, &secret, conn)?;
                        return Ok(Ok((SmUpdate::Unchanged, secret, changed_entry, view)));
                    }
                    secret.updated_at = now;
                    if secret.value != stored.value {
                        SmSecretVersion::new(&secret, stored, editor).insert(conn)?;
                    }
                    diesel::update(row)
                        .set((
                            sm_secrets::project_uuid.eq(&secret.project_uuid),
                            sm_secrets::key.eq(&secret.key),
                            sm_secrets::value.eq(&secret.value),
                            sm_secrets::note.eq(&secret.note),
                            sm_secrets::updated_at.eq(secret.updated_at),
                            sm_secrets::from_vault.eq(secret.from_vault),
                            sm_secrets::expiry_date.eq(&secret.expiry_date),
                        ))
                        .execute(conn)?;
                    let view = SmSecretView::of_actor(actor, &secret, conn)?;
                    Ok(Ok((SmUpdate::Done, secret, changed_entry, view)))
                });
                sm_result(updated, Err(SmUpdate::Gone), "Error updating secret")
            })
            .await?;
        Ok(match updated {
            Ok((result, secret, changed_entry, view)) => {
                *self = secret;
                (result, changed_entry, view)
            }
            Err(refused) => (refused, None, None),
        })
    }

    /// For the changes which don't go through [`Self::update`], in their transaction.
    fn raise_revision(uuid: &SmSecretId, conn: &mut DbConnInner) -> Result<(), DieselError> {
        let row = sm_secrets::table.filter(sm_secrets::uuid.eq(uuid));
        let previous: NaiveDateTime = row.select(sm_secrets::updated_at).first(conn)?;
        diesel::update(row).set(sm_secrets::updated_at.eq(next_revision(previous))).execute(conn)?;
        Ok(())
    }

    /// Moves all of them to the trash or, on an error, none. Leaves out those which aren't in the project anymore the
    /// access was checked for, are in the trash already, or which the actor may not write anymore. Returns the ones it
    /// moved.
    pub async fn trash(actor: SmActor<'_>, secrets: &[Self], conn: &DbConn) -> ApiResult<HashSet<SmSecretId>> {
        let now = Utc::now().naive_utc();
        let trashed = conn
            .run(move |conn| {
                let orgs: Vec<&OrganizationId> = secrets.iter().map(|secret| &secret.org_uuid).collect();
                let trashed = sm_write(conn, &orgs, |conn, on| {
                    if !actor.is_session_valid(conn)? {
                        return Ok(None);
                    }
                    let mut trashed = HashSet::new();
                    let mut rights = HashMap::new();
                    for secret in secrets.iter().filter(|secret| on.contains(&secret.org_uuid)) {
                        let stored: Option<Self> = sm_secrets::table
                            .filter(sm_secrets::uuid.eq(&secret.uuid))
                            .filter(sm_secrets::deleted_at.is_null())
                            .filter(is_in_project!(secret.project_uuid.as_ref()))
                            .first(conn)
                            .optional()?;
                        let Some(stored) = stored else {
                            continue;
                        };
                        let rights = match rights.entry(stored.org_uuid.clone()) {
                            Entry::Occupied(entry) => entry.into_mut(),
                            Entry::Vacant(entry) => entry.insert(actor.rights_in(&stored.org_uuid, conn)?),
                        };
                        if !rights.may_write(&stored, conn)? {
                            continue;
                        }
                        diesel::update(sm_secrets::table.filter(sm_secrets::uuid.eq(&secret.uuid)))
                            .set(sm_secrets::deleted_at.eq(Some(now)))
                            .execute(conn)?;
                        Self::raise_revision(&secret.uuid, conn)?;
                        trashed.insert(secret.uuid.clone());
                    }
                    Ok(Some(trashed))
                });
                // Those of an organization which is off are left out
                sm_result(trashed, Some(HashSet::new()), "Error moving secrets to the trash")
            })
            .await?;
        let Some(trashed) = trashed else {
            err_code!(SM_TOKEN_GONE, 401)
        };
        Ok(trashed)
    }

    /// Takes the secrets out of the trash. Returns `false` and changes nothing unless all of them are in the trash of
    /// the organization and the actor may write them, and may write anything there at all.
    pub async fn restore(
        actor: SmActor<'_>,
        uuids: &HashSet<&SmSecretId>,
        org_uuid: &OrganizationId,
        conn: &DbConn,
    ) -> ApiResult<bool> {
        conn.run(move |conn| {
            let result = sm_write(conn, &[org_uuid], |conn, _| {
                let rights = actor.rights_in(org_uuid, conn)?;
                // Also for an empty list, which would succeed otherwise
                if !rights.can_restore() {
                    return Err(DieselError::RollbackTransaction);
                }
                for uuid in uuids {
                    let stored: Option<Self> = sm_secrets::table
                        .filter(sm_secrets::uuid.eq(*uuid))
                        .filter(sm_secrets::org_uuid.eq(org_uuid))
                        .filter(sm_secrets::deleted_at.is_not_null())
                        .first(conn)
                        .optional()?;
                    let Some(stored) = stored.filter(|stored| stored.uuid == **uuid) else {
                        return Err(DieselError::RollbackTransaction);
                    };
                    if !rights.may_write(&stored, conn)? {
                        return Err(DieselError::RollbackTransaction);
                    }
                    diesel::update(sm_secrets::table.filter(sm_secrets::uuid.eq(*uuid)))
                        .set(sm_secrets::deleted_at.eq(None::<NaiveDateTime>))
                        .execute(conn)?;
                    Self::raise_revision(uuid, conn)?;
                }
                Ok(())
            });
            all_or_nothing(result, "Error restoring secrets")
        })
        .await
    }

    /// Deletes the secrets for good, with their versions and connections. Changes nothing unless it is [`SmUpdate::Done`]:
    /// all of them have to be in the trash of the organization, with the revision they had then. Otherwise a value could
    /// get lost which was only added after somebody decided to delete the secret.
    pub async fn empty_trash(
        actor: SmActor<'_>,
        secrets: &HashMap<&SmSecretId, NaiveDateTime>,
        org_uuid: &OrganizationId,
        conn: &DbConn,
    ) -> ApiResult<SmUpdate> {
        conn.run(move |conn| {
            let mut refused = SmUpdate::Gone;
            let result = sm_write(conn, &[org_uuid], |conn, _| {
                refused = SmUpdate::Gone;
                if !actor.is_admin(org_uuid, conn)? {
                    return Err(DieselError::RollbackTransaction);
                }
                let in_trash = || {
                    sm_secrets::table
                        .filter(sm_secrets::uuid.eq_any(secrets.keys().copied()))
                        .filter(sm_secrets::org_uuid.eq(org_uuid))
                        .filter(sm_secrets::deleted_at.is_not_null())
                };
                let stored: Vec<(SmSecretId, NaiveDateTime)> =
                    in_trash().select((sm_secrets::uuid, sm_secrets::updated_at)).load(conn)?;
                if stored.len() != secrets.len() {
                    return Err(DieselError::RollbackTransaction);
                }
                for (uuid, updated_at) in &stored {
                    // Not the id as it was asked for: the database may ignore trailing spaces
                    let Some(known) = secrets.get(uuid) else {
                        return Err(DieselError::RollbackTransaction);
                    };
                    // As precise as the clients get it
                    if format_date(known) != format_date(updated_at) {
                        refused = SmUpdate::Conflict;
                        return Err(DieselError::RollbackTransaction);
                    }
                }
                let uuids = || stored.iter().map(|(uuid, _)| uuid);
                diesel::delete(sm_secret_versions::table.filter(sm_secret_versions::secret_uuid.eq_any(uuids())))
                    .execute(conn)?;
                diesel::delete(sm_secret_links::table.filter(sm_secret_links::secret_uuid.eq_any(uuids())))
                    .execute(conn)?;
                diesel::delete(sm_personal_links::table.filter(sm_personal_links::secret_uuid.eq_any(uuids())))
                    .execute(conn)?;
                diesel::delete(in_trash()).execute(conn)?;
                Ok(())
            });
            Ok(if all_or_nothing(result, "Error emptying the trash")? {
                SmUpdate::Done
            } else {
                refused
            })
        })
        .await
    }
}

impl SmSecretVersion {
    /// `secret` is as it is after the change.
    fn new(secret: &SmSecret, replaced: SmSecret, editor: SmEditor) -> Self {
        Self {
            uuid: SmSecretVersionId(get_uuid()),
            secret_uuid: secret.uuid.clone(),
            value: replaced.value,
            from_vault: replaced.from_vault,
            expiry_date: replaced.expiry_date,
            version_date: secret.updated_at,
            editor_service_account_uuid: editor.service_account_uuid,
            editor_member_uuid: editor.member_uuid,
        }
    }

    fn insert(&self, conn: &mut DbConnInner) -> Result<(), DieselError> {
        diesel::insert_into(sm_secret_versions::table).values(self).execute(conn)?;
        Self::prune(&self.secret_uuid, conn)
    }

    fn prune(secret_uuid: &SmSecretId, conn: &mut DbConnInner) -> Result<(), DieselError> {
        let uuids: Vec<SmSecretVersionId> = sm_secret_versions::table
            .filter(sm_secret_versions::secret_uuid.eq(secret_uuid))
            .order(sm_secret_versions::version_date.desc())
            .select(sm_secret_versions::uuid)
            .load(conn)?;
        // Older ones are dropped
        for uuid in uuids.iter().skip(CONFIG.sm_max_secret_versions() as usize) {
            diesel::delete(sm_secret_versions::table.filter(sm_secret_versions::uuid.eq(uuid))).execute(conn)?;
        }
        Ok(())
    }

    pub fn to_json(&self) -> Value {
        json!({
            "id": self.uuid,
            "secretId": self.secret_uuid,
            "value": self.value,
            "versionDate": format_date(&self.version_date),
            "editorServiceAccountId": self.editor_service_account_uuid,
            "editorOrganizationUserId": self.editor_member_uuid,
            "object": "secretVersion",
        })
    }

    /// The newest first.
    #[cfg(test)]
    pub async fn find_by_secret(secret_uuid: &SmSecretId, conn: &DbConn) -> Vec<Self> {
        conn.run(move |conn| {
            sm_secret_versions::table
                .filter(sm_secret_versions::secret_uuid.eq(secret_uuid))
                .order(sm_secret_versions::version_date.desc())
                .load(conn)
                .expect("Error loading secret versions")
        })
        .await
    }

    pub async fn find_by_uuid_and_secret(
        uuid: &SmSecretVersionId,
        secret_uuid: &SmSecretId,
        conn: &DbConn,
    ) -> Option<Self> {
        conn.run(move |conn| {
            let found: Option<Self> = sm_secret_versions::table
                .filter(sm_secret_versions::uuid.eq(uuid))
                .filter(sm_secret_versions::secret_uuid.eq(secret_uuid))
                .first(conn)
                .ok();
            found.filter(|version| version.uuid == *uuid && version.secret_uuid == *secret_uuid)
        })
        .await
    }
}

impl SmServiceAccount {
    pub fn new(org_uuid: OrganizationId, name: String) -> Self {
        let now = Utc::now().naive_utc();
        Self {
            uuid: SmServiceAccountId(get_uuid()),
            org_uuid,
            name,
            created_at: now,
            updated_at: now,
            may_change_vault: false,
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "id": self.uuid,
            "organizationId": self.org_uuid,
            "name": self.name,
            "mayChangeVault": self.may_change_vault,
            "creationDate": format_date(&self.created_at),
            "revisionDate": format_date(&self.updated_at),
            "object": "serviceAccount",
        })
    }

    /// With its first policies, or not at all. The caller checks that the projects are in its organization.
    /// Returns `false` and saves nothing if the actor isn't an Admin anymore, or a project is gone.
    pub async fn insert(&self, actor: SmActor<'_>, policies: &[SmAccessPolicy], conn: &DbConn) -> ApiResult<bool> {
        conn.run(move |conn| {
            let saved = sm_write(conn, &[&self.org_uuid], |conn, _| {
                if !actor.is_admin(&self.org_uuid, conn)? {
                    return Ok(false);
                }
                for policy in policies {
                    if !project_exists(&policy.project_uuid, &self.org_uuid, conn)? {
                        return Ok(false);
                    }
                }
                diesel::insert_into(sm_service_accounts::table).values(self).execute(conn)?;
                for policy in policies {
                    diesel::insert_into(sm_access_policies::table).values(policy).execute(conn)?;
                }
                Ok(true)
            });
            sm_result(saved, false, "Error saving machine account")
        })
        .await
    }

    pub async fn find_by_uuid(uuid: &SmServiceAccountId, conn: &DbConn) -> Option<Self> {
        conn.run(move |conn| {
            let found: Option<Self> =
                sm_service_accounts::table.filter(sm_service_accounts::uuid.eq(uuid)).first(conn).ok();
            found.filter(|account| account.uuid == *uuid)
        })
        .await
    }

    fn org_of(uuid: &SmServiceAccountId, conn: &mut DbConnInner) -> QueryResult<Option<OrganizationId>> {
        let found: Option<(SmServiceAccountId, OrganizationId)> = sm_service_accounts::table
            .filter(sm_service_accounts::uuid.eq(uuid))
            .select((sm_service_accounts::uuid, sm_service_accounts::org_uuid))
            .first(conn)
            .optional()?;
        // The database may ignore trailing spaces
        Ok(found.filter(|(found, _)| found == uuid).map(|(_, org_uuid)| org_uuid))
    }

    pub async fn find_by_org(org_uuid: &OrganizationId, conn: &DbConn) -> Vec<Self> {
        conn.run(move |conn| {
            sm_service_accounts::table
                .filter(sm_service_accounts::org_uuid.eq(org_uuid))
                .order(sm_service_accounts::created_at.asc())
                .load(conn)
                .expect("Error loading machine accounts")
        })
        .await
    }

    /// Returns `false` if it was deleted in the meantime, or the actor isn't an Admin anymore.
    pub async fn rename(&mut self, actor: SmActor<'_>, name: String, conn: &DbConn) -> ApiResult<bool> {
        self.name = name;
        self.updated_at = Utc::now().naive_utc();
        let account = &*self;
        conn.run(move |conn| {
            let renamed = sm_write(conn, &[&account.org_uuid], |conn, _| {
                if !actor.is_admin(&account.org_uuid, conn)? {
                    return Ok(false);
                }
                diesel::update(sm_service_accounts::table.filter(sm_service_accounts::uuid.eq(&account.uuid)))
                    .set((
                        sm_service_accounts::name.eq(&account.name),
                        sm_service_accounts::updated_at.eq(account.updated_at),
                    ))
                    .execute(conn)
                    .map(|count| count == 1)
            });
            sm_result(renamed, false, "Error renaming machine account")
        })
        .await
    }

    /// Deletes all of them or, on an error, none. With their access tokens, which ends their sessions at once. Returns
    /// the ones which still existed.
    pub async fn delete(
        actor: SmActor<'_>,
        accounts: &[Self],
        conn: &DbConn,
    ) -> ApiResult<HashSet<SmServiceAccountId>> {
        conn.run(move |conn| {
            let orgs: Vec<&OrganizationId> = accounts.iter().map(|account| &account.org_uuid).collect();
            let result = sm_write(conn, &orgs, |conn, on| {
                let mut deleted = HashSet::new();
                for account in accounts {
                    if !on.contains(&account.org_uuid) || !actor.is_admin(&account.org_uuid, conn)? {
                        continue;
                    }
                    let uuid = &account.uuid;
                    diesel::delete(sm_access_tokens::table.filter(sm_access_tokens::service_account_uuid.eq(uuid)))
                        .execute(conn)?;
                    diesel::delete(sm_access_policies::table.filter(sm_access_policies::service_account_uuid.eq(uuid)))
                        .execute(conn)?;
                    let count = diesel::delete(sm_service_accounts::table.filter(sm_service_accounts::uuid.eq(uuid)))
                        .execute(conn)?;
                    if count > 0 {
                        deleted.insert(uuid.clone());
                    }
                }
                Ok(deleted)
            });
            sm_result(result, HashSet::new(), "Error deleting machine accounts")
        })
        .await
    }
}

impl SmAccessPolicy {
    pub async fn find(
        service_account_uuid: &SmServiceAccountId,
        project_uuid: &SmProjectId,
        conn: &DbConn,
    ) -> Option<Self> {
        conn.run(move |conn| {
            sm_access_policies::table
                .filter(sm_access_policies::service_account_uuid.eq(service_account_uuid))
                .filter(sm_access_policies::project_uuid.eq(project_uuid))
                .first(conn)
                .ok()
        })
        .await
    }
}

impl SmGrantedAccess {
    /// Stands for exactly this access of a machine account, in whatever order. The clients send it back to say which
    /// access their change is based on. It isn't stored, and renaming the account doesn't change it.
    pub fn version(&self) -> String {
        let mut lines: Vec<String> =
            self.policies.iter().map(|p| format!("{} {}\n", p.project_uuid, u8::from(p.can_write))).collect();
        lines.sort_unstable();
        lines.push(format!("vault {}\n", u8::from(self.may_change_vault)));
        crypto::sha256_hex(lines.concat().as_bytes())
    }

    /// `None` if the machine account doesn't exist.
    pub async fn find(service_account_uuid: &SmServiceAccountId, conn: &DbConn) -> Option<Self> {
        conn.run(move |conn| {
            sm_read(conn, |conn| match SmServiceAccount::org_of(service_account_uuid, conn)? {
                // SQLite reads the access also while it is off, the caller asks before
                Some(org_uuid) if !sm_is_sqlite(conn) && !is_on_in(&org_uuid, conn)? => Ok(None),
                _ => Self::load(service_account_uuid, conn),
            })
            .expect("Error loading access policies")
        })
        .await
    }

    fn load(service_account_uuid: &SmServiceAccountId, conn: &mut DbConnInner) -> Result<Option<Self>, DieselError> {
        let may_change_vault: Option<bool> = sm_service_accounts::table
            .filter(sm_service_accounts::uuid.eq(service_account_uuid))
            .select(sm_service_accounts::may_change_vault)
            .first(conn)
            .optional()?;
        let Some(may_change_vault) = may_change_vault else {
            return Ok(None);
        };
        let policies = sm_access_policies::table
            .filter(sm_access_policies::service_account_uuid.eq(service_account_uuid))
            .order(sm_access_policies::project_uuid.asc())
            .load(conn)?;
        Ok(Some(Self {
            policies,
            may_change_vault,
        }))
    }

    /// Replaces all policies of the machine account, unless its access isn't the `last_known_version` anymore. Without
    /// `may_change_vault`, that stays as it is. [`SmUpdate::Gone`] if the actor isn't an Admin anymore, or the account
    /// or one of the projects is gone.
    ///
    /// Returns the new access, or why nothing was changed.
    pub async fn replace(
        actor: SmActor<'_>,
        service_account_uuid: &SmServiceAccountId,
        policies: Vec<SmAccessPolicy>,
        may_change_vault: Option<bool>,
        last_known_version: Option<String>,
        conn: &DbConn,
    ) -> ApiResult<Result<Self, SmUpdate>> {
        conn.run(move |conn| {
            // It never changes
            let org_of = SmServiceAccount::org_of(service_account_uuid, conn);
            let Some(org_uuid) = org_of.map_res("Error saving access policies")? else {
                return Ok(Err(SmUpdate::Gone));
            };
            let replaced = sm_write(conn, &[&org_uuid], |conn, _| {
                let account = sm_service_accounts::table.filter(sm_service_accounts::uuid.eq(service_account_uuid));
                // A write without an effect, like in `SmSecret::update`
                diesel::update(account)
                    .set(sm_service_accounts::updated_at.eq(sm_service_accounts::updated_at))
                    .execute(conn)?;
                let Some(stored) = Self::load(service_account_uuid, conn)? else {
                    return Ok(Err(SmUpdate::Gone));
                };
                if !actor.is_admin(&org_uuid, conn)? {
                    return Ok(Err(SmUpdate::Gone));
                }
                for policy in &policies {
                    if !project_exists(&policy.project_uuid, &org_uuid, conn)? {
                        return Ok(Err(SmUpdate::Gone));
                    }
                }
                if last_known_version.as_ref().is_some_and(|known| *known != stored.version()) {
                    return Ok(Err(SmUpdate::Conflict));
                }

                let access = Self {
                    policies: policies.clone(),
                    may_change_vault: may_change_vault.unwrap_or(stored.may_change_vault),
                };
                diesel::update(account)
                    .set(sm_service_accounts::may_change_vault.eq(access.may_change_vault))
                    .execute(conn)?;
                diesel::delete(
                    sm_access_policies::table.filter(sm_access_policies::service_account_uuid.eq(service_account_uuid)),
                )
                .execute(conn)?;
                for policy in &access.policies {
                    diesel::insert_into(sm_access_policies::table).values(policy).execute(conn)?;
                }
                Ok(Ok(access))
            });
            sm_result(replaced, Err(SmUpdate::Gone), "Error saving access policies")
        })
        .await
    }
}

impl SmAccessToken {
    /// Returns the token and its client secret, which is only stored as a hash.
    pub fn new(
        service_account_uuid: SmServiceAccountId,
        name: String,
        encrypted_payload: String,
        key: String,
        expires_at: Option<NaiveDateTime>,
    ) -> (Self, String) {
        // 30 random alphanumeric characters are about 178 bits, so a plain SHA-256 is enough here
        let client_secret = crypto::get_random_string_alphanum(30);
        let token = Self {
            uuid: SmAccessTokenId(get_uuid()),
            service_account_uuid,
            name,
            client_secret_hash: crypto::sha256_hex(client_secret.as_bytes()),
            encrypted_payload,
            key,
            expires_at,
            created_at: Utc::now().naive_utc(),
        };
        (token, client_secret)
    }

    pub fn check_client_secret(&self, client_secret: &str) -> bool {
        crypto::ct_eq(&self.client_secret_hash, crypto::sha256_hex(client_secret.as_bytes()))
    }

    pub fn is_expired(&self) -> bool {
        self.expires_at.is_some_and(|expires_at| expires_at <= Utc::now().naive_utc())
    }

    pub fn to_json(&self) -> Value {
        json!({
            "id": self.uuid,
            "name": self.name,
            "expireAt": self.expires_at.as_ref().map(format_date),
            "creationDate": format_date(&self.created_at),
            "revisionDate": format_date(&self.created_at),
            "object": "accessToken",
        })
    }

    /// Returns `false` and saves nothing if the actor isn't an Admin anymore, or the machine account is gone.
    pub async fn insert(&self, actor: SmActor<'_>, conn: &DbConn) -> ApiResult<bool> {
        conn.run(move |conn| {
            // It never changes
            let org_of = SmServiceAccount::org_of(&self.service_account_uuid, conn);
            let Some(org_uuid) = org_of.map_res("Error saving access token")? else {
                return Ok(false);
            };
            let saved = sm_write(conn, &[&org_uuid], |conn, _| {
                // Still there
                if SmServiceAccount::org_of(&self.service_account_uuid, conn)?.is_none()
                    || !actor.is_admin(&org_uuid, conn)?
                {
                    return Ok(false);
                }
                diesel::insert_into(sm_access_tokens::table).values(self).execute(conn)?;
                Ok(true)
            });
            sm_result(saved, false, "Error saving access token")
        })
        .await
    }

    pub async fn find_by_uuid(uuid: &SmAccessTokenId, conn: &DbConn) -> Option<Self> {
        conn.run(move |conn| {
            let found: Option<Self> = sm_access_tokens::table.filter(sm_access_tokens::uuid.eq(uuid)).first(conn).ok();
            found.filter(|token| token.uuid == *uuid)
        })
        .await
    }

    pub async fn find_by_service_account(service_account_uuid: &SmServiceAccountId, conn: &DbConn) -> Vec<Self> {
        conn.run(move |conn| {
            sm_access_tokens::table
                .filter(sm_access_tokens::service_account_uuid.eq(service_account_uuid))
                .order(sm_access_tokens::created_at.asc())
                .load(conn)
                .expect("Error loading access tokens")
        })
        .await
    }

    /// Returns `false` and deletes nothing unless all of them are tokens of that machine account, and the actor is
    /// still an Admin.
    pub async fn revoke(
        actor: SmActor<'_>,
        uuids: &HashSet<&SmAccessTokenId>,
        service_account_uuid: &SmServiceAccountId,
        conn: &DbConn,
    ) -> ApiResult<bool> {
        conn.run(move |conn| {
            // It never changes
            let org_of = SmServiceAccount::org_of(service_account_uuid, conn);
            let Some(org_uuid) = org_of.map_res("Error revoking access tokens")? else {
                return Ok(false);
            };
            let result = sm_write(conn, &[&org_uuid], |conn, _| {
                if SmServiceAccount::org_of(service_account_uuid, conn)?.is_none()
                    || !actor.is_admin(&org_uuid, conn)?
                {
                    return Err(DieselError::RollbackTransaction);
                }
                let tokens = || {
                    sm_access_tokens::table
                        .filter(sm_access_tokens::uuid.eq_any(uuids.iter().copied()))
                        .filter(sm_access_tokens::service_account_uuid.eq(service_account_uuid))
                };
                let found: Vec<SmAccessTokenId> = tokens().select(sm_access_tokens::uuid).load(conn)?;
                // Exactly those which were asked for: the database may ignore trailing spaces
                if found.len() != uuids.len() || !found.iter().all(|uuid| uuids.contains(uuid)) {
                    return Err(DieselError::RollbackTransaction);
                }
                diesel::delete(tokens()).execute(conn)?;
                Ok(())
            });
            all_or_nothing(result, "Error revoking access tokens")
        })
        .await
    }
}

/// Explicit, since not every connection enforces the foreign keys. Each table on its own, so that one which fails
/// doesn't keep the rows of the others.
pub(super) async fn delete_all_by_organization(org_uuid: &OrganizationId, conn: &DbConn) {
    conn.run(move |conn| {
        delete_organization_data(org_uuid, conn);
    })
    .await;
}

fn delete_organization_data(org_uuid: &OrganizationId, conn: &mut DbConnInner) {
    let accounts = sm_service_accounts::table.filter(sm_service_accounts::org_uuid.eq(org_uuid));
    let account_uuids = accounts.select(sm_service_accounts::uuid);
    let secrets = sm_secrets::table.filter(sm_secrets::org_uuid.eq(org_uuid));
    let secret_uuids = secrets.select(sm_secrets::uuid);
    let project_uuids = sm_projects::table.filter(sm_projects::org_uuid.eq(org_uuid)).select(sm_projects::uuid);
    let mut is_complete = true;
    let mut remove = |result: QueryResult<usize>| {
        is_complete &= result.is_ok();
        or_log(result, "Removing the data of an organization");
    };
    // Each statement at READ COMMITTED, so that it locks only the rows it changes, by their index
    // First off, so that nothing new is written for it from here on
    sm_next_statement_read_committed(conn);
    remove(
        diesel::update(sm_organizations::table.filter(sm_organizations::org_uuid.eq(org_uuid)))
            .set(sm_organizations::enabled.eq(false))
            .execute(conn),
    );
    sm_next_statement_read_committed(conn);
    remove(
        diesel::delete(sm_access_tokens::table.filter(sm_access_tokens::service_account_uuid.eq_any(account_uuids)))
            .execute(conn),
    );
    sm_next_statement_read_committed(conn);
    remove(
        diesel::delete(
            sm_access_policies::table.filter(sm_access_policies::service_account_uuid.eq_any(account_uuids)),
        )
        .execute(conn),
    );
    sm_next_statement_read_committed(conn);
    remove(diesel::delete(accounts).execute(conn));
    sm_next_statement_read_committed(conn);
    remove(
        diesel::delete(sm_secret_versions::table.filter(sm_secret_versions::secret_uuid.eq_any(secret_uuids)))
            .execute(conn),
    );
    sm_next_statement_read_committed(conn);
    remove(
        diesel::delete(sm_secret_links::table.filter(sm_secret_links::secret_uuid.eq_any(secret_uuids))).execute(conn),
    );
    sm_next_statement_read_committed(conn);
    remove(
        diesel::delete(sm_personal_links::table.filter(sm_personal_links::secret_uuid.eq_any(secret_uuids)))
            .execute(conn),
    );
    sm_next_statement_read_committed(conn);
    remove(diesel::delete(secrets).execute(conn));
    sm_next_statement_read_committed(conn);
    remove(
        diesel::delete(
            sm_user_access_policies::table.filter(sm_user_access_policies::project_uuid.eq_any(project_uuids)),
        )
        .execute(conn),
    );
    sm_next_statement_read_committed(conn);
    remove(
        diesel::delete(
            sm_group_access_policies::table.filter(sm_group_access_policies::project_uuid.eq_any(project_uuids)),
        )
        .execute(conn),
    );
    sm_next_statement_read_committed(conn);
    remove(diesel::delete(sm_member_access::table.filter(sm_member_access::org_uuid.eq(org_uuid))).execute(conn));
    sm_next_statement_read_committed(conn);
    remove(diesel::delete(sm_projects::table.filter(sm_projects::org_uuid.eq(org_uuid))).execute(conn));
    // The decision last: data which could not be removed stays off, also if the organization stays
    if is_complete {
        let row = sm_organizations::table.filter(sm_organizations::org_uuid.eq(org_uuid));
        sm_next_statement_read_committed(conn);
        or_log(diesel::delete(row).execute(conn), "Removing the switch of an organization");
    }
}

#[cfg(all(test, sqlite))]
mod tests {
    use std::sync::Arc;

    use diesel::connection::SimpleConnection;

    use super::*;
    use crate::db::{
        models::{EventPosition, EventType, Group, Organization, User},
        test_db,
    };

    async fn org(name: &str, conn: &DbConn) -> OrganizationId {
        let org = Organization::new(name.into(), "billing@example.com", None, None);
        org.save(conn).await.unwrap();
        SmSwitch::test_set(&org.uuid, true, conn).await;
        org.uuid
    }

    async fn member(
        email: &str,
        org_uuid: &OrganizationId,
        atype: MembershipType,
        status: MembershipStatus,
        conn: &DbConn,
    ) -> SmPrincipal {
        let mut user = User::new(email, None);
        user.save(conn).await.unwrap();
        let mut membership = Membership::new(user.uuid.clone(), org_uuid.clone(), None);
        membership.atype = atype as i32;
        membership.status = status as i32;
        membership.save(conn).await.unwrap();
        test_db::allow_secrets_manager(conn, &membership).await;
        SmPrincipal::User(user.uuid)
    }

    async fn project(org_uuid: &OrganizationId, conn: &DbConn) -> SmProjectId {
        let project = SmProject::new(org_uuid.clone(), "2.name".into());
        project.insert(SmActor::Unchecked, conn).await.unwrap();
        project.uuid
    }

    async fn machine(
        org_uuid: &OrganizationId,
        grants: &[(&SmProjectId, bool)],
        conn: &DbConn,
    ) -> (SmServiceAccountId, SmPrincipal) {
        let account = SmServiceAccount::new(org_uuid.clone(), "2.name".into());
        let policies: Vec<SmAccessPolicy> = grants
            .iter()
            .map(|(project_uuid, can_write)| SmAccessPolicy {
                service_account_uuid: account.uuid.clone(),
                project_uuid: (*project_uuid).clone(),
                can_write: *can_write,
            })
            .collect();
        // One for a project of another organization is refused on the way in, so it is stored directly
        assert!(account.insert(SmActor::Unchecked, &[], conn).await.unwrap());
        conn.run(move |conn| {
            for policy in &policies {
                diesel::insert_into(sm_access_policies::table).values(policy).execute(conn).unwrap();
            }
        })
        .await;
        let principal = SmPrincipal::test_machine(&account.uuid, org_uuid, conn).await;
        (account.uuid, principal)
    }

    /// Replaces the access of a machine account, `mayChangeVault` stays as it is.
    async fn replace_access(
        account: &SmServiceAccountId,
        policies: &[SmAccessPolicy],
        known: Option<String>,
        conn: &DbConn,
    ) -> SmUpdate {
        match SmGrantedAccess::replace(SmActor::Unchecked, account, policies.to_vec(), None, known, conn).await.unwrap()
        {
            Ok(_) => SmUpdate::Done,
            Err(refused) => refused,
        }
    }

    fn access_version(policies: &[SmAccessPolicy]) -> String {
        SmGrantedAccess {
            policies: policies.to_vec(),
            may_change_vault: false,
        }
        .version()
    }

    async fn granted(account: &SmServiceAccountId, conn: &DbConn) -> Vec<SmAccessPolicy> {
        SmGrantedAccess::find(account, conn).await.map_or_default(|access| access.policies)
    }

    const READ: SmAccess = SmAccess {
        read: true,
        write: false,
    };

    #[test]
    fn the_migration_allows_the_members_who_have_an_entry() {
        use diesel::sqlite::SqliteConnection;
        use diesel_migrations::MigrationHarness;

        let mut conn = SqliteConnection::establish(":memory:").unwrap();
        let all = conn.pending_migrations(crate::db::sqlite_migrations::MIGRATIONS).unwrap();
        let (before, ours): (Vec<_>, Vec<_>) =
            all.into_iter().partition(|m| m.name().version().to_string().as_str() < "20270102120000");
        for migration in &before {
            conn.run_migration(migration).unwrap();
        }
        // "stale" only has entries which count for nothing: of a project of another organization
        conn.batch_execute(
            "PRAGMA foreign_keys=OFF;
            INSERT INTO users_organizations (uuid, user_uuid, org_uuid, access_all, akey, status, atype) VALUES
                ('direct', 'a', 'org', 0, '', 2, 2), ('grouped', 'b', 'org', 0, '', 2, 2),
                ('none', 'c', 'org', 0, '', 2, 2), ('stale', 'd', 'org', 0, '', 2, 2),
                ('both', 'e', 'org', 0, '', 2, 2);
            INSERT INTO sm_projects (uuid, org_uuid, name, created_at, updated_at)
                VALUES ('p', 'org', '', '2027-01-01', '2027-01-01'), ('q', 'else', '', '2027-01-01', '2027-01-01');
            INSERT INTO groups_users (groups_uuid, users_organizations_uuid)
                VALUES ('team', 'grouped'), ('team', 'both'), ('other', 'stale');
            INSERT INTO sm_user_access_policies VALUES ('direct', 'p', 1), ('both', 'p', 0), ('stale', 'q', 1);
            INSERT INTO sm_group_access_policies VALUES ('team', 'p', 0), ('other', 'q', 0);",
        )
        .unwrap();
        for migration in &ours {
            conn.run_migration(migration).unwrap();
        }
        let rows: Vec<(String, String, bool)> =
            sm_member_access::table.order(sm_member_access::membership_uuid).load(&mut conn).unwrap();
        let allowed = |uuid: &str| (uuid.to_owned(), "org".to_owned(), true);
        assert_eq!(rows, [allowed("both"), allowed("direct"), allowed("grouped")]);
        conn.batch_execute(include_str!(
            "../../../migrations/sqlite/2027-01-02-120000_add_secrets_manager_member_access/down.sql"
        ))
        .unwrap();
        assert!(diesel::sql_query("SELECT 1 FROM sm_member_access").execute(&mut conn).is_err());
    }

    #[test]
    fn the_migration_switches_on_the_organizations_which_use_it() {
        use diesel::{sql_types::Text, sqlite::SqliteConnection};
        use diesel_migrations::MigrationHarness;

        #[derive(diesel::QueryableByName)]
        struct Row {
            #[diesel(sql_type = Text)]
            org_uuid: String,
        }

        let mut conn = SqliteConnection::establish(":memory:").unwrap();
        let all = conn.pending_migrations(crate::db::sqlite_migrations::MIGRATIONS).unwrap();
        let (before, ours): (Vec<_>, Vec<_>) =
            all.into_iter().partition(|m| m.name().version().to_string().as_str() < "20270101120000");
        for migration in &before {
            conn.run_migration(migration).unwrap();
        }
        conn.batch_execute(
            "INSERT INTO organizations (uuid, name, billing_email) VALUES ('project', '', ''), ('secret', '', ''),
                    ('machine', '', ''), ('all', '', ''), ('none', '', '');
            INSERT INTO sm_projects (uuid, org_uuid, name, created_at, updated_at)
                VALUES ('p', 'project', '', '2027-01-01', '2027-01-01'),
                    ('q', 'all', '', '2027-01-01', '2027-01-01');
            INSERT INTO sm_secrets (uuid, org_uuid, key, value, note, created_at, updated_at, deleted_at, from_vault)
                VALUES ('s', 'secret', '', '', '', '2027-01-01', '2027-01-01', '2027-01-01', 0),
                    ('t', 'all', '', '', '', '2027-01-01', '2027-01-01', NULL, 0);
            INSERT INTO sm_service_accounts (uuid, org_uuid, name, created_at, updated_at, may_change_vault)
                VALUES ('m', 'machine', '', '2027-01-01', '2027-01-01', 0),
                    ('n', 'all', '', '2027-01-01', '2027-01-01', 0);",
        )
        .unwrap();
        for migration in &ours {
            conn.run_migration(migration).unwrap();
        }
        let on: Vec<String> = diesel::sql_query("SELECT org_uuid FROM sm_organizations ORDER BY org_uuid")
            .load::<Row>(&mut conn)
            .unwrap()
            .into_iter()
            .map(|row| row.org_uuid)
            .collect();
        assert_eq!(on, ["all", "machine", "project", "secret"]);
        // The stored time can be read
        let times = sm_organizations::table.select(sm_organizations::changed_at).load::<NaiveDateTime>(&mut conn);
        assert_eq!(times.unwrap().len(), 4);
        // On, and by nobody
        let by_migration: i64 = sm_organizations::table
            .filter(sm_organizations::enabled.eq(true))
            .filter(sm_organizations::changed_by_member_uuid.is_null())
            .count()
            .get_result(&mut conn)
            .unwrap();
        assert_eq!(by_migration, 4);
        conn.batch_execute(include_str!(
            "../../../migrations/sqlite/2027-01-01-120000_add_secrets_manager_person_access/down.sql"
        ))
        .unwrap();
        // Everything the migration added is gone
        for gone in [
            "SELECT 1 FROM sm_organizations",
            "SELECT 1 FROM sm_personal_links",
            "SELECT 1 FROM sm_user_access_policies",
            "SELECT 1 FROM sm_group_access_policies",
            "SELECT owner_member_uuid FROM sm_secret_links",
        ] {
            assert!(diesel::sql_query(gone).execute(&mut conn).is_err(), "{gone}");
        }
    }

    #[test]
    fn the_start_finds_a_schema_of_a_development_build() {
        test_db::run(async |db| {
            let conn = db.conn();
            assert_eq!(sm_check_schema(&conn).await, Ok(()));
            // As the first form of the switch had it
            conn.run(|c| {
                c.batch_execute(
                    "DROP TABLE sm_organizations;
                    CREATE TABLE sm_organizations (org_uuid TEXT NOT NULL PRIMARY KEY, enabled_at DATETIME NOT NULL);",
                )
            })
            .await
            .unwrap();
            assert!(sm_check_schema(&conn).await.unwrap_err().contains("enabled"));
        });
    }

    /// No official delete runs through our new tables, and the start removes what such a delete left behind.
    #[test]
    fn the_start_removes_what_no_foreign_key_removes() {
        test_db::run(async |db| {
            let conn = db.conn();
            let (kept, gone) = (org("kept", &conn).await, org("gone", &conn).await);
            for org_uuid in [&kept, &gone] {
                let project = project(org_uuid, &conn).await;
                secret(org_uuid, Some(&project), &conn).await;
                machine(org_uuid, &[(&project, false)], &conn).await;
                let uuid = org_uuid.clone();
                conn.run(move |c| {
                    c.batch_execute(&format!(
                        "PRAGMA foreign_keys = OFF;
                        INSERT INTO sm_user_access_policies VALUES ('gone-{uuid}', '{}', 1);
                        INSERT INTO sm_group_access_policies VALUES ('gone-{uuid}', '{}', 1);",
                        project.0, project.0
                    ))
                    .unwrap();
                })
                .await;
            }
            // Of a member and a group which exist
            let member = test_db::member(&conn, &kept, MembershipType::User, &[]).await.1;
            let mut group = Group::new(kept.clone(), "Group".into(), false, None);
            group.save(&conn).await.unwrap();
            let (member_uuid, group_uuid, org_uuid) = (member.uuid.clone(), group.uuid, kept.clone());
            let living = conn
                .run(move |c| {
                    let project: SmProjectId = sm_projects::table
                        .filter(sm_projects::org_uuid.eq(org_uuid))
                        .select(sm_projects::uuid)
                        .first(c)
                        .unwrap();
                    c.batch_execute(&format!(
                        "INSERT INTO sm_user_access_policies VALUES ('{member_uuid}', '{0}', 1);
                        INSERT INTO sm_group_access_policies VALUES ('{group_uuid}', '{0}', 1);",
                        project.0
                    ))
                })
                .await;
            living.unwrap();
            let rows = async |table: &str| {
                let query = format!("(SELECT COUNT(*) FROM {table})");
                conn.run(move |c| {
                    select(diesel::dsl::sql::<diesel::sql_types::BigInt>(&query)).get_result::<i64>(c).unwrap()
                })
                .await
            };
            // The official image deletes an organization: none of our new tables is part of that
            let uuid = gone.clone();
            conn.run(move |c| {
                c.batch_execute("PRAGMA foreign_keys = OFF").unwrap();
                diesel::delete(organizations::table.filter(organizations::uuid.eq(uuid))).execute(c).unwrap();
            })
            .await;
            assert!(!SmSwitch::is_on(&gone, &conn).await);
            assert_eq!(rows("sm_organizations").await, 2);
            // The sweep doesn't care about the switch
            SmSwitch::test_set(&kept, false, &conn).await;
            SmSwitch::test_set(&gone, false, &conn).await;

            sm_repair_at_start(&conn).await;
            for table in ["sm_organizations", "sm_projects", "sm_secrets", "sm_service_accounts"] {
                assert_eq!(rows(table).await, 1, "{table}");
            }
            for table in ["sm_user_access_policies", "sm_group_access_policies"] {
                assert_eq!(rows(table).await, 1, "{table}");
            }
            assert_eq!(decision(&kept, &conn).await, Some((false, None)));
        });
    }

    #[test]
    fn only_the_released_tables_refer_to_official_ones() {
        #[derive(diesel::QueryableByName)]
        struct Row {
            #[diesel(sql_type = diesel::sql_types::Text)]
            reference: String,
        }
        test_db::run(async |db| {
            let conn = db.conn();
            let references: Vec<Row> = conn
                .run(|c| {
                    diesel::sql_query(
                        "SELECT m.name || '.' || f.\"from\" AS reference
                        FROM sqlite_master AS m, pragma_foreign_key_list(m.name) AS f
                        WHERE m.type = 'table' AND m.name LIKE 'sm\\_%' ESCAPE '\\' AND f.\"table\" NOT LIKE 'sm\\_%' ESCAPE '\\'
                        ORDER BY 1",
                    )
                    .load(c)
                    .unwrap()
                })
                .await;
            let references: Vec<&str> = references.iter().map(|row| row.reference.as_str()).collect();
            assert_eq!(
                references,
                [
                    "sm_projects.org_uuid",
                    "sm_secret_links.cipher_uuid",
                    "sm_secrets.org_uuid",
                    "sm_service_accounts.org_uuid"
                ]
            );
        });
    }

    #[test]
    fn only_confirmed_admins_have_access_as_users() {
        test_db::run(async |db| {
            let conn = db.conn();
            let (own, other) = (org("own", &conn).await, org("other", &conn).await);
            let (own_project, other_project) = (project(&own, &conn).await, project(&other, &conn).await);

            for (email, atype, status, expected) in [
                ("owner@example.com", MembershipType::Owner, MembershipStatus::Confirmed, SmAccess::FULL),
                ("admin@example.com", MembershipType::Admin, MembershipStatus::Confirmed, SmAccess::FULL),
                ("user@example.com", MembershipType::User, MembershipStatus::Confirmed, SmAccess::NONE),
                ("manager@example.com", MembershipType::Manager, MembershipStatus::Confirmed, SmAccess::NONE),
                ("accepted@example.com", MembershipType::Admin, MembershipStatus::Accepted, SmAccess::NONE),
                ("revoked@example.com", MembershipType::Owner, MembershipStatus::Revoked, SmAccess::NONE),
            ] {
                let user = member(email, &own, atype, status, &conn).await;
                assert_eq!(user.access_to(&own, Some(&own_project), &conn).await, expected, "{email}");
                assert_eq!(user.access_to(&own, None, &conn).await, expected, "{email}");
                assert_eq!(user.is_admin_of(&own, &conn).await, expected == SmAccess::FULL, "{email}");
                // Never in an organization they aren't in
                assert_eq!(user.access_to(&other, Some(&other_project), &conn).await, SmAccess::NONE, "{email}");
                assert!(!user.is_admin_of(&other, &conn).await, "{email}");
            }
        });
    }

    #[test]
    fn machines_only_reach_granted_projects() {
        test_db::run(async |db| {
            let conn = db.conn();
            let (own, other) = (org("own", &conn).await, org("other", &conn).await);
            let (readable, writable, hidden) =
                (project(&own, &conn).await, project(&own, &conn).await, project(&own, &conn).await);
            let foreign = project(&other, &conn).await;

            // The grant for the foreign project must not exist, but even if it did, it must not work
            let (account, machine) =
                machine(&own, &[(&readable, false), (&writable, true), (&foreign, true)], &conn).await;

            assert_eq!(machine.access_to(&own, Some(&readable), &conn).await, READ);
            assert_eq!(machine.access_to(&own, Some(&writable), &conn).await, SmAccess::FULL);
            assert_eq!(machine.access_to(&own, Some(&hidden), &conn).await, SmAccess::NONE);
            assert_eq!(machine.access_to(&own, None, &conn).await, SmAccess::NONE);
            assert_eq!(machine.access_to(&other, Some(&foreign), &conn).await, SmAccess::NONE);
            assert_eq!(machine.access_to(&own, Some(&foreign), &conn).await, SmAccess::NONE);
            assert!(!machine.is_admin_of(&own, &conn).await);

            // Replacing the policies removes the old ones
            assert_eq!(replace_access(&account, &[], None, &conn).await, SmUpdate::Done);
            assert_eq!(machine.access_to(&own, Some(&readable), &conn).await, SmAccess::NONE);
        });
    }

    #[test]
    fn replacing_the_access_of_a_deleted_account_is_no_success() {
        test_db::run(async |db| {
            let conn = db.conn();
            let own = org("own", &conn).await;
            let project = project(&own, &conn).await;
            let (account, _) = machine(&own, &[(&project, false)], &conn).await;
            let policy = || SmAccessPolicy {
                service_account_uuid: account.clone(),
                project_uuid: project.clone(),
                can_write: true,
            };
            assert_eq!(replace_access(&account, &[policy()], None, &conn).await, SmUpdate::Done);

            let found = SmServiceAccount::find_by_uuid(&account, &conn).await.unwrap();
            assert_eq!(SmServiceAccount::delete(SmActor::Unchecked, &[found], &conn).await.unwrap().len(), 1);
            // An empty list has nothing to insert, so no foreign key would notice it
            for policies in [Vec::new(), vec![policy()]] {
                for known in [None, Some(access_version(&[policy()])), Some(access_version(&[]))] {
                    assert_eq!(replace_access(&account, &policies, known, &conn).await, SmUpdate::Gone);
                }
            }
            assert_eq!(granted(&account, &conn).await.len(), 0);
        });
    }

    #[test]
    fn outdated_access_does_not_come_back() {
        test_db::run(async |db| {
            let conn = db.conn();
            let own = org("own", &conn).await;
            let (first, second) = (project(&own, &conn).await, project(&own, &conn).await);
            let (account, _) = machine(&own, &[(&first, true), (&second, false)], &conn).await;
            let policy = |project: &SmProjectId, can_write| SmAccessPolicy {
                service_account_uuid: account.clone(),
                project_uuid: project.clone(),
                can_write,
            };
            let stored = async || granted(&account, &conn).await;
            let version = async || access_version(&stored().await);
            let replace = async |policies: &[SmAccessPolicy], known: &str| {
                replace_access(&account, policies, Some(known.to_owned()), &conn).await
            };

            // The order doesn't matter, everything else does
            let both = [policy(&first, true), policy(&second, false)];
            let opened = version().await;
            assert_eq!(opened, access_version(&both));
            assert_eq!(opened, access_version(&[both[1].clone(), both[0].clone()]));
            let others = [
                vec![],
                vec![policy(&first, true)],
                vec![policy(&second, false)],
                vec![policy(&first, false), policy(&second, false)],
                vec![policy(&first, false), policy(&second, true)],
                vec![policy(&first, true), policy(&second, true)],
            ];
            let versions: HashSet<_> = others.iter().map(|p| access_version(p)).collect();
            assert_eq!(versions.len(), others.len());
            assert!(!versions.contains(&opened));

            // One admin revokes the second project, another one still has both on the screen
            assert_eq!(replace(&both[..1], &opened).await, SmUpdate::Done);
            assert_eq!(replace(&both, &opened).await, SmUpdate::Conflict);
            assert_eq!(replace(&[], "").await, SmUpdate::Conflict);
            assert_eq!(version().await, access_version(&both[..1]));

            // The dialog renames the account first, which changes nothing about the access
            let current = version().await;
            let mut renamed = SmServiceAccount::find_by_uuid(&account, &conn).await.unwrap();
            assert!(renamed.rename(SmActor::Unchecked, "2.new".into(), &conn).await.unwrap());
            assert_eq!(replace(&[], &current).await, SmUpdate::Done);
            assert_eq!(version().await, access_version(&[]));
            assert_eq!(replace(&both[1..], &access_version(&[])).await, SmUpdate::Done);
            let found = SmServiceAccount::find_by_uuid(&account, &conn).await.unwrap();
            assert_eq!((found.name, found.updated_at), (renamed.name, renamed.updated_at));

            // Without a version as before
            assert_eq!(replace_access(&account, &both, None, &conn).await, SmUpdate::Done);
            assert_eq!(version().await, opened);

            // Deleting a project takes the access to it away too
            let deleted = SmProject::find_by_uuid(&second, &conn).await.unwrap();
            SmProject::delete(SmActor::Unchecked, &[deleted], &conn).await.unwrap();
            assert_eq!(replace(&both[..1], &opened).await, SmUpdate::Conflict);
        });
    }

    #[test]
    fn only_one_of_two_admins_replaces_the_same_access() {
        test_db::run(async |_| {
            let db = test_db::TestDb::on_disk();
            let (conn, other_conn) = (Arc::new(db.conn()), Arc::new(db.conn()));
            let own = org("own", &conn).await;
            let project = project(&own, &conn).await;
            let (account, _) = machine(&own, &[], &conn).await;
            let (one, two) = (admin_of(&own, &conn).await, admin_of(&own, &conn).await);
            let mut wins = [0; 2];
            for round in 0..ROUNDS {
                replace_access(&account, &[], None, &conn).await;
                let replace = |admin: &SmPrincipal, can_write: bool, conn: &Arc<DbConn>| {
                    let (admin, conn, account) = (admin.clone(), Arc::clone(conn), account.clone());
                    let policies = vec![SmAccessPolicy {
                        service_account_uuid: account.clone(),
                        project_uuid: project.clone(),
                        can_write,
                    }];
                    let known = Some(access_version(&[]));
                    async move {
                        let actor = SmActor::Of(&admin);
                        SmGrantedAccess::replace(actor, &account, policies, None, known, &conn).await.unwrap().is_ok()
                    }
                };
                let (a, b) = race(round, replace(&one, false, &conn), replace(&two, true, &other_conn));

                assert!(a != b, "Both won or both lost: {a}, {b}");
                let stored = granted(&account, &conn).await;
                assert_eq!(stored.iter().map(|p| p.can_write).collect::<Vec<_>>(), [b]);
                wins[usize::from(b)] += 1;
            }
            assert_both(wins, "first and second");
        });
    }

    #[test]
    fn tokens_check_secret_and_expiry_and_are_revoked_per_account() {
        test_db::run(async |db| {
            let conn = db.conn();
            let own = org("own", &conn).await;
            let (account, _) = machine(&own, &[], &conn).await;
            let (stranger, _) = machine(&own, &[], &conn).await;

            let new = |expires_at| SmAccessToken::new(account.clone(), "n".into(), "p".into(), "k".into(), expires_at);
            let (token, secret) = new(None);
            token.insert(SmActor::Unchecked, &conn).await.unwrap();
            assert!(token.check_client_secret(&secret));
            assert!(!token.check_client_secret("wrong"));
            assert!(!token.check_client_secret(""));
            assert!(!token.client_secret_hash.contains(&secret));
            assert!(!token.is_expired());

            let now = Utc::now().naive_utc();
            assert!(new(Some(now - TimeDelta::seconds(1))).0.is_expired());
            assert!(!new(Some(now + TimeDelta::hours(1))).0.is_expired());

            let (foreign, _) = SmAccessToken::new(stranger.clone(), "n".into(), "p".into(), "k".into(), None);
            foreign.insert(SmActor::Unchecked, &conn).await.unwrap();
            let own_id = HashSet::from([&token.uuid]);
            let mixed = HashSet::from([&token.uuid, &foreign.uuid]);
            let missing = SmAccessTokenId(get_uuid());
            let unknown = HashSet::from([&token.uuid, &missing]);

            // Another account can't revoke it, and one wrong id refuses all of them
            assert!(!SmAccessToken::revoke(SmActor::Unchecked, &own_id, &stranger, &conn).await.unwrap());
            assert!(!SmAccessToken::revoke(SmActor::Unchecked, &mixed, &account, &conn).await.unwrap());
            assert!(!SmAccessToken::revoke(SmActor::Unchecked, &unknown, &account, &conn).await.unwrap());
            assert!(SmAccessToken::find_by_uuid(&token.uuid, &conn).await.is_some());

            assert!(SmAccessToken::revoke(SmActor::Unchecked, &own_id, &account, &conn).await.unwrap());
            assert!(SmAccessToken::find_by_uuid(&token.uuid, &conn).await.is_none());
            assert!(SmAccessToken::find_by_uuid(&foreign.uuid, &conn).await.is_some());
            assert!(!SmAccessToken::revoke(SmActor::Unchecked, &own_id, &account, &conn).await.unwrap());
        });
    }

    /// The ids of everything in the tables, sorted.
    async fn all_ids(conn: &DbConn) -> Vec<String> {
        conn.run(|c| {
            let mut ids = Vec::new();
            ids.extend(sm_projects::table.select(sm_projects::uuid).load::<String>(c).unwrap());
            ids.extend(sm_secrets::table.select(sm_secrets::uuid).load::<String>(c).unwrap());
            ids.extend(sm_secret_versions::table.select(sm_secret_versions::uuid).load::<String>(c).unwrap());
            ids.extend(sm_service_accounts::table.select(sm_service_accounts::uuid).load::<String>(c).unwrap());
            ids.extend(sm_access_tokens::table.select(sm_access_tokens::uuid).load::<String>(c).unwrap());
            for policy in sm_access_policies::table.load::<SmAccessPolicy>(c).unwrap() {
                ids.push(format!("{}/{}", policy.service_account_uuid, policy.project_uuid));
            }
            ids.sort();
            ids
        })
        .await
    }

    #[test]
    fn deleting_an_organization_only_removes_its_own_data() {
        test_db::run(async |db| {
            let conn = db.conn();
            let (other, own) = (org("other", &conn).await, org("own", &conn).await);
            let mut others_ids = Vec::new();
            for org_uuid in [&other, &own] {
                let project = project(org_uuid, &conn).await;
                let active = secret(org_uuid, Some(&project), &conn).await;
                let trashed = secret(org_uuid, None, &conn).await;
                change_value(&active.uuid, "v2", &conn).await;
                change_value(&trashed.uuid, "v2", &conn).await;
                assert_eq!(SmSecret::trash(SmActor::Unchecked, &[trashed], &conn).await.unwrap().len(), 1);
                let (account, _) = machine(org_uuid, &[(&project, false)], &conn).await;
                let (token, _) = SmAccessToken::new(account.clone(), "n".into(), "p".into(), "k".into(), None);
                token.insert(SmActor::Unchecked, &conn).await.unwrap();
                let mut event = Event::new(EventType::SecretEdited as i32, None);
                event.org_uuid = Some(org_uuid.clone());
                event.secret_uuid = Some(active.uuid);
                event.save(&conn).await.unwrap();

                if org_uuid == &other {
                    others_ids = all_ids(&conn).await;
                    // Project, 2 secrets, 2 versions, account, 2 tokens and policy
                    assert_eq!(others_ids.len(), 9);
                }
            }
            assert_eq!(all_ids(&conn).await.len(), 18);

            let switched = async || {
                conn.run(|c| {
                    sm_organizations::table.select(sm_organizations::org_uuid).load::<OrganizationId>(c).unwrap()
                })
                .await
            };
            assert_eq!(switched().await.len(), 2);

            Organization::find_by_uuid(&own, &conn).await.unwrap().delete(&conn).await.unwrap();

            assert_eq!(all_ids(&conn).await, others_ids);
            assert_eq!(switched().await, std::slice::from_ref(&other));
            // Like all events in Vaultwarden, those of a deleted organization stay until the event cleanup
            let (start, end) = (Utc::now().naive_utc() - TimeDelta::hours(1), Utc::now().naive_utc());
            for org_uuid in [&own, &other] {
                let (events, _) = Event::find_secrets_manager_by_org(org_uuid, &start, &end, None, 200, &conn).await;
                assert_eq!(events.len(), 1);
            }

            // The cleanup of the official delete also works while it is off, and removes that decision too
            SmSwitch::test_set(&other, false, &conn).await;
            Organization::find_by_uuid(&other, &conn).await.unwrap().delete(&conn).await.unwrap();
            assert_eq!(all_ids(&conn).await.len(), 0);
            assert_eq!(switched().await, Vec::<OrganizationId>::new());
        });
    }

    #[test]
    fn a_machine_account_is_created_with_its_grants_or_not_at_all() {
        test_db::run(async |db| {
            let conn = db.conn();
            let own = org("own", &conn).await;
            let project = project(&own, &conn).await;
            let account = SmServiceAccount::new(own.clone(), "2.name".into());
            let policy = SmAccessPolicy {
                service_account_uuid: account.uuid.clone(),
                project_uuid: project.clone(),
                can_write: true,
            };

            // The second one violates the primary key
            assert!(account.insert(SmActor::Unchecked, &[policy.clone(), policy.clone()], &conn).await.is_err());
            assert!(SmServiceAccount::find_by_uuid(&account.uuid, &conn).await.is_none());
            assert!(SmAccessPolicy::find(&account.uuid, &project, &conn).await.is_none());

            account.insert(SmActor::Unchecked, &[policy], &conn).await.unwrap();
            assert!(SmServiceAccount::find_by_uuid(&account.uuid, &conn).await.is_some());
            assert!(SmAccessPolicy::find(&account.uuid, &project, &conn).await.unwrap().can_write);

            // Only its own ones are listed
            let (reader, _) = machine(&own, &[(&project, false)], &conn).await;
            for (account_uuid, can_write) in [(&account.uuid, true), (&reader, false)] {
                let listed = granted(account_uuid, &conn).await;
                assert_eq!(listed.len(), 1);
                assert!(listed[0].service_account_uuid == *account_uuid && listed[0].project_uuid == project);
                assert_eq!(listed[0].can_write, can_write);
            }
        });
    }

    #[test]
    fn an_error_in_a_bulk_delete_leaves_everything_as_it_was() {
        test_db::run(async |db| {
            let conn = db.conn();
            let own = org("own", &conn).await;
            let mut projects = Vec::new();
            let mut secrets = Vec::new();
            let mut accounts = Vec::new();
            for _ in 0..3 {
                let project = project(&own, &conn).await;
                secrets.push(secret(&own, Some(&project), &conn).await);
                let (account, _) = machine(&own, &[(&project, true)], &conn).await;
                projects.push(SmProject::find_by_uuid(&project, &conn).await.unwrap());
                accounts.push(SmServiceAccount::find_by_uuid(&account, &conn).await.unwrap());
            }
            let before = all_ids(&conn).await;

            // The database refuses the last one of each
            let sql = [
                ("sm_projects", "DELETE", projects[2].uuid.to_string()),
                ("sm_secrets", "UPDATE OF deleted_at", secrets[2].uuid.to_string()),
                ("sm_service_accounts", "DELETE", accounts[2].uuid.to_string()),
            ]
            .map(|(table, action, uuid)| {
                format!(
                    "CREATE TRIGGER fail_{table} BEFORE {action} ON {table} WHEN OLD.uuid = '{uuid}' \
                     BEGIN SELECT RAISE(ABORT, 'test'); END;"
                )
            })
            .concat();
            conn.run(move |c| c.batch_execute(&sql)).await.unwrap();

            assert!(SmSecret::trash(SmActor::Unchecked, &secrets, &conn).await.is_err());
            assert!(SmProject::delete(SmActor::Unchecked, &projects, &conn).await.is_err());
            assert!(SmServiceAccount::delete(SmActor::Unchecked, &accounts, &conn).await.is_err());

            assert_eq!(all_ids(&conn).await, before);
            assert_eq!(SmSecretInfo::find_by_org(&own, None, &conn).await.len(), 3);
            for (project, secret) in projects.iter().zip(&secrets) {
                let in_project = SmSecretInfo::find_by_org(&own, Some(&project.uuid), &conn).await;
                assert_eq!(in_project.iter().map(|s| &s.uuid).collect::<Vec<_>>(), [&secret.uuid]);
            }

            // Without the one which fails it works
            assert_eq!(SmSecret::trash(SmActor::Unchecked, &secrets[..2], &conn).await.unwrap().len(), 2);
            assert_eq!(SmProject::delete(SmActor::Unchecked, &projects[..2], &conn).await.unwrap().0.len(), 2);
            assert_eq!(SmServiceAccount::delete(SmActor::Unchecked, &accounts[..2], &conn).await.unwrap().len(), 2);
        });
    }

    const NO_VALUES: [String; 0] = [];

    async fn secret(org_uuid: &OrganizationId, project: Option<&SmProjectId>, conn: &DbConn) -> SmSecret {
        let secret = SmSecret::new(org_uuid.clone(), project.cloned(), "k".into(), "v".into(), "n".into());
        assert_eq!(secret.insert(SmActor::Unchecked, None, conn).await.unwrap(), SmUpdate::Done);
        secret
    }

    fn new_value(value: &str) -> SmSecretChange {
        SmSecretChange {
            value: Some(value.into()),
            ..SmSecretChange::default()
        }
    }

    async fn change(secret: &mut SmSecret, change: SmSecretChange, conn: &DbConn) -> SmUpdate {
        secret.update(SmActor::Unchecked, change, SmEditor::default(), conn).await.unwrap().0
    }

    async fn change_value(uuid: &SmSecretId, value: &str, conn: &DbConn) {
        let mut secret = SmSecret::find_by_uuid(uuid, conn).await.unwrap();
        assert_eq!(change(&mut secret, new_value(value), conn).await, SmUpdate::Done);
    }

    async fn versions(uuid: &SmSecretId, conn: &DbConn) -> Vec<String> {
        SmSecretVersion::find_by_secret(uuid, conn).await.into_iter().map(|v| v.value).collect()
    }

    #[test]
    fn a_member_or_a_foreign_machine_does_not_belong_to_the_organization() {
        test_db::run(async |db| {
            let conn = db.conn();
            let (own, other) = (org("own", &conn).await, org("other", &conn).await);
            let admin = member("a@example.com", &own, MembershipType::Admin, MembershipStatus::Confirmed, &conn).await;
            let user = member("u@example.com", &own, MembershipType::User, MembershipStatus::Confirmed, &conn).await;
            let (_, machine) = machine(&own, &[], &conn).await;
            for (principal, expected) in [(&admin, true), (&user, false), (&machine, true)] {
                assert_eq!(principal.belongs_to(&own, &conn).await, expected, "{principal:?}");
                assert!(!principal.belongs_to(&other, &conn).await, "{principal:?}");
            }
        });
    }

    #[test]
    fn the_trash_hides_a_secret_and_is_per_organization() {
        test_db::run(async |db| {
            let conn = db.conn();
            let (own, other) = (org("own", &conn).await, org("other", &conn).await);
            let project = project(&own, &conn).await;
            let (trashed, active) =
                (secret(&own, Some(&project), &conn).await, secret(&own, Some(&project), &conn).await);
            change_value(&trashed.uuid, "v2", &conn).await;
            let ids = HashSet::from([&trashed.uuid]);
            let trashed_ids = HashSet::from([trashed.uuid.clone()]);
            let empty = async |ids: &HashSet<&SmSecretId>, org_uuid: &OrganizationId, revision: NaiveDateTime| {
                let secrets = ids.iter().map(|id| (*id, revision)).collect();
                SmSecret::empty_trash(SmActor::Unchecked, &secrets, org_uuid, &conn).await.unwrap()
            };
            let revision =
                async || SmSecret::find_by_uuid(&trashed.uuid, &conn).await.map(|secret| secret.updated_at).unwrap();

            // It isn't in the trash, so there is nothing to restore or to delete for good
            assert!(!SmSecret::restore(SmActor::Unchecked, &ids, &own, &conn).await.unwrap());
            assert_eq!(empty(&ids, &own, revision().await).await, SmUpdate::Gone);
            assert!(SmSecret::find_by_uuid(&trashed.uuid, &conn).await.is_some());

            let to_trash = std::slice::from_ref(&trashed);
            assert_eq!(SmSecret::trash(SmActor::Unchecked, to_trash, &conn).await.unwrap(), trashed_ids);
            assert_eq!(SmSecret::trash(SmActor::Unchecked, to_trash, &conn).await.unwrap(), HashSet::new());
            assert!(SmSecret::find_by_uuid(&trashed.uuid, &conn).await.is_none());
            for only_project in [None, Some(&project)] {
                let listed = SmSecretInfo::find_by_org(&own, only_project, &conn).await;
                assert_eq!(listed.iter().map(|s| &s.uuid).collect::<Vec<_>>(), [&active.uuid]);
            }

            // Not for another organization, and not if one of them isn't in the trash or doesn't exist
            let with_active = HashSet::from([&trashed.uuid, &active.uuid]);
            let missing = SmSecretId(get_uuid());
            let with_unknown = HashSet::from([&trashed.uuid, &missing]);
            let revision = SmSecretInfo::find_trashed_by_org(&own, &conn).await[0].updated_at;
            for (ids, org_uuid) in [(&ids, &other), (&with_active, &own), (&with_unknown, &own)] {
                assert!(!SmSecret::restore(SmActor::Unchecked, ids, org_uuid, &conn).await.unwrap());
                assert_eq!(empty(ids, org_uuid, revision).await, SmUpdate::Gone);
                assert_eq!(SmSecretInfo::find_trashed_by_org(&own, &conn).await.len(), 1);
                assert_eq!(versions(&trashed.uuid, &conn).await, ["v"]);
                assert!(SmSecret::find_by_uuid(&active.uuid, &conn).await.is_some());
            }

            assert!(SmSecret::restore(SmActor::Unchecked, &ids, &own, &conn).await.unwrap());
            assert_eq!(SmSecret::find_by_uuid(&trashed.uuid, &conn).await.unwrap().value, "v2");
            assert_eq!(versions(&trashed.uuid, &conn).await, ["v"]);

            assert_eq!(SmSecret::trash(SmActor::Unchecked, to_trash, &conn).await.unwrap(), trashed_ids);
            // Neither when it was changed since then, not even in the smallest step
            let revision = SmSecretInfo::find_trashed_by_org(&own, &conn).await[0].updated_at;
            for other in [revision - TimeDelta::microseconds(1), revision + TimeDelta::microseconds(1)] {
                assert_eq!(empty(&ids, &own, other).await, SmUpdate::Conflict);
            }
            assert_eq!(SmSecretInfo::find_trashed_by_org(&own, &conn).await.len(), 1);
            assert_eq!(versions(&trashed.uuid, &conn).await, ["v"]);
            assert_eq!(empty(&ids, &own, revision).await, SmUpdate::Done);
            assert_eq!(SmSecretInfo::find_trashed_by_org(&own, &conn).await.len(), 0);
            assert_eq!(versions(&trashed.uuid, &conn).await, NO_VALUES);
            assert!(SmSecret::find_by_uuid(&active.uuid, &conn).await.is_some());
        });
    }

    #[test]
    fn a_replaced_value_becomes_a_version() {
        test_db::run(async |db| {
            let conn = db.conn();
            let own = org("own", &conn).await;
            let (mut own_secret, foreign) = (secret(&own, None, &conn).await, secret(&own, None, &conn).await);

            // A new name, or the same value again, is no new version
            let renamed = SmSecretChange {
                key: Some("k2".into()),
                ..SmSecretChange::default()
            };
            assert_eq!(change(&mut own_secret, renamed, &conn).await, SmUpdate::Done);
            assert_eq!(change(&mut own_secret, new_value("v"), &conn).await, SmUpdate::Unchanged);
            assert_eq!(versions(&own_secret.uuid, &conn).await, NO_VALUES);

            let (account, machine) = machine(&own, &[], &conn).await;
            let editor = machine.as_editor_in(&own, &conn).await;
            assert_eq!(
                own_secret.update(SmActor::Unchecked, new_value("v2"), editor, &conn).await.unwrap().0,
                SmUpdate::Done
            );
            let admin = member("a@example.com", &own, MembershipType::Admin, MembershipStatus::Confirmed, &conn).await;
            let editor = admin.as_editor_in(&own, &conn).await;
            assert_eq!(
                own_secret.update(SmActor::Unchecked, new_value("v3"), editor, &conn).await.unwrap().0,
                SmUpdate::Done
            );

            let stored = SmSecretVersion::find_by_secret(&own_secret.uuid, &conn).await;
            assert_eq!(stored.iter().map(|v| v.value.as_str()).collect::<Vec<_>>(), ["v2", "v"]);
            assert!(stored[0].editor_member_uuid.is_some() && stored[0].editor_service_account_uuid.is_none());
            assert!(stored[1].editor_member_uuid.is_none());
            assert_eq!(stored[1].editor_service_account_uuid.as_ref(), Some(&account));

            // A version only belongs to its own secret
            let version = &stored[0].uuid;
            assert!(SmSecretVersion::find_by_uuid_and_secret(version, &own_secret.uuid, &conn).await.is_some());
            assert!(SmSecretVersion::find_by_uuid_and_secret(version, &foreign.uuid, &conn).await.is_none());

            // Only the newest ones are kept
            for i in 0..12 {
                change_value(&own_secret.uuid, &format!("n{i}"), &conn).await;
            }
            let kept = versions(&own_secret.uuid, &conn).await;
            assert_eq!(kept.len(), CONFIG.sm_max_secret_versions() as usize);
            assert_eq!((kept[0].as_str(), kept[9].as_str()), ("n10", "n1"));
            assert_eq!(versions(&foreign.uuid, &conn).await, NO_VALUES);
        });
    }

    #[test]
    fn the_expiry_date_belongs_to_the_value() {
        test_db::run(async |db| {
            let conn = db.conn();
            let own = org("own", &conn).await;
            let mut loaded = secret(&own, None, &conn).await;
            let uuid = loaded.uuid.clone();
            let with_date = |value: &str, date: Option<&str>| SmSecretChange {
                expiry_date: date.map(str::to_owned),
                ..new_value(value)
            };
            let stored = async || SmSecret::find_by_uuid(&uuid, &conn).await.unwrap().expiry_date;
            let listed = async || SmSecretInfo::find_by_org(&own, None, &conn).await[0].expiry_date.clone();

            assert_eq!(change(&mut loaded, with_date("first", Some("d1")), &conn).await, SmUpdate::Done);
            assert_eq!((stored().await.as_deref(), listed().await.as_deref()), (Some("d1"), Some("d1")));
            // Without a value it stays
            let renamed = SmSecretChange {
                key: Some("k2".into()),
                ..SmSecretChange::default()
            };
            assert_eq!(change(&mut loaded, renamed, &conn).await, SmUpdate::Done);
            assert_eq!(stored().await.as_deref(), Some("d1"));
            // The old date is not about the new value
            assert_eq!(change(&mut loaded, new_value("second"), &conn).await, SmUpdate::Done);
            assert_eq!((stored().await, listed().await), (None, None));
            // Also the date alone is a change, but no new version
            assert_eq!(change(&mut loaded, with_date("second", Some("d2")), &conn).await, SmUpdate::Done);
            assert_eq!(change(&mut loaded, with_date("third", Some("d3")), &conn).await, SmUpdate::Done);

            let versions = SmSecretVersion::find_by_secret(&uuid, &conn).await;
            let versions: Vec<_> = versions.iter().map(|v| (v.value.as_str(), v.expiry_date.as_deref())).collect();
            assert_eq!(versions, [("second", Some("d2")), ("first", Some("d1")), ("v", None)]);
        });
    }

    #[test]
    fn two_clients_do_not_undo_each_others_change() {
        test_db::run(async |db| {
            let conn = db.conn();
            let own = org("own", &conn).await;
            let project = project(&own, &conn).await;
            let mut first = secret(&own, Some(&project), &conn).await;
            let mut second = SmSecret::find_by_uuid(&first.uuid, &conn).await.unwrap();
            let known = second.updated_at;

            // Different fields, both from the same copy: what is missing stays
            assert_eq!(change(&mut first, new_value("v2"), &conn).await, SmUpdate::Done);
            let note = SmSecretChange {
                note: Some("n2".into()),
                ..SmSecretChange::default()
            };
            assert_eq!(change(&mut second, note, &conn).await, SmUpdate::Done);
            assert_eq!((second.key.as_str(), second.value.as_str(), second.note.as_str()), ("k", "v2", "n2"));
            assert_eq!(second.project_uuid.as_ref(), Some(&project));
            assert!(known < first.updated_at && first.updated_at < second.updated_at);

            // Based on an old revision, this is refused and changes nothing
            let based_on = |last_known_revision| SmSecretChange {
                key: Some("k3".into()),
                value: Some("v3".into()),
                project: SmProjectChange::MoveTo(None),
                last_known_revision: Some(last_known_revision),
                ..SmSecretChange::default()
            };
            assert_eq!(change(&mut first, based_on(known), &conn).await, SmUpdate::Conflict);
            let stored = SmSecret::find_by_uuid(&first.uuid, &conn).await.unwrap();
            assert_eq!((stored.key.as_str(), stored.value.as_str(), stored.note.as_str()), ("k", "v2", "n2"));
            assert_eq!(stored.project_uuid.as_ref(), Some(&project));
            assert_eq!(stored.updated_at, second.updated_at);
            assert_eq!(versions(&first.uuid, &conn).await, ["v"]);

            // Based on the current one, as the client gets it, it works, and it leaves the project
            let current = crate::util::parse_date(&format_date(&stored.updated_at)).unwrap();
            assert_eq!(change(&mut first, based_on(current), &conn).await, SmUpdate::Done);
            let stored = SmSecret::find_by_uuid(&first.uuid, &conn).await.unwrap();
            assert_eq!((stored.key.as_str(), stored.value.as_str(), stored.note.as_str()), ("k3", "v3", "n2"));
            assert!(stored.project_uuid.is_none());
            assert_eq!(versions(&first.uuid, &conn).await, ["v2", "v"]);
        });
    }

    #[test]
    fn two_clients_can_change_a_secret_at_the_same_time() {
        const ROUNDS: usize = 40;

        test_db::run(async |_| {
            let db = test_db::TestDb::on_disk();
            let conn = db.conn();
            let own = org("own", &conn).await;
            let uuid = secret(&own, None, &conn).await.uuid;
            drop(conn);

            let start = Arc::new(tokio::sync::Barrier::new(2));
            let mut clients = tokio::task::JoinSet::new();
            for field in ["key", "value"] {
                let (conn, uuid, start) = (db.conn(), uuid.clone(), Arc::clone(&start));
                clients.spawn(async move {
                    for round in 0..ROUNDS {
                        // Both have loaded it before either of them changes it
                        let mut loaded = SmSecret::find_by_uuid(&uuid, &conn).await.unwrap();
                        start.wait().await;
                        let text = Some(format!("{field}{round}"));
                        let own_change = if field == "key" {
                            SmSecretChange {
                                key: text,
                                ..SmSecretChange::default()
                            }
                        } else {
                            SmSecretChange {
                                value: text,
                                ..SmSecretChange::default()
                            }
                        };
                        assert_eq!(change(&mut loaded, own_change, &conn).await, SmUpdate::Done, "{field}{round}");
                        start.wait().await;
                        let stored = SmSecret::find_by_uuid(&uuid, &conn).await.unwrap();
                        assert_eq!((stored.key, stored.value), (format!("key{round}"), format!("value{round}")));
                        start.wait().await;
                    }
                });
            }
            // The first one to finish, so that a failure isn't stuck behind the other one, which waits for it
            while let Some(client) = clients.join_next().await {
                client.unwrap();
            }

            let expected: Vec<String> = (ROUNDS - 11..ROUNDS - 1).rev().map(|round| format!("value{round}")).collect();
            assert_eq!(versions(&uuid, &db.conn()).await, expected);
        });
    }

    #[test]
    fn a_change_without_an_effect_keeps_the_revision() {
        test_db::run(async |db| {
            let conn = db.conn();
            let own = org("own", &conn).await;
            let project = project(&own, &conn).await;
            let mut loaded = secret(&own, Some(&project), &conn).await;
            let known = loaded.updated_at;
            let same = |last_known_revision| SmSecretChange {
                project: SmProjectChange::MoveTo(Some(project.clone())),
                key: Some("k".into()),
                value: Some("v".into()),
                note: Some("n".into()),
                last_known_revision,
                ..SmSecretChange::default()
            };

            for no_change in [SmSecretChange::default(), same(None), same(Some(known))] {
                assert_eq!(change(&mut loaded, no_change, &conn).await, SmUpdate::Unchanged);
                let stored = SmSecret::find_by_uuid(&loaded.uuid, &conn).await.unwrap();
                assert!(stored == loaded && stored.updated_at == known);
            }
            assert_eq!(versions(&loaded.uuid, &conn).await, NO_VALUES);

            // The client still has to know the current revision, if it names one
            let outdated = same(Some(known - TimeDelta::microseconds(1)));
            assert_eq!(change(&mut loaded, outdated, &conn).await, SmUpdate::Conflict);
        });
    }

    #[test]
    fn every_change_of_a_secret_raises_its_revision() {
        test_db::run(async |db| {
            let conn = db.conn();
            let own = org("own", &conn).await;
            let project = project(&own, &conn).await;
            let mut loaded = secret(&own, Some(&project), &conn).await;
            let (uuid, other) = (loaded.uuid.clone(), secret(&own, None, &conn).await);

            // The clock was ahead at the last change, so the time alone isn't later than before
            let ahead = Utc::now().naive_utc() + TimeDelta::hours(1);
            conn.run(|c| diesel::update(sm_secrets::table).set(sm_secrets::updated_at.eq(ahead)).execute(c))
                .await
                .unwrap();
            let revision = async || -> NaiveDateTime {
                let row = sm_secrets::table.filter(sm_secrets::uuid.eq(&uuid)).select(sm_secrets::updated_at);
                conn.run(move |c| row.first(c)).await.unwrap()
            };

            let mut known = ahead;
            for step in ["trash", "restore", "delete project"] {
                match step {
                    "trash" => {
                        assert_eq!(
                            SmSecret::trash(SmActor::Unchecked, std::slice::from_ref(&loaded), &conn)
                                .await
                                .unwrap()
                                .len(),
                            1
                        );
                    }
                    "restore" => {
                        assert!(
                            SmSecret::restore(SmActor::Unchecked, &HashSet::from([&uuid]), &own, &conn).await.unwrap()
                        );
                    }
                    _ => {
                        let projects = [SmProject::find_by_uuid(&project, &conn).await.unwrap()];
                        assert_eq!(SmProject::delete(SmActor::Unchecked, &projects, &conn).await.unwrap().0.len(), 1);
                    }
                }
                let raised = revision().await;
                assert!(format_date(&raised) > format_date(&known), "{step}");

                if step != "trash" {
                    loaded = SmSecret::find_by_uuid(&uuid, &conn).await.unwrap();
                    let mut outdated = new_value("late");
                    outdated.last_known_revision = Some(known);
                    assert_eq!(change(&mut loaded, outdated, &conn).await, SmUpdate::Conflict, "{step}");
                }
                known = raised;
            }

            // Not those of other secrets
            assert_eq!(SmSecret::find_by_uuid(&other.uuid, &conn).await.unwrap().updated_at, ahead);
        });
    }

    #[test]
    fn a_change_fails_if_the_secret_was_moved_or_trashed_since_the_access_check() {
        test_db::run(async |db| {
            let conn = db.conn();
            let own = org("own", &conn).await;
            let (granted, private) = (project(&own, &conn).await, project(&own, &conn).await);
            let moved_to = |project_uuid| SmSecretChange {
                project: SmProjectChange::MoveTo(project_uuid),
                ..SmSecretChange::default()
            };

            // What an admin does between the check and the write: move it, take it out of the project, or trash it
            for step in ["move", "unassign", "trash"] {
                let mut loaded = secret(&own, Some(&granted), &conn).await;
                if step == "trash" {
                    assert_eq!(
                        SmSecret::trash(SmActor::Unchecked, std::slice::from_ref(&loaded), &conn).await.unwrap().len(),
                        1
                    );
                } else {
                    let mut by_admin = SmSecret::find_by_uuid(&loaded.uuid, &conn).await.unwrap();
                    let target = (step == "move").then(|| private.clone());
                    assert_eq!(change(&mut by_admin, moved_to(target), &conn).await, SmUpdate::Done);
                }

                let mut by_machine = new_value("machine");
                by_machine.key = Some("machine".into());
                assert_eq!(change(&mut loaded, by_machine, &conn).await, SmUpdate::Gone, "{step}");
                assert_eq!(
                    SmSecret::trash(SmActor::Unchecked, std::slice::from_ref(&loaded), &conn).await.unwrap(),
                    HashSet::new()
                );
                assert_eq!(versions(&loaded.uuid, &conn).await, NO_VALUES, "{step}");

                if step == "trash" {
                    assert!(
                        SmSecret::restore(SmActor::Unchecked, &HashSet::from([&loaded.uuid]), &own, &conn)
                            .await
                            .unwrap()
                    );
                }
                let stored = SmSecret::find_by_uuid(&loaded.uuid, &conn).await.unwrap();
                assert_eq!((stored.value.as_str(), stored.key.as_str()), ("v", "k"), "{step}");
                assert_eq!(stored.project_uuid == loaded.project_uuid, step == "trash", "{step}");
            }

            // The other way round: checked without a project, and in one by now
            let loaded = secret(&own, None, &conn).await;
            let mut by_admin = SmSecret::find_by_uuid(&loaded.uuid, &conn).await.unwrap();
            assert_eq!(change(&mut by_admin, moved_to(Some(private)), &conn).await, SmUpdate::Done);
            assert_eq!(SmSecret::trash(SmActor::Unchecked, &[loaded], &conn).await.unwrap(), HashSet::new());
        });
    }

    #[test]
    fn deleting_a_project_leaves_its_secrets_to_the_admins() {
        test_db::run(async |db| {
            let conn = db.conn();
            let own = org("own", &conn).await;
            let (doomed, kept) = (project(&own, &conn).await, project(&own, &conn).await);
            let (secret, other) = (secret(&own, Some(&doomed), &conn).await, secret(&own, Some(&kept), &conn).await);
            let (account, machine) = machine(&own, &[(&doomed, true), (&kept, false)], &conn).await;

            let mut renamed = SmProject::find_by_uuid(&doomed, &conn).await.unwrap();
            assert!(renamed.rename(SmActor::Unchecked, "2.new".into(), &conn).await.unwrap());
            let mut outdated = SmProject::find_by_uuid(&doomed, &conn).await.unwrap();
            assert_eq!(SmProject::find_by_uuid(&doomed, &conn).await.unwrap().name, "2.new");
            assert_eq!(SmProject::find_by_uuid(&kept, &conn).await.unwrap().name, "2.name");

            assert_eq!(
                SmProject::delete(SmActor::Unchecked, &[renamed], &conn).await.unwrap().0,
                HashSet::from([doomed.clone()])
            );
            assert!(SmProject::find_by_uuid(&doomed, &conn).await.is_none());
            assert!(!outdated.rename(SmActor::Unchecked, "2.late".into(), &conn).await.unwrap());
            assert!(SmAccessPolicy::find(&account, &doomed, &conn).await.is_none());
            let orphan = SmSecret::find_by_uuid(&secret.uuid, &conn).await.unwrap();
            assert!(orphan.project_uuid.is_none());
            assert_eq!(machine.access_to(&own, None, &conn).await, SmAccess::NONE);

            // The other project is as before
            assert_eq!(machine.access_to(&own, Some(&kept), &conn).await, READ);
            assert_eq!(SmSecret::find_by_uuid(&other.uuid, &conn).await.unwrap().project_uuid, Some(kept));
        });
    }

    #[test]
    fn deleting_a_machine_account_removes_its_tokens_and_grants_only() {
        test_db::run(async |db| {
            let conn = db.conn();
            let own = org("own", &conn).await;
            let project = project(&own, &conn).await;
            let mut tokens = Vec::new();
            let mut accounts = Vec::new();
            for _ in 0..2 {
                let (account, _) = machine(&own, &[(&project, false)], &conn).await;
                let (token, _) = SmAccessToken::new(account.clone(), "n".into(), "p".into(), "k".into(), None);
                token.insert(SmActor::Unchecked, &conn).await.unwrap();
                tokens.push(token.uuid);
                accounts.push(account);
            }

            let mut doomed = SmServiceAccount::find_by_uuid(&accounts[0], &conn).await.unwrap();
            assert!(doomed.rename(SmActor::Unchecked, "2.new".into(), &conn).await.unwrap());
            let mut outdated = SmServiceAccount::find_by_uuid(&accounts[0], &conn).await.unwrap();
            assert_eq!(SmServiceAccount::find_by_uuid(&accounts[0], &conn).await.unwrap().name, "2.new");
            assert_eq!(
                SmServiceAccount::delete(SmActor::Unchecked, &[doomed], &conn).await.unwrap(),
                HashSet::from([accounts[0].clone()])
            );

            assert!(!outdated.rename(SmActor::Unchecked, "2.late".into(), &conn).await.unwrap());
            for (i, exists) in [(0, false), (1, true)] {
                assert_eq!(SmServiceAccount::find_by_uuid(&accounts[i], &conn).await.is_some(), exists);
                assert_eq!(SmAccessToken::find_by_uuid(&tokens[i], &conn).await.is_some(), exists);
                assert_eq!(SmAccessPolicy::find(&accounts[i], &project, &conn).await.is_some(), exists);
            }
        });
    }

    #[test]
    fn only_events_of_the_secrets_manager_are_listed() {
        test_db::run(async |db| {
            let conn = db.conn();
            let (own, other) = (org("own", &conn).await, org("other", &conn).await);
            let (account, _) = machine(&own, &[], &conn).await;
            let (stranger, _) = machine(&own, &[], &conn).await;
            let now = Utc::now().naive_utc();
            let minutes = |n| now - TimeDelta::minutes(n);

            for (event_type, org_uuid, service_account, age) in [
                (EventType::SecretRetrieved, &own, Some(&account), 3),
                (EventType::SecretEdited, &own, Some(&account), 2),
                (EventType::ServiceAccountDeleted, &own, Some(&stranger), 1),
                (EventType::SecretRetrieved, &own, Some(&account), 60),
                (EventType::ServiceAccountTokenCreated, &own, Some(&account), 8),
                (EventType::ServiceAccountTokenRevoked, &own, Some(&account), 7),
                (EventType::ServiceAccountAccessChanged, &own, Some(&account), 6),
                (EventType::ServiceAccountRenamed, &own, Some(&account), 5),
                // Not of the Secrets Manager
                (EventType::PolicyUpdated, &own, None, 1),
                (EventType::SendCreatedText, &own, None, 1),
                (EventType::SecretRetrieved, &other, Some(&account), 1),
            ] {
                let mut event = Event::new(event_type as i32, Some(minutes(age)));
                event.org_uuid = Some(org_uuid.clone());
                event.service_account_uuid = service_account.cloned();
                event.save(&conn).await.unwrap();
            }

            let types = |events: Vec<Event>| events.iter().map(|e| e.event_type).collect::<Vec<_>>();
            let start = minutes(10);
            let (all, next) = Event::find_secrets_manager_by_org(&own, &start, &now, None, 7, &conn).await;
            assert_eq!(types(all), [2305, 2102, 2100, 2493, 2492, 2491, 2490]);
            assert_eq!(next, None);
            let (page, next) = Event::find_secrets_manager_by_org(&own, &start, &now, None, 5, &conn).await;
            assert_eq!(types(page), [2305, 2102, 2100, 2493, 2492]);
            let (page, next) = Event::find_secrets_manager_by_org(&own, &start, &now, next, 5, &conn).await;
            assert_eq!(types(page), [2491, 2490]);
            assert_eq!(next, None);
        });
    }

    #[test]
    fn no_event_is_lost_between_pages() {
        test_db::run(async |db| {
            let conn = db.conn();
            let own = org("own", &conn).await;
            // Whole seconds, milliseconds, and differences the clients don't get to see
            let base = chrono::DateTime::from_timestamp(1_798_682_016, 0).unwrap().naive_utc();
            let mut all = HashSet::new();
            for (nanoseconds, count) in [(0, 9), (1, 1), (999, 4), (1000, 1), (500_000_000, 6), (500_000_001, 2)] {
                for _ in 0..count {
                    let date = base + TimeDelta::nanoseconds(nanoseconds);
                    let mut event = Event::new(EventType::SecretRetrieved as i32, Some(date));
                    event.org_uuid = Some(own.clone());
                    event.save(&conn).await.unwrap();
                    assert!(all.insert(event.uuid.clone()));
                }
            }
            let (start, end) = (base, base + TimeDelta::nanoseconds(500_000_001));

            for page_size in [1, 2, 3, 4, 7, 22, 23, 24] {
                let mut seen = HashSet::new();
                let mut dates = Vec::new();
                let mut position = None;
                for page in 1.. {
                    // The way over the client
                    let after =
                        position.as_ref().map(|p: &EventPosition| EventPosition::from_token(&p.to_token()).unwrap());
                    let (events, next) =
                        Event::find_secrets_manager_by_org(&own, &start, &end, after, page_size, &conn).await;
                    for event in events {
                        assert!(seen.insert(event.uuid), "twice, with pages of {page_size}");
                        dates.push(event.event_date);
                    }
                    if next.is_none() {
                        assert_eq!(page, all.len().div_ceil(page_size));
                        break;
                    }
                    position = next;
                }
                assert_eq!(seen, all, "pages of {page_size}");
                assert!(dates.is_sorted_by(|a, b| a >= b));
            }
        });
    }

    /// Runs both at the same time, on two threads of their own and two connections of one pool. Spawned tasks won't do:
    /// the one which is woken can wait in the queue of the other one's thread until that is done. Every round one of
    /// them starts a little later than the other, so that both orders and real overlaps happen.
    fn race<A: Send + 'static, B: Send + 'static>(
        round: u64,
        a: impl Future<Output = A> + Send + 'static,
        b: impl Future<Output = B> + Send + 'static,
    ) -> (A, B) {
        let start = Arc::new(std::sync::Barrier::new(2));
        let delay = std::time::Duration::from_micros((round / 2 % 10) * 60);
        let (delay_a, delay_b) = if round.is_multiple_of(2) {
            (delay, std::time::Duration::ZERO)
        } else {
            (std::time::Duration::ZERO, delay)
        };
        let (start_a, start_b) = (Arc::clone(&start), start);
        let (runtime_a, runtime_b) = (tokio::runtime::Handle::current(), tokio::runtime::Handle::current());
        let a = std::thread::spawn(move || {
            start_a.wait();
            std::thread::sleep(delay_a);
            runtime_a.block_on(a)
        });
        let b = std::thread::spawn(move || {
            start_b.wait();
            std::thread::sleep(delay_b);
            runtime_b.block_on(b)
        });
        (a.join().unwrap(), b.join().unwrap())
    }

    const ROUNDS: u64 = 200;

    /// A test which only ever saw one side hasn't tested the other one.
    fn assert_both(outcomes: [u64; 2], what: &str) {
        assert!(outcomes.iter().all(|count| *count > 0), "The race never happened, {what}: {outcomes:?}");
    }

    /// The stored decision: on or off, and by which membership.
    async fn decision(org_uuid: &OrganizationId, conn: &DbConn) -> Option<(bool, Option<MembershipId>)> {
        conn.run(move |conn| {
            sm_organizations::table
                .filter(sm_organizations::org_uuid.eq(org_uuid))
                .select((sm_organizations::enabled, sm_organizations::changed_by_member_uuid))
                .first(conn)
                .optional()
                .unwrap()
        })
        .await
    }

    #[test]
    fn the_start_switches_on_what_is_used_and_nothing_was_decided_about() {
        test_db::run(async |db| {
            let conn = db.conn();
            let mut orgs = Vec::new();
            for name in ["project", "trashed", "machine", "empty", "switched off"] {
                let organization = Organization::new(name.into(), "billing@example.com", None, None);
                organization.save(&conn).await.unwrap();
                orgs.push(organization.uuid);
            }
            let [with_project, with_trashed, with_machine, empty, off] = orgs.try_into().unwrap();
            // As after the released image, which knows no switch
            project(&with_project, &conn).await;
            let mut trashed = SmSecret::new(with_trashed.clone(), None, "2.k".into(), "2.v".into(), "2.n".into());
            trashed.deleted_at = Some(Utc::now().naive_utc());
            assert_eq!(trashed.insert(SmActor::Unchecked, None, &conn).await.unwrap(), SmUpdate::Done);
            let account = SmServiceAccount::new(with_machine.clone(), "2.name".into());
            assert!(account.insert(SmActor::Unchecked, &[], &conn).await.unwrap());
            project(&off, &conn).await;
            SmSwitch::test_set(&off, false, &conn).await;

            sm_repair_at_start(&conn).await;
            for org_uuid in [&with_project, &with_trashed, &with_machine] {
                assert_eq!(decision(org_uuid, &conn).await, Some((true, None)));
                assert!(SmSwitch::is_on(org_uuid, &conn).await);
            }
            assert_eq!(decision(&empty, &conn).await, None);
            assert!(!SmSwitch::is_on(&empty, &conn).await);
            assert_eq!(decision(&off, &conn).await, Some((false, None)));
            assert!(!SmSwitch::is_on(&off, &conn).await);
        });
    }

    #[test]
    fn every_decision_is_stored_and_only_a_change_has_an_event() {
        test_db::run(async |db| {
            let conn = db.conn();
            let organization = Organization::new("new".into(), "billing@example.com", None, None);
            organization.save(&conn).await.unwrap();
            let org_uuid = organization.uuid;
            let (owner, owner_member) = user_of(&org_uuid, &conn).await;
            let uuid = owner_member.clone();
            conn.run(move |c| {
                diesel::update(users_organizations::table.filter(users_organizations::uuid.eq(uuid)))
                    .set(users_organizations::atype.eq(MembershipType::Owner as i32))
                    .execute(c)
                    .unwrap()
            })
            .await;
            let started = Utc::now().naive_utc();
            let set = async |enabled: bool| {
                let mut event = Event::new(EventType::SecretsManagerSwitched as i32, None);
                event.org_uuid = Some(org_uuid.clone());
                // Built before the lock was there, which the stored date must not show
                event.event_date = NaiveDateTime::default();
                let switched = SmSwitch::set(&owner, &org_uuid, enabled, Some(event), &conn).await.unwrap();
                (matches!(switched, SmSwitched::Done(_)), Event::count_by_org(&org_uuid, &conn).await)
            };
            let by_owner = |enabled: bool| Some((enabled, Some(owner_member.clone())));

            assert_eq!(decision(&org_uuid, &conn).await, None);
            assert_eq!(set(false).await, (false, 0));
            assert_eq!(decision(&org_uuid, &conn).await, by_owner(false));
            assert_eq!(set(false).await, (false, 0));
            assert_eq!(set(true).await, (true, 1));
            assert_eq!(decision(&org_uuid, &conn).await, by_owner(true));
            assert_eq!(set(true).await, (false, 1));
            assert_eq!(set(false).await, (true, 2));
            assert_eq!(decision(&org_uuid, &conn).await, by_owner(false));
            let dates: Vec<NaiveDateTime> = conn.run(|c| event::table.select(event::event_date).load(c).unwrap()).await;
            assert!(dates.iter().all(|date| *date >= started), "{dates:?}");
            // A new value for one which was stored stays that way at the next start
            project(&org_uuid, &conn).await;
            sm_repair_at_start(&conn).await;
            assert_eq!(decision(&org_uuid, &conn).await, by_owner(false));
        });
    }

    /// A read while an Owner switches off: it finishes, with its event before that of the switch, or hands out nothing and
    /// has no event.
    #[test]
    fn a_read_during_a_switch_off_has_its_event_first_or_gets_nothing() {
        test_db::run_with_env(&[("ORG_EVENTS_ENABLED", "true")], async |_| {
            let db = test_db::TestDb::on_disk();
            let (conn, other_conn) = (Arc::new(db.conn()), Arc::new(db.conn()));
            let own = org("own", &conn).await;
            let project = project(&own, &conn).await;
            let stored = secret(&own, Some(&project), &conn).await;
            let (_, machine) = machine(&own, &[(&project, false)], &conn).await;
            let (owner, owner_member) = user_of(&own, &conn).await;
            conn.run(move |c| {
                diesel::update(users_organizations::table.filter(users_organizations::uuid.eq(owner_member)))
                    .set(users_organizations::atype.eq(MembershipType::Owner as i32))
                    .execute(c)
                    .unwrap()
            })
            .await;

            let (read_type, switch_type) =
                (EventType::SecretRetrieved as i32, EventType::SecretsManagerSwitched as i32);
            let mut outcomes = [0; 2];
            for round in 0..ROUNDS {
                SmSwitch::test_set(&own, true, &conn).await;
                conn.run(|c| diesel::delete(event::table).execute(c)).await.unwrap();
                let (reader_conn, switcher_conn) = (Arc::clone(&conn), Arc::clone(&other_conn));
                let (reader, uuid, org_uuid) = (machine.clone(), stored.uuid.clone(), own.clone());
                let reading = async move {
                    let event_of = |secret: &SmSecret| {
                        let mut event = Event::new(EventType::SecretRetrieved as i32, None);
                        event.org_uuid = Some(secret.org_uuid.clone());
                        Some(event)
                    };
                    SmSecretRead::load(&reader, &uuid, false, event_of, &reader_conn).await.unwrap().is_some()
                };
                let owner = owner.clone();
                let switching = async move {
                    let mut event = Event::new(EventType::SecretsManagerSwitched as i32, None);
                    event.org_uuid = Some(org_uuid.clone());
                    SmSwitch::set(&owner, &org_uuid, false, Some(event), &switcher_conn).await.unwrap()
                };
                let (is_read, switched) = race(round, reading, switching);

                assert!(matches!(switched, SmSwitched::Done(_)));
                let events: Vec<i32> = conn
                    .run(|c| {
                        event::table
                            .order(diesel::dsl::sql::<diesel::sql_types::BigInt>("rowid"))
                            .select(event::event_type)
                            .load(c)
                            .unwrap()
                    })
                    .await;
                if is_read {
                    assert_eq!(events, [read_type, switch_type], "round {round}");
                } else {
                    assert_eq!(events, [switch_type], "round {round}");
                }
                outcomes[usize::from(is_read)] += 1;
            }
            assert_both(outcomes, "read");
        });
    }

    async fn admin_of(org_uuid: &OrganizationId, conn: &DbConn) -> SmPrincipal {
        SmPrincipal::User(test_db::member(conn, org_uuid, MembershipType::Admin, &[]).await.1.user_uuid)
    }

    /// A confirmed User of the organization.
    async fn user_of(org_uuid: &OrganizationId, conn: &DbConn) -> (SmPrincipal, MembershipId) {
        let member = test_db::member(conn, org_uuid, MembershipType::User, &[]).await.1;
        (SmPrincipal::User(member.user_uuid), member.uuid)
    }

    async fn full_project(uuid: &SmProjectId, conn: &DbConn) -> SmProject {
        SmProject::find_by_uuid(uuid, conn).await.unwrap()
    }

    async fn set_entries(project: &SmProject, entries: &[(&MembershipId, bool)], conn: &DbConn) {
        let access = SmProjectAccess {
            entries: entries.iter().map(|(id, write)| (SmSubject::Member((*id).clone()), *write)).collect(),
        };
        access.replace(SmActor::Unchecked, project, None, HashMap::new(), |_| None, conn).await.unwrap().unwrap();
    }

    #[test]
    fn a_move_never_happens_after_the_access_was_taken_away() {
        test_db::run(async |_| {
            let db = test_db::TestDb::on_disk();
            let (conn, other_conn) = (Arc::new(db.conn()), Arc::new(db.conn()));
            let own = org("own", &conn).await;
            let (from, to) = (project(&own, &conn).await, project(&own, &conn).await);
            let target = full_project(&to, &conn).await;
            let (member, member_id) = user_of(&own, &conn).await;
            let (admin, _) = {
                let admin = test_db::member(&conn, &own, MembershipType::Admin, &[]).await.1;
                (SmPrincipal::User(admin.user_uuid), admin.uuid)
            };
            set_entries(&full_project(&from, &conn).await, &[(&member_id, true)], &conn).await;
            let secret = secret(&own, Some(&from), &conn).await;
            // No write moves the secret into a project which the member can't write at that moment
            let guard = format!(
                "CREATE TRIGGER guard AFTER UPDATE OF project_uuid ON sm_secrets \
                 WHEN NEW.project_uuid = '{to}' AND OLD.project_uuid IS NOT NEW.project_uuid AND NOT EXISTS \
                 (SELECT 1 FROM sm_user_access_policies WHERE project_uuid = '{to}' AND can_write) \
                 BEGIN SELECT RAISE(ABORT, 'moved without access'); END;"
            );
            conn.run(move |c| c.batch_execute(&guard)).await.unwrap();

            let mut outcomes = [0; 2];
            for round in 0..ROUNDS {
                let mut stored = SmSecret::find_by_uuid(&secret.uuid, &conn).await.unwrap();
                if stored.project_uuid.as_ref() != Some(&from) {
                    let back = SmSecretChange {
                        project: SmProjectChange::MoveTo(Some(from.clone())),
                        ..SmSecretChange::default()
                    };
                    assert_eq!(change(&mut stored, back, &conn).await, SmUpdate::Done);
                }
                set_entries(&target, &[(&member_id, true)], &conn).await;

                let (mover_conn, revoker_conn) = (Arc::clone(&conn), Arc::clone(&other_conn));
                let (member, admin, to_here) = (member.clone(), admin.clone(), to.clone());
                let project = full_project(&to, &conn).await;
                let moving = async move {
                    let change = SmSecretChange {
                        project: SmProjectChange::MoveTo(Some(to_here)),
                        ..SmSecretChange::default()
                    };
                    let actor = SmActor::Of(&member);
                    stored.update(actor, change, SmEditor::default(), &mover_conn).await.unwrap().0
                };
                let revoking = async move {
                    let nobody = SmProjectAccess::default();
                    let actor = SmActor::Of(&admin);
                    nobody.replace(actor, &project, None, HashMap::new(), |_| None, &revoker_conn).await.unwrap()
                };
                let (moved, revoked) = race(round, moving, revoking);

                assert!(revoked.is_ok(), "{revoked:?}");
                let now = SmSecret::find_by_uuid(&secret.uuid, &conn).await.unwrap().project_uuid.unwrap();
                match moved {
                    SmUpdate::Done => assert_eq!(now, to),
                    SmUpdate::Gone => assert_eq!(now, from),
                    other => panic!("{other:?}"),
                }
                outcomes[usize::from(moved == SmUpdate::Done)] += 1;
            }
            assert_both(outcomes, "refused and moved");
        });
    }

    /// Two Admins save what they made of the same dialog, with the event of each change.
    #[test]
    fn one_of_two_replacements_of_the_entries_wins() {
        test_db::run(async |_| {
            let db = test_db::TestDb::on_disk();
            let (conn, other_conn) = (Arc::new(db.conn()), Arc::new(db.conn()));
            let own = org("own", &conn).await;
            let uuid = project(&own, &conn).await;
            let project = full_project(&uuid, &conn).await;
            let (_, first) = user_of(&own, &conn).await;
            let (_, second) = user_of(&own, &conn).await;
            let (one, two) = (admin_of(&own, &conn).await, admin_of(&own, &conn).await);

            let mut wins = [0; 2];
            for round in 0..ROUNDS {
                set_entries(&project, &[], &conn).await;
                conn.run(|c| diesel::delete(event::table).execute(c)).await.unwrap();
                let known = SmProjectAccess::default().version();
                let replace = |admin: &SmPrincipal, member: &MembershipId, conn: &Arc<DbConn>| {
                    let access = SmProjectAccess {
                        entries: HashMap::from([(SmSubject::Member(member.clone()), true)]),
                    };
                    let (admin, conn, known, uuid) = (admin.clone(), Arc::clone(conn), known.clone(), uuid.clone());
                    async move {
                        let project = full_project(&uuid, &conn).await;
                        let event_of = |subject: &SmSubject| {
                            let mut event = Event::new(EventType::ProjectAccessChanged as i32, None);
                            event.project_uuid = Some(project.uuid.clone());
                            event.org_uuid = Some(project.org_uuid.clone());
                            if let SmSubject::Member(member) = subject {
                                event.org_user_uuid = Some(member.clone());
                            }
                            Some(event)
                        };
                        let actor = SmActor::Of(&admin);
                        let result = access
                            .replace(actor, &project, Some(known), HashMap::new(), event_of, &conn)
                            .await
                            .unwrap();
                        (access, result.map(|_| ()))
                    }
                };
                let (a, b) = race(round, replace(&one, &first, &conn), replace(&two, &second, &other_conn));

                let (winner, loser) = if a.1.is_ok() {
                    (a, b)
                } else {
                    (b, a)
                };
                assert_eq!((winner.1, loser.1), (Ok(()), Err(SmUpdate::Conflict)));
                assert_eq!(SmProjectAccess::find(&project, &conn).await, winner.0);
                // Only the change which happened is logged
                let logged: Vec<Option<MembershipId>> =
                    conn.run(|c| event::table.select(event::org_user_uuid).load(c)).await.unwrap();
                let changed: Vec<Option<MembershipId>> = winner
                    .0
                    .entries
                    .keys()
                    .map(|subject| match subject {
                        SmSubject::Member(member) => Some(member.clone()),
                        SmSubject::Group(_) => None,
                    })
                    .collect();
                assert_eq!(logged, changed);
                wins[usize::from(winner.0.entries.contains_key(&SmSubject::Member(second.clone())))] += 1;
            }
            assert_both(wins, "first and second");
        });
    }

    #[test]
    fn a_machine_writes_nothing_after_its_token_was_revoked() {
        test_db::run(async |_| {
            let db = test_db::TestDb::on_disk();
            let (conn, other_conn) = (Arc::new(db.conn()), Arc::new(db.conn()));
            let own = org("own", &conn).await;
            let project = project(&own, &conn).await;
            let (account, _) = machine(&own, &[(&project, true)], &conn).await;
            // No write of the machine account is stored while it has no token
            conn.run(|c| {
                c.batch_execute(
                    "CREATE TRIGGER guard_update AFTER UPDATE ON sm_secrets \
                     WHEN (NEW.value IS NOT OLD.value OR NEW.deleted_at IS NOT OLD.deleted_at) \
                         AND NOT EXISTS (SELECT 1 FROM sm_access_tokens) \
                     BEGIN SELECT RAISE(ABORT, 'written without a token'); END;
                     CREATE TRIGGER guard_insert AFTER INSERT ON sm_secrets \
                     WHEN NEW.value = 'machine' AND NOT EXISTS (SELECT 1 FROM sm_access_tokens) \
                     BEGIN SELECT RAISE(ABORT, 'written without a token'); END;",
                )
            })
            .await
            .unwrap();

            let mut outcomes = [[0; 2]; 3];
            for round in 0..ROUNDS * 3 {
                let kind = usize::try_from(round % 3).unwrap();
                // Without the others, the token of the round is the only one
                conn.run(|c| diesel::delete(sm_access_tokens::table).execute(c)).await.unwrap();
                let machine = SmPrincipal::test_machine(&account, &own, &conn).await;
                let SmPrincipal::Machine {
                    access_token_uuid: token,
                    ..
                } = &machine
                else {
                    unreachable!()
                };
                let (token, account_uuid) = (token.clone(), account.clone());
                let mut stored = secret(&own, Some(&project), &conn).await;
                let new = SmSecret::new(own.clone(), Some(project.clone()), "k".into(), "machine".into(), "n".into());
                let new_uuid = new.uuid.clone();
                let uuid = stored.uuid.clone();

                let (writer_conn, revoker_conn) = (Arc::clone(&conn), Arc::clone(&other_conn));
                let writing = async move {
                    let actor = SmActor::Of(&machine);
                    match kind {
                        0 => stored.update(actor, new_value("machine"), SmEditor::default(), &writer_conn).await.map(
                            |(result, _)| {
                                result == SmUpdate::Done || {
                                    assert_eq!(result, SmUpdate::Unauthorized);
                                    false
                                }
                            },
                        ),
                        1 => new.insert(actor, None, &writer_conn).await.map(|result| {
                            result == SmUpdate::Done || {
                                assert_eq!(result, SmUpdate::Unauthorized);
                                false
                            }
                        }),
                        _ => SmSecret::trash(actor, std::slice::from_ref(&stored), &writer_conn).await.map(|trashed| {
                            assert_eq!(trashed.len(), 1);
                            true
                        }),
                    }
                };
                let revoking = async move {
                    let tokens = HashSet::from([&token]);
                    SmAccessToken::revoke(SmActor::Unchecked, &tokens, &account_uuid, &revoker_conn).await.unwrap()
                };
                let (written, revoked) = race(round, writing, revoking);

                assert!(revoked);
                let written = match written {
                    Ok(written) => written,
                    // Only the trash refuses with an error
                    Err(e) => {
                        assert_eq!((kind, e.get_code(), e.message()), (2, 401, SM_TOKEN_GONE), "{e:#?}");
                        false
                    }
                };
                let now = SmSecret::find_by_uuid(&uuid, &conn).await;
                match kind {
                    0 => assert_eq!(now.unwrap().value == "machine", written),
                    1 => assert_eq!(SmSecret::find_by_uuid(&new_uuid, &conn).await.is_some(), written),
                    _ => assert_eq!(now.is_none(), written),
                }
                outcomes[kind][usize::from(written)] += 1;
            }
            for (outcomes, what) in outcomes.into_iter().zip(["update", "insert", "trash"]) {
                assert_both(outcomes, what);
            }
        });
    }
}
