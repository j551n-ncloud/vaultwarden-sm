//! Connects a secret of the Secrets Manager to one value of a vault entry (cipher), so that both can stay in sync.
//!
//! The server can't read either value. It only compares dates, the clients do the rest. What the state of a connection
//! is, and what a machine account may get from the entry or change in it, is decided in [`SmConnection::status`] only.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Datelike, NaiveDateTime, SecondsFormat, TimeDelta, Utc};
use diesel::{
    dsl::{exists, not, select},
    prelude::*,
    result::Error as DieselError,
};
use serde_json::{Value, json};

use crate::{
    db::{
        DbConn, DbConnInner,
        schema::{
            ciphers, sm_access_policies, sm_personal_links, sm_secret_links, sm_secrets, sm_service_accounts,
            users_organizations,
        },
    },
    util::{JsonMap, format_date, is_valid_symmetric_encrypted_string, lcase_first, parse_date},
};

use super::{
    CipherId, Membership, MembershipId, OrganizationId, UserId,
    cipher::is_blob_value,
    secrets_manager::{SmEditor, SmProjectId, SmSecretId, SmServiceAccountId, SmUpdate, or_log},
    sm_db::{sm_is_mysql, sm_is_sqlite, sm_lock_cipher, sm_next_statement_read_committed},
};

const LOGIN: i32 = 1;
const SSH_KEY: i32 = 5;

/// The value of the entry a secret is connected to.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum SmLinkField {
    Password,
    Username,
    Notes,
    /// Of an SSH key
    PrivateKey,
    /// With a name the server can't read
    Custom,
}

impl SmLinkField {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Username => "username",
            Self::Notes => "notes",
            Self::PrivateKey => "privateKey",
            Self::Custom => "custom",
        }
    }

    pub fn exists_in(self, cipher_type: i32) -> bool {
        match self {
            Self::Password | Self::Username => cipher_type == LOGIN,
            Self::PrivateKey => cipher_type == SSH_KEY,
            Self::Notes | Self::Custom => true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Identifiable, Queryable, Selectable, Insertable)]
#[diesel(table_name = sm_secret_links)]
#[diesel(primary_key(secret_uuid))]
pub struct SmSecretLink {
    secret_uuid: SmSecretId,
    cipher_uuid: CipherId,
    field: String,
    field_name: Option<String>,
    /// A person decided that the two values stay different
    kept_different: bool,
    /// The `updated_at` of the cipher at the last sync
    known_updated_at: NaiveDateTime,
    /// The `passwordRevisionDate` of the cipher at the last sync, in milliseconds
    known_password_date: Option<NaiveDateTime>,
    /// The last change of the secret's value since the last sync, and who made it
    secret_changed_at: Option<NaiveDateTime>,
    secret_changed_by_service_account_uuid: Option<SmServiceAccountId>,
    secret_changed_by_member_uuid: Option<MembershipId>,
    /// For a connection to a personal entry: the membership it was made for. It counts for no other one.
    owner_member_uuid: Option<MembershipId>,
}

/// Which membership a connection to a personal entry was made for, `None` if it never counts. Stored on its own, since
/// the released image of this fork rewrites connections without their `owner_member_uuid`, see [`SmSecretLink::repair`].
/// It stays when the entry is shared into the organization, so that one which was left behind stays so. The start of the
/// server removes it then if its user left the organization, who can't have shared it after that.
#[derive(Clone, Queryable, Selectable, Insertable)]
#[diesel(table_name = sm_personal_links)]
pub struct SmPersonalLink {
    secret_uuid: SmSecretId,
    cipher_uuid: CipherId,
    /// Whose entry it was then, which the entry itself doesn't tell anymore once it is shared
    user_uuid: UserId,
    member_uuid: Option<MembershipId>,
}

diesel::alias!(users_organizations as made_by: MadeBy);

/// What a connection needs of a cipher.
#[derive(Clone, Queryable, Selectable)]
#[diesel(table_name = ciphers)]
pub struct SmLinkedCipher {
    uuid: CipherId,
    updated_at: NaiveDateTime,
    organization_uuid: Option<OrganizationId>,
    /// Of a personal entry
    user_uuid: Option<UserId>,
    key: Option<String>,
    atype: i32,
    data: String,
    notes: Option<String>,
    deleted_at: Option<NaiveDateTime>,
}

#[derive(Queryable)]
pub struct SmConnection {
    link: SmSecretLink,
    cipher: SmLinkedCipher,
    /// Of the person whose own entry it is, in the organization of the secret
    owner: Option<Membership>,
    /// If the entry is or was a personal one
    record: Option<SmPersonalLink>,
    /// The membership of the record, while it exists
    maker: Option<MembershipId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum SmLinkState {
    Synced,
    VaultChanged,
    SecretChanged,
    BothChanged,
}

#[derive(Debug, PartialEq, Eq)]
pub struct SmLinkStatus {
    pub state: SmLinkState,
    entry_touched: bool,
    /// Whether the state is about the password itself. Otherwise it is about any change of the entry.
    password_date_known: bool,
    entry_in_trash: bool,
    /// `None` if nothing of the entry is for machine accounts
    pub vault_entry: Option<SmVaultEntry>,
}

/// All that a machine account may get to know of a vault entry: the one value a person has connected, the key which wraps
/// it, and the revision.
#[derive(Debug, PartialEq, Eq)]
pub struct SmVaultEntry {
    value: Option<String>,
    key: Option<String>,
    revision: NaiveDateTime,
    /// Whether the state allows a machine account to change it. It must be allowed to as well.
    changeable: bool,
}

/// What a person wants to connect a secret to, or to confirm as in sync. The caller checks the access to the cipher.
#[derive(Clone)]
pub struct SmLinkRequest {
    pub cipher_uuid: CipherId,
    pub field: SmLinkField,
    pub field_name: Option<String>,
    /// Of the cipher the person has seen
    pub cipher_revision: NaiveDateTime,
    pub kept_different: bool,
}

/// The new value of a secret for its vault entry too, encrypted with the key of that entry.
#[derive(Clone)]
pub struct SmVaultPassword {
    pub password: String,
    /// Of the cipher the machine account has seen
    pub last_known_revision: NaiveDateTime,
}

/// For the revision of a cipher which the web vault sends back. In milliseconds, JavaScript has no more.
fn is_same_revision(a: NaiveDateTime, b: NaiveDateTime) -> bool {
    a.and_utc().timestamp_millis() == b.and_utc().timestamp_millis()
}

/// For the revision which a machine account sends back exactly as [`format_date`] has written it.
fn is_exact_revision(a: NaiveDateTime, b: NaiveDateTime) -> bool {
    a.and_utc().timestamp_micros() == b.and_utc().timestamp_micros()
}

/// Now, but always a later millisecond than before, even if the clock isn't.
fn later_than(previous: Option<NaiveDateTime>) -> NaiveDateTime {
    let now = Utc::now().naive_utc();
    // A client can have sent any date, the last ones have no later one which can be stored
    previous.filter(|p| p.year() < 9999).map_or(now, |p| now.max(p + TimeDelta::milliseconds(1)))
}

fn in_milliseconds(date: NaiveDateTime) -> NaiveDateTime {
    DateTime::from_timestamp_millis(date.and_utc().timestamp_millis()).unwrap_or_default().naive_utc()
}

/// Old entries have keys in PascalCase. If there are both, this is the one the clients get, see
/// `convert_json_key_lcase_first`.
fn get<'a>(object: &'a JsonMap, name: &str) -> Option<&'a Value> {
    object.iter().rfind(|(key, _)| is_key(key, name)).map(|(_, value)| value)
}

fn is_key(key: &str, name: &str) -> bool {
    lcase_first(key.to_owned()) == name
}

/// In milliseconds, since clients send it back like that. The clients get the start of 1970 for one that isn't valid.
/// A year which MySQL can't store counts as no date, on every database.
fn password_date(login: &JsonMap) -> Option<NaiveDateTime> {
    let date = get(login, "passwordRevisionDate")?.as_str()?;
    match parse_date(date) {
        Some(date) if !(1000..=9999).contains(&date.year()) => None,
        date => Some(in_milliseconds(date.unwrap_or_default())),
    }
}

/// The `password_history` of MySQL and MariaDB is a `TEXT`, which takes no more bytes.
const MYSQL_MAX_HISTORY: usize = 65_535;

/// Leaves as many of the newest entries of the history as fit into `max` bytes, so that the database cuts nothing
/// silently. Returns `false` if not even the newest one fits.
fn fit_history(history: &mut Option<String>, max: usize) -> bool {
    let Some(text) = history else {
        return true;
    };
    if text.len() <= max {
        return true;
    }
    let Ok(Value::Array(mut entries)) = serde_json::from_str(text) else {
        return false;
    };
    // The newest is the first
    while entries.len() > 1 {
        entries.pop();
        let shorter = Value::Array(entries.clone()).to_string();
        if shorter.len() <= max {
            *text = shorter;
            return true;
        }
    }
    false
}

/// The `data` and `password_history` of a login with a new password.
fn with_new_password(
    mut login: JsonMap,
    history: Option<String>,
    password: String,
    password_date: NaiveDateTime,
) -> (String, Option<String>) {
    /// As many as the clients keep
    const MAX_HISTORY: usize = 5;

    let old = get(&login, "password").and_then(Value::as_str).filter(|old| !old.is_empty()).map(str::to_owned);
    let history = if let Some(old) = old {
        // Entries without a password are never sent to the clients, and a history which can't be read neither. Those
        // must not push out others, or keep the old password from being saved.
        let mut entries = match history.and_then(|history| serde_json::from_str(&history).ok()) {
            Some(Value::Array(entries)) => entries,
            _ => Vec::new(),
        };
        entries.retain(|e| e.as_object().and_then(|e| get(e, "password")).is_some_and(Value::is_string));
        entries.insert(0, json!({"password": old, "lastUsedDate": format_date(&Utc::now().naive_utc())}));
        entries.truncate(MAX_HISTORY);
        Some(Value::Array(entries).to_string())
    } else {
        history
    };

    login.retain(|key, _| !is_key(key, "password") && !is_key(key, "passwordRevisionDate"));
    login.insert("password".to_owned(), Value::String(password));
    let date = password_date.and_utc().to_rfc3339_opts(SecondsFormat::Millis, true);
    login.insert("passwordRevisionDate".to_owned(), Value::String(date));
    (Value::Object(login).to_string(), history)
}

impl SmLinkedCipher {
    /// `None` for data the server can't read.
    fn data(&self) -> Option<JsonMap> {
        match serde_json::from_str(&self.data) {
            Ok(data) if is_blob_value(&data) => None,
            Ok(Value::Object(data)) => Some(data),
            _ => None,
        }
    }

    /// The data of a login, `None` also for other types.
    fn login(&self) -> Option<JsonMap> {
        self.data().filter(|_| self.atype == LOGIN)
    }

    /// What the entry has now where the secret is connected to. Only encrypted strings, so that nothing else ever leaves
    /// the vault. Never a custom field: the server can't read the names, so it can't tell one from another.
    fn connected_value(&self, link: &SmSecretLink, data: &JsonMap) -> Option<String> {
        let encrypted = |value: Option<&Value>| {
            value.and_then(Value::as_str).filter(|v| is_valid_symmetric_encrypted_string(v)).map(str::to_owned)
        };
        let of_type = |atype, name| encrypted(get(data, name).filter(|_| self.atype == atype));
        match link.field.as_str() {
            "password" => of_type(LOGIN, "password"),
            "username" => of_type(LOGIN, "username"),
            "privateKey" => of_type(SSH_KEY, "privateKey"),
            "notes" => self.notes.clone().filter(|notes| is_valid_symmetric_encrypted_string(notes)),
            _ => None,
        }
    }

    fn find(uuid: &CipherId, conn: &mut DbConnInner) -> Result<Option<Self>, DieselError> {
        let found: Option<Self> =
            ciphers::table.filter(ciphers::uuid.eq(uuid)).select(Self::as_select()).first(conn).optional()?;
        // The database may ignore case
        Ok(found.filter(|cipher| cipher.uuid == *uuid))
    }
}

impl SmLinkStatus {
    /// Whether the vault has something newer.
    pub fn is_outdated(&self) -> bool {
        matches!(self.state, SmLinkState::VaultChanged | SmLinkState::BothChanged)
    }
}

impl SmVaultEntry {
    /// `may_write` is whether the machine account may write the secret and has the switch to change the vault.
    pub fn to_json(&self, may_write: bool) -> Value {
        let may_change = may_write && self.changeable;
        if self.value.is_none() && !may_change {
            return Value::Null;
        }
        json!({
            "value": self.value,
            "key": self.key,
            "mayChange": may_change,
            "revisionDate": format_date(&self.revision),
        })
    }
}

/// The connections of secrets, as [`SmConnection`].
macro_rules! connections {
    () => {
        sm_secret_links::table
            .inner_join(sm_secrets::table.on(sm_secrets::uuid.eq(sm_secret_links::secret_uuid)))
            .inner_join(ciphers::table.on(ciphers::uuid.eq(sm_secret_links::cipher_uuid)))
            .left_join(
                users_organizations::table.on(users_organizations::org_uuid
                    .eq(sm_secrets::org_uuid)
                    .and(users_organizations::user_uuid.nullable().eq(ciphers::user_uuid))),
            )
            .left_join(
                sm_personal_links::table.on(sm_personal_links::secret_uuid
                    .eq(sm_secret_links::secret_uuid)
                    .and(sm_personal_links::cipher_uuid.eq(sm_secret_links::cipher_uuid))),
            )
            .left_join(
                made_by.on(made_by
                    .field(users_organizations::uuid)
                    .nullable()
                    .eq(sm_personal_links::member_uuid)
                    .and(made_by.field(users_organizations::org_uuid).eq(sm_secrets::org_uuid))),
            )
            .select((
                SmSecretLink::as_select(),
                SmLinkedCipher::as_select(),
                users_organizations::all_columns.nullable(),
                Option::<SmPersonalLink>::as_select(),
                made_by.field(users_organizations::uuid).nullable(),
            ))
    };
}

impl SmConnection {
    /// The one place which decides the state, and what machine accounts may get of the entry or change in it.
    ///
    /// `None` if the connection doesn't count, then it has to look like there is none: the entry is in another
    /// organization, or belongs to somebody who isn't an Owner or Admin anymore. The others would see it when that person
    /// changes a password. It stays stored, the person can get the role back. A connection to a personal entry also never
    /// counts for another membership than the one it was made for, so not after that person left and joined again.
    pub fn status(&self, secret_org: &OrganizationId) -> Option<SmLinkStatus> {
        let Self {
            link,
            cipher,
            owner,
            record,
            maker,
        } = self;
        // Made for a membership which is gone, or for none, while the entry was a personal one: sharing the entry into
        // the organization later does not bring such a connection back
        let is_left_behind = record.is_some() && maker.is_none();
        let is_in_same_org = cipher.organization_uuid.as_ref() == Some(secret_org) && !is_left_behind;
        let is_own_of_admin = cipher.organization_uuid.is_none()
            && owner.as_ref().is_some_and(|owner| {
                owner.is_secrets_manager_admin() && link.owner_member_uuid.as_ref() == Some(&owner.uuid)
            });
        if !is_in_same_org && !is_own_of_admin {
            return None;
        }

        let login = cipher.login();
        let is_password = link.field == SmLinkField::Password.as_str();
        let password_date_known = is_password && login.is_some();
        let entry_touched = cipher.updated_at != link.known_updated_at;
        let entry_in_trash = cipher.deleted_at.is_some();

        // An earlier date than the known one, or none anymore: an old copy of the entry was saved over a newer one.
        // Neither side is right for sure then.
        let (vault_newer, went_back) = match &login {
            _ if entry_in_trash => (false, false),
            Some(login) if is_password => {
                let date = password_date(login);
                (date != link.known_password_date, date < link.known_password_date)
            }
            _ => (entry_touched, false),
        };
        let state = match (vault_newer, link.secret_changed_at.is_some() || went_back) {
            (false, false) => SmLinkState::Synced,
            (true, false) => SmLinkState::VaultChanged,
            (false, true) => SmLinkState::SecretChanged,
            (true, true) => SmLinkState::BothChanged,
        };

        // The server only knows the date of the whole entry for other fields, so after a person kept both sides
        // different, this could be the very value they have rejected
        let has_new_value = state == SmLinkState::VaultChanged && (is_password || !link.kept_different);
        let vault_entry = cipher.data().filter(|_| is_in_same_org && !entry_in_trash).map(|data| {
            SmVaultEntry {
                value: has_new_value.then(|| cipher.connected_value(link, &data)).flatten(),
                key: cipher.key.clone().filter(|key| !key.is_empty()),
                revision: cipher.updated_at,
                // Only ever a password. If a person kept the vault different from the secret, a person is asked about
                // the next value as well
                changeable: is_password
                    && cipher.atype == LOGIN
                    && !link.kept_different
                    && matches!(state, SmLinkState::Synced | SmLinkState::SecretChanged),
            }
        });
        Some(SmLinkStatus {
            state,
            entry_touched,
            password_date_known,
            entry_in_trash,
            vault_entry,
        })
    }

    /// For persons. Machine accounts don't get to know which entry it is.
    pub fn to_json(&self, status: &SmLinkStatus) -> Value {
        let link = &self.link;
        json!({
            "cipherId": link.cipher_uuid,
            "field": link.field,
            "fieldName": link.field_name,
            "keptDifferent": link.kept_different,
            "state": status.state,
            "entryTouched": status.entry_touched,
            "passwordDateKnown": status.password_date_known,
            "entryInTrash": status.entry_in_trash,
            "secretChangedDate": link.secret_changed_at.as_ref().map(format_date),
            "secretChangedByServiceAccountId": link.secret_changed_by_service_account_uuid,
            "secretChangedByOrganizationUserId": link.secret_changed_by_member_uuid,
        })
    }

    #[cfg(test)]
    pub async fn find_by_secret(secret_uuid: &SmSecretId, conn: &DbConn) -> Option<Self> {
        conn.run(move |conn| Self::find(secret_uuid, conn).expect("Error loading the connection of a secret")).await
    }

    /// Of the secrets in the organization, or only in one of its projects.
    pub(super) fn find_by_org_in(
        org_uuid: &OrganizationId,
        only_project: Option<&SmProjectId>,
        conn: &mut DbConnInner,
    ) -> Result<HashMap<SmSecretId, Self>, DieselError> {
        let connections = connections!().filter(sm_secrets::org_uuid.eq(org_uuid));
        let connections: Vec<Self> = match only_project {
            Some(project_uuid) => connections.filter(sm_secrets::project_uuid.eq(project_uuid)).load(conn)?,
            None => connections.load(conn)?,
        };
        Ok(connections.into_iter().map(|connection| (connection.link.secret_uuid.clone(), connection)).collect())
    }

    #[cfg(test)]
    pub async fn find_by_org(
        org_uuid: &OrganizationId,
        only_project: Option<&SmProjectId>,
        conn: &DbConn,
    ) -> HashMap<SmSecretId, Self> {
        conn.run(move |conn| Self::find_by_org_in(org_uuid, only_project, conn).unwrap()).await
    }

    pub(super) fn find(secret_uuid: &SmSecretId, conn: &mut DbConnInner) -> Result<Option<Self>, DieselError> {
        connections!().filter(sm_secret_links::secret_uuid.eq(secret_uuid)).first(conn).optional()
    }

    /// Whether it is about the same value, however it is synced.
    pub(super) fn is_to_same_value(&self, other: &SmSecretLink) -> bool {
        let link = &self.link;
        (&link.cipher_uuid, &link.field, &link.field_name, &link.owner_member_uuid)
            == (&other.cipher_uuid, &other.field, &other.field_name, &other.owner_member_uuid)
    }

    /// The secret has a new value which the entry doesn't have.
    pub(super) fn store_secret_change(
        self,
        date: NaiveDateTime,
        editor: &SmEditor,
        conn: &mut DbConnInner,
    ) -> Result<(), DieselError> {
        SmSecretLink {
            secret_changed_at: Some(date),
            secret_changed_by_service_account_uuid: editor.service_account_uuid.clone(),
            secret_changed_by_member_uuid: editor.member_uuid.clone(),
            ..self.link
        }
        .store(conn)
    }

    /// Changes the password of the entry for a machine account, if all of this allows it right now. The caller has
    /// checked that it may write the secret, and is in a write transaction. Returns the entry if it was changed, the
    /// caller then has to tell its users about it after the commit. [`SmUpdate::EntryConflict`] if the entry was saved
    /// or deleted since it was read here: nothing of it is changed then.
    pub(super) fn change_vault(
        &self,
        secret_org: &OrganizationId,
        service_account_uuid: &SmServiceAccountId,
        change: SmVaultPassword,
        conn: &mut DbConnInner,
    ) -> Result<Result<Option<CipherId>, SmUpdate>, DieselError> {
        let cipher = &self.cipher;
        let vault_entry = self.status(secret_org).and_then(|status| status.vault_entry);
        if !vault_entry.is_some_and(|entry| entry.changeable)
            || !is_exact_revision(cipher.updated_at, change.last_known_revision)
        {
            return Ok(Ok(None));
        }
        let allowed: Option<bool> = sm_service_accounts::table
            .filter(sm_service_accounts::uuid.eq(service_account_uuid))
            .filter(sm_service_accounts::org_uuid.eq(secret_org))
            .select(sm_service_accounts::may_change_vault)
            .first(conn)
            .optional()?;
        let (Some(true), Some(login)) = (allowed, cipher.login()) else {
            return Ok(Ok(None));
        };
        // Whoever reads another secret with the same password would get the new one as well
        let writable = sm_access_policies::table
            .filter(sm_access_policies::service_account_uuid.eq(service_account_uuid))
            .filter(sm_access_policies::can_write.eq(true))
            .select(sm_access_policies::project_uuid.nullable());
        let is_in_other_projects: bool = select(exists(
            sm_secret_links::table
                .inner_join(sm_secrets::table.on(sm_secrets::uuid.eq(sm_secret_links::secret_uuid)))
                .filter(sm_secret_links::cipher_uuid.eq(&cipher.uuid))
                .filter(sm_secret_links::field.eq(&self.link.field))
                .filter(sm_secrets::org_uuid.eq(secret_org))
                .filter(sm_secrets::project_uuid.is_null().or(not(sm_secrets::project_uuid.eq_any(writable)))),
        ))
        .get_result(conn)?;
        if is_in_other_projects {
            return Ok(Ok(None));
        }

        let row = ciphers::table.filter(ciphers::uuid.eq(&cipher.uuid));
        let current: Option<(NaiveDateTime, Option<String>)> =
            row.select((ciphers::updated_at, ciphers::password_history)).first(conn).optional()?;
        let Some((_, history)) = current.filter(|(updated_at, _)| *updated_at == cipher.updated_at) else {
            return Ok(Err(SmUpdate::EntryConflict));
        };
        // Later than the one before, so that saving an old copy of the entry over it is always noticed
        let password_date = in_milliseconds(later_than(password_date(&login)));
        let updated_at = later_than(Some(cipher.updated_at));
        let (data, mut history) = with_new_password(login, history, change.password, password_date);
        if sm_is_mysql(conn) && !fit_history(&mut history, MYSQL_MAX_HISTORY) {
            return Ok(Err(SmUpdate::EntryTooLarge));
        }
        let changes =
            (ciphers::data.eq(data), ciphers::password_history.eq(history), ciphers::updated_at.eq(updated_at));
        // The official server saves without our lock, so the write itself compares the revision once more. SQLite has
        // one writer at a time, which is us.
        let written = if sm_is_sqlite(conn) {
            diesel::update(row).set(changes).execute(conn)?
        } else {
            diesel::update(row.filter(ciphers::updated_at.eq(cipher.updated_at))).set(changes).execute(conn)?
        };
        if written != 1 {
            return Ok(Err(SmUpdate::EntryConflict));
        }

        // Not the new `updated_at`: the server can't know whether both got the same value, so the web vault compares them
        SmSecretLink {
            known_password_date: Some(password_date),
            secret_changed_at: None,
            secret_changed_by_service_account_uuid: None,
            secret_changed_by_member_uuid: None,
            ..self.link.clone()
        }
        .store(conn)?;
        Ok(Ok(Some(cipher.uuid.clone())))
    }
}

impl SmSecretLink {
    /// In sync with the cipher as it is now. In a write transaction which has locked the cipher before.
    pub(super) fn new(
        secret_uuid: &SmSecretId,
        secret_org: &OrganizationId,
        request: SmLinkRequest,
        conn: &mut DbConnInner,
    ) -> Result<Result<Self, SmUpdate>, DieselError> {
        let cipher = SmLinkedCipher::find(&request.cipher_uuid, conn)?;
        let Some(cipher) = cipher.filter(|cipher| cipher.deleted_at.is_none()) else {
            return Ok(Err(SmUpdate::Gone));
        };
        if !is_same_revision(cipher.updated_at, request.cipher_revision) {
            return Ok(Err(SmUpdate::EntryConflict));
        }
        let owner_member_uuid = match &cipher.user_uuid {
            Some(user_uuid) if cipher.organization_uuid.is_none() => users_organizations::table
                .filter(users_organizations::user_uuid.eq(user_uuid))
                .filter(users_organizations::org_uuid.eq(secret_org))
                .select(users_organizations::uuid)
                .first(conn)
                .optional()?,
            _ => None,
        };
        Ok(Ok(Self {
            owner_member_uuid,
            secret_uuid: secret_uuid.clone(),
            cipher_uuid: request.cipher_uuid,
            field: request.field.as_str().to_owned(),
            field_name: request.field_name,
            kept_different: request.kept_different,
            known_updated_at: cipher.updated_at,
            known_password_date: cipher.login().as_ref().and_then(password_date),
            secret_changed_at: None,
            secret_changed_by_service_account_uuid: None,
            secret_changed_by_member_uuid: None,
        }))
    }

    /// [`Self::store`] for a connection which a person has just made or confirmed, with its record.
    pub(super) fn connect(&self, conn: &mut DbConnInner) -> Result<(), DieselError> {
        self.store(conn)?;
        SmPersonalLink::forget(&self.secret_uuid, conn)?;
        let owner: Option<Option<UserId>> = ciphers::table
            .filter(ciphers::uuid.eq(&self.cipher_uuid))
            .filter(ciphers::organization_uuid.is_null())
            .select(ciphers::user_uuid)
            .first(conn)
            .optional()?;
        if let Some(Some(user_uuid)) = owner {
            SmPersonalLink {
                secret_uuid: self.secret_uuid.clone(),
                cipher_uuid: self.cipher_uuid.clone(),
                user_uuid,
                member_uuid: self.owner_member_uuid.clone(),
            }
            .insert(conn)?;
        }
        Ok(())
    }

    /// Removes the connection of a secret with its record. Returns whether there was one.
    pub(super) fn disconnect(secret_uuid: &SmSecretId, conn: &mut DbConnInner) -> Result<bool, DieselError> {
        SmPersonalLink::forget(secret_uuid, conn)?;
        Self::delete(secret_uuid, conn)
    }

    /// Instead of the one the secret had.
    pub(super) fn store(&self, conn: &mut DbConnInner) -> Result<(), DieselError> {
        Self::delete(&self.secret_uuid, conn)?;
        diesel::insert_into(sm_secret_links::table).values(self).execute(conn)?;
        Ok(())
    }

    /// The entry which the secret is connected to.
    pub(super) fn cipher_of(secret_uuid: &SmSecretId, conn: &mut DbConnInner) -> QueryResult<Option<CipherId>> {
        sm_secret_links::table
            .filter(sm_secret_links::secret_uuid.eq(secret_uuid))
            .select(sm_secret_links::cipher_uuid)
            .first(conn)
            .optional()
    }

    /// Whether the secret has a connection, also one which doesn't count, see [`SmConnection::status`]. Not one to an
    /// entry which is gone: no foreign key removes it, so it can be left behind.
    pub(super) fn is_stored(secret_uuid: &SmSecretId, conn: &mut DbConnInner) -> Result<bool, DieselError> {
        let links =
            sm_secret_links::table.inner_join(ciphers::table.on(ciphers::uuid.eq(sm_secret_links::cipher_uuid)));
        select(exists(links.filter(sm_secret_links::secret_uuid.eq(secret_uuid)))).get_result(conn)
    }

    /// The secrets of the organization for which [`Self::is_stored`].
    pub(super) fn secrets_in_org(
        org_uuid: &OrganizationId,
        conn: &mut DbConnInner,
    ) -> Result<HashSet<SmSecretId>, DieselError> {
        let secrets = sm_secrets::table.filter(sm_secrets::org_uuid.eq(org_uuid)).select(sm_secrets::uuid);
        let uuids: Vec<SmSecretId> = sm_secret_links::table
            .inner_join(ciphers::table.on(ciphers::uuid.eq(sm_secret_links::cipher_uuid)))
            .filter(sm_secret_links::secret_uuid.eq_any(secrets))
            .select(sm_secret_links::secret_uuid)
            .load(conn)?;
        Ok(uuids.into_iter().collect())
    }

    /// Returns whether there was one.
    pub(super) fn delete(secret_uuid: &SmSecretId, conn: &mut DbConnInner) -> Result<bool, DieselError> {
        diesel::delete(sm_secret_links::table.filter(sm_secret_links::secret_uuid.eq(secret_uuid)))
            .execute(conn)
            .map(|count| count > 0)
    }

    /// For entries which are deleted for good. Explicit, since not every connection enforces the foreign keys.
    ///
    /// After the deletion in the password manager, and outside of its transactions: an error is only logged. Each entry
    /// on its own, so that one which fails doesn't keep the connections of the others.
    pub(super) async fn delete_all_by_ciphers(cipher_uuids: &[CipherId], conn: &DbConn) {
        conn.run(move |conn| {
            for cipher_uuid in cipher_uuids {
                sm_next_statement_read_committed(conn);
                let deleted =
                    diesel::delete(sm_secret_links::table.filter(sm_secret_links::cipher_uuid.eq(cipher_uuid)))
                        .execute(conn);
                or_log(deleted, "Disconnecting secrets from an entry");
                sm_next_statement_read_committed(conn);
                let forgotten =
                    diesel::delete(sm_personal_links::table.filter(sm_personal_links::cipher_uuid.eq(cipher_uuid)))
                        .execute(conn);
                or_log(forgotten, "Disconnecting secrets from an entry");
            }
        })
        .await;
    }

    /// For somebody who leaves the organization for good. A connection which only doesn't count for a while, see
    /// [`SmConnection::status`], would be back with a later membership, and with it the password they have by then.
    ///
    /// Only those made for the membership which is gone: this runs after the removal is committed, and the same person
    /// can have joined again and connected an entry anew by then.
    pub(super) fn delete_all_to_personal_entries(
        member_uuid: &MembershipId,
        org_uuid: &OrganizationId,
        user_uuid: &UserId,
        conn: &mut DbConnInner,
    ) {
        let secrets = sm_secrets::table.filter(sm_secrets::org_uuid.eq(org_uuid)).select(sm_secrets::uuid);
        let entries = ciphers::table.filter(ciphers::user_uuid.eq(user_uuid)).select(ciphers::uuid);
        // It asks a table of the official project, without a lock there
        sm_next_statement_read_committed(conn);
        let deleted = diesel::delete(
            sm_secret_links::table
                .filter(sm_secret_links::owner_member_uuid.eq(member_uuid))
                .filter(sm_secret_links::secret_uuid.eq_any(secrets))
                .filter(sm_secret_links::cipher_uuid.eq_any(entries)),
        )
        .execute(conn);
        // Also the records of entries which were shared in the meantime, whose connections stay. Without this step a
        // connection which could not be removed keeps its record, and so never counts again.
        if deleted.is_ok() {
            sm_next_statement_read_committed(conn);
            let forgotten =
                diesel::delete(sm_personal_links::table.filter(sm_personal_links::member_uuid.eq(member_uuid)))
                    .execute(conn);
            or_log(forgotten, "Forgetting the connections of a member");
        }
        or_log(deleted, "Disconnecting secrets from the entries of a person");
    }
}

impl SmSecretLink {
    /// At each start: the released image of this fork, which knows nothing of `owner_member_uuid`, may have rewritten
    /// connections to personal entries, or made new ones. One with a record gets its membership again while that one
    /// exists. One without a record gets the membership which the person has now, and without one never counts.
    pub(super) fn repair(conn: &mut DbConnInner) -> QueryResult<()> {
        let links: Vec<(Self, OrganizationId, Option<UserId>)> = sm_secret_links::table
            .inner_join(sm_secrets::table.on(sm_secrets::uuid.eq(sm_secret_links::secret_uuid)))
            .inner_join(ciphers::table.on(ciphers::uuid.eq(sm_secret_links::cipher_uuid)))
            .filter(ciphers::organization_uuid.is_null())
            .filter(sm_secret_links::owner_member_uuid.is_null())
            .select((Self::as_select(), sm_secrets::org_uuid, ciphers::user_uuid))
            .load(conn)?;
        for (link, org_uuid, user_uuid) in links {
            let Some(user_uuid) = user_uuid else {
                continue;
            };
            let members = users_organizations::table
                .filter(users_organizations::user_uuid.eq(&user_uuid))
                .filter(users_organizations::org_uuid.eq(&org_uuid))
                .select(users_organizations::uuid);
            sm_lock_cipher(conn, &link.cipher_uuid)?;
            let record: Option<SmPersonalLink> = sm_personal_links::table
                .filter(sm_personal_links::secret_uuid.eq(&link.secret_uuid))
                .filter(sm_personal_links::cipher_uuid.eq(&link.cipher_uuid))
                .select(SmPersonalLink::as_select())
                .first(conn)
                .optional()?;
            let current: Option<MembershipId> = members.first(conn).optional()?;
            let member_uuid = if let Some(record) = record {
                // For that membership or never
                record.member_uuid.filter(|member| current.as_ref() == Some(member))
            } else {
                SmPersonalLink::forget(&link.secret_uuid, conn)?;
                SmPersonalLink {
                    secret_uuid: link.secret_uuid.clone(),
                    cipher_uuid: link.cipher_uuid.clone(),
                    user_uuid: user_uuid.clone(),
                    member_uuid: current.clone(),
                }
                .insert(conn)?;
                current
            };
            diesel::update(sm_secret_links::table.filter(sm_secret_links::secret_uuid.eq(&link.secret_uuid)))
                .set(sm_secret_links::owner_member_uuid.eq(member_uuid))
                .execute(conn)?;
        }
        Ok(())
    }
}

impl SmPersonalLink {
    fn insert(&self, conn: &mut DbConnInner) -> Result<(), DieselError> {
        diesel::insert_into(sm_personal_links::table).values(self).execute(conn)?;
        Ok(())
    }

    fn forget(secret_uuid: &SmSecretId, conn: &mut DbConnInner) -> Result<(), DieselError> {
        diesel::delete(sm_personal_links::table.filter(sm_personal_links::secret_uuid.eq(secret_uuid)))
            .execute(conn)?;
        Ok(())
    }
}

#[cfg(all(test, sqlite))]
mod tests {
    use std::sync::Arc;

    use diesel::connection::SimpleConnection;

    use super::*;
    use crate::db::{
        models::{
            Cipher, MembershipStatus, MembershipType, Organization, SmAccessPolicy, SmActor, SmGrantedAccess,
            SmLinkChange, SmProject, SmSecret, SmSecretChange, SmSecretInfo, SmSecretVersion, SmServiceAccount,
            SmSwitch, User, sm_repair_at_start,
        },
        test_db,
    };

    const BASE: &str = "2026-12-31T01:02:03.004Z";
    const LATER: &str = "2026-12-31T01:02:03.005Z";
    const EARLIER: &str = "2026-12-31T01:02:03.003Z";

    fn date(text: &str) -> NaiveDateTime {
        parse_date(text).unwrap()
    }

    /// Of the form the server expects from the clients.
    fn encrypted(text: &str) -> String {
        let part = |text: String| data_encoding::BASE64.encode(text.as_bytes());
        format!("2.{}|{}|{}", part("i".repeat(16)), part(format!("{text:16}")), part("m".repeat(32)))
    }

    fn login(password: &str, password_date: Option<&str>) -> String {
        json!({
            "username": encrypted("user"),
            "password": encrypted(password),
            "passwordRevisionDate": password_date,
            "totp": encrypted("totp"),
            "uris": [{"uri": encrypted("uri")}],
        })
        .to_string()
    }

    /// In sync, with a login in the organization `org`.
    fn connection(field: SmLinkField) -> SmConnection {
        SmConnection {
            link: SmSecretLink {
                secret_uuid: "secret".to_owned().into(),
                cipher_uuid: "cipher".to_owned().into(),
                field: field.as_str().to_owned(),
                field_name: None,
                kept_different: false,
                known_updated_at: date(BASE),
                known_password_date: Some(date(BASE)),
                secret_changed_at: None,
                secret_changed_by_service_account_uuid: None,
                secret_changed_by_member_uuid: None,
                owner_member_uuid: None,
            },
            cipher: SmLinkedCipher {
                uuid: "cipher".to_owned().into(),
                updated_at: date(BASE),
                organization_uuid: Some("org".to_owned().into()),
                user_uuid: None,
                key: Some("2.key".to_owned()),
                atype: LOGIN,
                data: login("password", Some(BASE)),
                notes: None,
                deleted_at: None,
            },
            owner: None,
            record: None,
            maker: None,
        }
    }

    fn status(connection: &SmConnection) -> SmLinkStatus {
        connection.status(&"org".to_owned().into()).unwrap()
    }

    /// Also for a connection which doesn't count.
    fn vault_entry(connection: &SmConnection) -> Option<SmVaultEntry> {
        connection.status(&"org".to_owned().into()).and_then(|status| status.vault_entry)
    }

    /// Of a confirmed Owner.
    fn owner() -> Membership {
        let mut owner = Membership::new("user".to_owned().into(), "org".to_owned().into(), None);
        owner.atype = MembershipType::Owner as i32;
        owner.status = MembershipStatus::Confirmed as i32;
        owner
    }

    /// Makes it one to a personal entry.
    fn make_personal(connection: &mut SmConnection) {
        connection.cipher.organization_uuid = None;
        let owner = owner();
        connection.link.owner_member_uuid = Some(owner.uuid.clone());
        connection.owner = Some(owner);
    }

    #[test]
    fn the_state_follows_from_the_dates() {
        use SmLinkState::{BothChanged, SecretChanged, Synced, VaultChanged};
        type Change = fn(&mut SmConnection);
        const NOTHING: Change = |_| {};
        const NEW_PASSWORD: Change = |c| {
            c.cipher.data = login("new", Some(LATER));
            c.cipher.updated_at = date(LATER);
        };
        const SOMETHING_ELSE: Change = |c| c.cipher.updated_at = date(LATER);
        const OLD_COPY: Change = |c| {
            c.cipher.data = login("old", Some(EARLIER));
            c.cipher.updated_at = date(LATER);
        };
        const OLD_COPY_WITHOUT_DATE: Change = |c| {
            c.cipher.data = login("older", None);
            c.cipher.updated_at = date(LATER);
        };
        const BLOB: Change = |c| {
            c.cipher.data = json!({"format_version": 1, "password": "2.x"}).to_string();
            c.cipher.updated_at = date(LATER);
        };
        const BLOB_AS_BEFORE: Change = |c| c.cipher.data = json!({"format_version": 1}).to_string();
        const NOT_JSON: Change = |c| {
            c.cipher.data = "{".into();
            c.cipher.updated_at = date(LATER);
        };
        const NO_OBJECT: Change = |c| {
            c.cipher.data = "[]".into();
            c.cipher.updated_at = date(LATER);
        };

        // Of the vault side alone, and with a change of the secret
        for (name, field, change, alone, with_secret) in [
            ("nothing", SmLinkField::Password, NOTHING, Synced, SecretChanged),
            ("password", SmLinkField::Password, NEW_PASSWORD, VaultChanged, BothChanged),
            ("something else", SmLinkField::Password, SOMETHING_ELSE, Synced, SecretChanged),
            ("old copy", SmLinkField::Password, OLD_COPY, BothChanged, BothChanged),
            ("old copy without date", SmLinkField::Password, OLD_COPY_WITHOUT_DATE, BothChanged, BothChanged),
            ("blob", SmLinkField::Password, BLOB, VaultChanged, BothChanged),
            ("blob as before", SmLinkField::Password, BLOB_AS_BEFORE, Synced, SecretChanged),
            ("not json", SmLinkField::Password, NOT_JSON, VaultChanged, BothChanged),
            ("no object", SmLinkField::Password, NO_OBJECT, VaultChanged, BothChanged),
            // The server can't tell whether it was this value
            ("nothing", SmLinkField::Username, NOTHING, Synced, SecretChanged),
            ("something", SmLinkField::Username, SOMETHING_ELSE, VaultChanged, BothChanged),
            ("something", SmLinkField::Notes, SOMETHING_ELSE, VaultChanged, BothChanged),
            ("old copy", SmLinkField::Notes, OLD_COPY, VaultChanged, BothChanged),
            ("something", SmLinkField::Custom, SOMETHING_ELSE, VaultChanged, BothChanged),
        ] {
            for (is_secret_changed, expected) in [(false, alone), (true, with_secret)] {
                let context = format!("{name}, {field:?}, secret changed: {is_secret_changed}");
                let mut connection = connection(field);
                change(&mut connection);
                connection.link.secret_changed_at = is_secret_changed.then(|| date(LATER));
                let changed = status(&connection);
                assert_eq!(changed.state, expected, "{context}");
                assert_eq!(changed.is_outdated(), matches!(expected, VaultChanged | BothChanged), "{context}");
                assert_eq!(changed.entry_touched, connection.cipher.updated_at != date(BASE), "{context}");
                assert!(!changed.entry_in_trash, "{context}");
                let is_readable = !["blob", "blob as before", "not json", "no object"].contains(&name);
                let is_known = field == SmLinkField::Password && is_readable;
                assert_eq!(changed.password_date_known, is_known, "{context}");

                // That both sides were kept different before only changes what machine accounts get
                connection.link.kept_different = true;
                let mut kept_different = status(&connection);
                if let Some(entry) = &mut kept_different.vault_entry {
                    let before = changed.vault_entry.as_ref().unwrap();
                    assert!(!entry.changeable, "{context}");
                    entry.changeable = before.changeable;
                    if field != SmLinkField::Password {
                        assert_eq!(entry.value, None, "{context}");
                        entry.value.clone_from(&before.value);
                    }
                }
                assert_eq!(kept_different, changed, "{context}");

                // In the trash only the secret counts
                connection.cipher.deleted_at = Some(date(LATER));
                let trashed = status(&connection);
                let expected = if is_secret_changed {
                    SecretChanged
                } else {
                    Synced
                };
                assert_eq!((trashed.state, trashed.is_outdated()), (expected, false), "{context}");
                assert!(trashed.entry_in_trash && trashed.vault_entry.is_none(), "{context}");
            }
        }
    }

    #[test]
    fn a_history_which_does_not_fit_loses_its_oldest_entries_first() {
        let history = json!([{"password": "new"}, {"password": "older"}, {"password": "oldest"}]).to_string();
        let two = json!([{"password": "new"}, {"password": "older"}]).to_string();
        let one = json!([{"password": "new"}]).to_string();
        for (max, expected) in [(history.len(), &history), (history.len() - 1, &two), (two.len() - 1, &one)] {
            let mut fitting = Some(history.clone());
            assert!(fit_history(&mut fitting, max));
            assert_eq!(fitting.as_ref(), Some(expected));
        }
        assert!(!fit_history(&mut Some(history), one.len() - 1));
        assert!(fit_history(&mut None, 0));
        // Nothing can be taken out of a history which can't be read
        assert!(!fit_history(&mut Some("not a list".to_owned()), 3));
    }

    #[test]
    fn the_password_date_is_read_like_the_clients_get_it() {
        let read = |data: Value| password_date(data.as_object().unwrap());
        assert_eq!(read(json!({"passwordRevisionDate": BASE})), Some(date(BASE)));
        // From before the keys were changed, and as precise as JavaScript sends it back
        assert_eq!(read(json!({"PasswordRevisionDate": "2026-12-31T01:02:03.0049999Z"})), Some(date(BASE)));
        assert_eq!(read(json!({"passwordRevisionDate": "2026-12-31T02:02:03.004+01:00"})), Some(date(BASE)));
        for none in [json!({}), json!({"passwordRevisionDate": null}), json!({"passwordRevisionDate": 5})] {
            assert_eq!(read(none), None);
        }
        let start = date("1970-01-01T00:00:00Z");
        for invalid in ["", "yesterday"] {
            assert_eq!(read(json!({"passwordRevisionDate": invalid})), Some(start), "{invalid}");
        }
        // MySQL stores the years 1000 to 9999 only
        for outside in ["9999-12-31T23:59:59-23:59", "0000-01-01T00:00:00+23:59", "0999-12-31T23:59:59.999Z"] {
            assert_eq!(read(json!({"passwordRevisionDate": outside})), None, "{outside}");
        }
        assert!(read(json!({"passwordRevisionDate": "1000-01-01T00:00:00Z"})).is_some());
        assert!(is_same_revision(date("2026-12-31T01:02:03.004999Z"), date(BASE)));
        assert!(!is_same_revision(date("2026-12-31T01:02:03.005Z"), date("2026-12-31T01:02:03.004999Z")));

        // Never the same millisecond again, and no overflow
        let future = date("2100-01-01T00:00:00.000Z");
        assert_eq!(later_than(Some(future)), date("2100-01-01T00:00:00.001Z"));
        for previous in [None, Some(date(BASE)), Some(date("9999-12-31T23:59:59.999Z"))] {
            assert!((later_than(previous) - Utc::now().naive_utc()).num_seconds().abs() < 5);
        }
    }

    #[test]
    fn machines_only_get_what_they_need_of_the_entry() {
        type Change = fn(&mut SmConnection);
        let key = json!("2.key");

        let synced = status(&connection(SmLinkField::Password)).vault_entry.unwrap();
        assert_eq!(
            synced.to_json(true),
            json!({
                "value": null, "key": key, "mayChange": true,
                "revisionDate": "2026-12-31T01:02:03.004000Z",
            })
        );
        // Without write access or the switch there is nothing it could use
        assert_eq!(synced.to_json(false), Value::Null);

        let with = |changes: &[Change]| {
            let mut connection = connection(SmLinkField::Password);
            for change in changes {
                change(&mut connection);
            }
            vault_entry(&connection)
        };
        let secret_changed: Change = |c| c.link.secret_changed_at = Some(date(LATER));
        let new_password: Change = |c| c.cipher.data = login("new", Some(LATER));
        assert_eq!(with(&[secret_changed]).unwrap().to_json(true), synced.to_json(true));
        // A person kept the vault as it is
        let kept_different: Change = |c| c.link.kept_different = true;
        for changes in [&[kept_different][..], &[kept_different, secret_changed]] {
            assert_eq!(with(changes).unwrap().to_json(true), Value::Null);
        }

        // The new password is only to read
        for may_write in [true, false] {
            let entry = with(&[new_password]).unwrap().to_json(may_write);
            assert_eq!((&entry["value"], &entry["mayChange"]), (&json!(encrypted("new")), &json!(false)));
            assert_eq!(entry.as_object().unwrap().len(), 4);
            // A person has to decide
            assert_eq!(with(&[new_password, secret_changed]).unwrap().to_json(may_write), Value::Null);
            let old_copy: Change = |c| c.cipher.data = login("old", Some(EARLIER));
            assert_eq!(with(&[old_copy]).unwrap().to_json(may_write), Value::Null);
        }

        // A password which isn't encrypted never leaves the vault
        for password in [json!("plaintext"), json!(null), json!(""), json!({"a": 1}), json!("2.a|b|c")] {
            let mut connection = connection(SmLinkField::Password);
            connection.cipher.data = json!({"password": password, "passwordRevisionDate": LATER}).to_string();
            assert_eq!(status(&connection).vault_entry.unwrap().to_json(true), Value::Null, "{password}");
        }

        // Old keys, and an empty key is none
        let entry = with(&[|c| {
            c.cipher.data = json!({"Password": encrypted("new"), "PasswordRevisionDate": LATER}).to_string();
            c.cipher.key = Some(String::new());
        }]);
        let entry = entry.unwrap().to_json(false);
        assert_eq!((&entry["value"], &entry["key"]), (&json!(encrypted("new")), &Value::Null));

        let nothing: [(&str, Change); 6] = [
            ("another organization", |c| c.cipher.organization_uuid = Some("other".to_owned().into())),
            ("a personal entry", make_personal),
            ("in the trash", |c| c.cipher.deleted_at = Some(date(LATER))),
            ("no login", |c| c.cipher.atype = 2),
            ("a blob", |c| c.cipher.data = json!({"format_version": 1, "password": encrypted("x")}).to_string()),
            ("not readable", |c| c.cipher.data = "null".into()),
        ];
        for (name, change) in nothing {
            for changes in [&[change][..], &[new_password, change]] {
                assert_eq!(with(changes).map_or(Value::Null, |entry| entry.to_json(true)), Value::Null, "{name}");
            }
        }
    }

    /// All but a custom field.
    const FIELDS: [SmLinkField; 4] =
        [SmLinkField::Password, SmLinkField::Username, SmLinkField::PrivateKey, SmLinkField::Notes];

    /// In sync, with an entry which has the field.
    fn connection_to(field: SmLinkField) -> SmConnection {
        let mut connection = connection(field);
        connection.cipher.notes = Some(encrypted("notes"));
        if field == SmLinkField::PrivateKey {
            connection.cipher.atype = SSH_KEY;
            connection.cipher.data = json!({"privateKey": encrypted("privateKey"), "publicKey": "2.p"}).to_string();
        }
        connection
    }

    /// Something in the entry was saved, for the password also that one.
    fn touch(connection: &mut SmConnection) {
        connection.cipher.updated_at = date(LATER);
        if connection.link.field == "password" {
            connection.cipher.data = login("password", Some(LATER));
        }
    }

    fn entry_json(connection: &SmConnection) -> Value {
        vault_entry(connection).map_or(Value::Null, |entry| entry.to_json(false))
    }

    #[test]
    fn connected_values_reach_machines_while_only_the_vault_is_newer() {
        type Change = fn(&mut SmConnection);
        for field in FIELDS {
            let value = json!(encrypted(if field == SmLinkField::Username {
                "user"
            } else {
                field.as_str()
            }));
            // Neither in sync nor with a change of the secret
            let mut connection = connection_to(field);
            for secret_changed in [None, Some(date(LATER))] {
                connection.link.secret_changed_at = secret_changed;
                assert_eq!(entry_json(&connection), Value::Null, "{field:?}");
            }
            // Both are newer
            touch(&mut connection);
            assert_eq!(status(&connection).state, SmLinkState::BothChanged);
            assert_eq!(entry_json(&connection), Value::Null, "{field:?}");

            connection.link.secret_changed_at = None;
            assert_eq!(status(&connection).state, SmLinkState::VaultChanged);
            assert_eq!(
                entry_json(&connection),
                json!({
                    "value": value, "key": "2.key", "mayChange": false,
                    "revisionDate": "2026-12-31T01:02:03.005000Z",
                }),
                "{field:?}"
            );
            // It may only ever change a password
            let may_change = status(&connection).vault_entry.unwrap().to_json(true)["mayChange"].clone();
            assert_eq!(may_change, false, "{field:?}");

            // Only the date of the password is known well enough after a person kept both sides different
            connection.link.kept_different = true;
            assert_eq!(entry_json(&connection) != Value::Null, field == SmLinkField::Password, "{field:?}");
            connection.link.kept_different = false;

            let nothing: [(&str, Change); 4] = [
                ("another organization", |c| c.cipher.organization_uuid = Some("other".to_owned().into())),
                ("a personal entry", make_personal),
                ("in the trash", |c| c.cipher.deleted_at = Some(date(LATER))),
                ("a blob", |c| c.cipher.data = json!({"format_version": 1}).to_string()),
            ];
            for (name, change) in nothing {
                let mut connection = connection_to(field);
                touch(&mut connection);
                change(&mut connection);
                assert_eq!(entry_json(&connection), Value::Null, "{field:?}, {name}");
            }

            // Another type of entry
            for atype in [LOGIN, 2, SSH_KEY] {
                let mut connection = connection_to(field);
                touch(&mut connection);
                connection.cipher.atype = atype;
                assert_eq!(entry_json(&connection) != Value::Null, field.exists_in(atype), "{field:?}, {atype}");
            }

            // Nothing which isn't encrypted
            for invalid in [json!("plaintext"), json!(""), json!(null), json!(5), json!({"a": 1}), json!("2.a|b|c")] {
                let mut connection = connection_to(field);
                touch(&mut connection);
                if field == SmLinkField::Notes {
                    connection.cipher.notes = invalid.as_str().map(str::to_owned);
                } else {
                    let data = json!({field.as_str(): invalid, "passwordRevisionDate": LATER});
                    connection.cipher.data = data.to_string();
                }
                assert_eq!(entry_json(&connection), Value::Null, "{field:?}, {invalid}");
            }
        }
    }

    #[test]
    fn old_entries_are_read_like_the_clients_get_them() {
        for (field, key) in [(SmLinkField::Username, "Username"), (SmLinkField::PrivateKey, "PrivateKey")] {
            let mut connection = connection_to(field);
            touch(&mut connection);
            connection.cipher.data = json!({key: encrypted("old")}).to_string();
            assert_eq!(entry_json(&connection)["value"], encrypted("old"));
        }
    }

    #[test]
    fn a_machine_never_gets_a_custom_field_from_the_entry() {
        test_db::run(async |db| {
            let conn = db.conn();
            let Setup {
                org,
                secret,
                ..
            } = setup(&conn).await;
            let field =
                |name: &str, value: &str| json!({"type": 1, "name": encrypted(name), "value": encrypted(value)});
            let mut cipher = org_login(&org, &conn).await;
            cipher.fields = Some(json!([field("token", "first")]).to_string());
            cipher.save(&conn).await.unwrap();
            let mut stored = SmSecret::find_by_uuid(&secret, &conn).await.unwrap();
            let change = SmSecretChange {
                link: SmLinkChange::Sync(SmLinkRequest {
                    field_name: Some(encrypted("token")),
                    ..request(&cipher, SmLinkField::Custom)
                }),
                ..SmSecretChange::default()
            };
            stored.update(SmActor::Unchecked, change, SmEditor::default(), &conn).await.unwrap();

            // As connected, then saved with a new value, renamed, moved and deleted
            for (fields, expected) in [
                (None, SmLinkState::Synced),
                (Some(vec![field("token", "second")]), SmLinkState::VaultChanged),
                (Some(vec![field("renamed", "second")]), SmLinkState::VaultChanged),
                (Some(vec![field("other", "x"), field("token", "second")]), SmLinkState::VaultChanged),
                (Some(Vec::new()), SmLinkState::VaultChanged),
            ] {
                if let Some(fields) = &fields {
                    cipher.fields = Some(json!(fields).to_string());
                    cipher.save(&conn).await.unwrap();
                }
                let connection = SmConnection::find_by_secret(&secret, &conn).await.unwrap();
                let status = connection.status(&org).unwrap();
                assert_eq!(status.state, expected, "{fields:?}");
                assert_eq!(connection.to_json(&status)["field"], "custom");
                let of_machine = status.vault_entry.map_or(Value::Null, |entry| entry.to_json(true));
                assert_eq!(of_machine, Value::Null, "{fields:?}");
            }
        });
    }

    #[test]
    fn a_new_password_keeps_everything_else_of_the_entry() {
        let change = |data: Value, history: Option<&str>| {
            let login = data.as_object().unwrap().clone();
            let (data, history) = with_new_password(login, history.map(str::to_owned), "new".into(), date(LATER));
            let history = history.map(|history| {
                let mut entries: Vec<Value> = serde_json::from_str(&history).unwrap();
                for entry in &mut entries {
                    if let Some(used) = entry.get("lastUsedDate").and_then(Value::as_str).and_then(parse_date) {
                        assert!((used - Utc::now().naive_utc()).num_seconds().abs() < 5);
                        *entry = entry["password"].take();
                    }
                }
                entries
            });
            (serde_json::from_str::<Value>(&data).unwrap(), history)
        };

        let (data, history) =
            change(json!({"username": "u", "password": "old", "Uris": [{"Uri": "x"}], "fido2Credentials": null}), None);
        assert_eq!(
            data,
            json!({
                "username": "u", "password": "new", "passwordRevisionDate": LATER, "Uris": [{"Uri": "x"}],
                "fido2Credentials": null,
            })
        );
        assert_eq!(history, Some(vec![json!("old")]));

        // No old key may be left, it would win over the new one in the clients
        let (data, history) = change(json!({"Password": "old", "PasswordRevisionDate": BASE, "Username": "u"}), None);
        assert_eq!(data, json!({"Username": "u", "password": "new", "passwordRevisionDate": LATER}));
        assert_eq!(history, Some(vec![json!("old")]));

        // At most 5, and entries the clients never get don't count
        let entry = |i: u32| json!({"Password": format!("p{i}"), "LastUsedDate": BASE});
        let mut entries: Vec<Value> = (1..=5).map(entry).collect();
        entries.insert(1, json!({"password": null, "lastUsedDate": BASE}));
        entries.insert(0, json!("damaged"));
        let (_, history) = change(json!({"password": "old"}), Some(&json!(entries).to_string()));
        assert_eq!(history, Some(vec![json!("old"), entry(1), entry(2), entry(3), entry(4)]));

        // The old password isn't lost because of a damaged history
        for damaged in ["", "null", "{", "{}", "5", "[null, 5]"] {
            assert_eq!(change(json!({"password": "old"}), Some(damaged)).1, Some(vec![json!("old")]), "{damaged}");
        }
        // Without an old one there is nothing to add
        for data in [json!({}), json!({"password": null}), json!({"password": ""})] {
            assert_eq!(change(data.clone(), None).1, None);
            assert_eq!(change(data, Some("[]")).1, Some(vec![]));
        }
    }

    struct Setup {
        org: OrganizationId,
        member: Membership,
        account: SmServiceAccountId,
        secret: SmSecretId,
        cipher: CipherId,
    }

    /// A member with the secret `value`, connected to the password of a login of the organization, and a machine
    /// account which may change both.
    async fn setup(conn: &DbConn) -> Setup {
        let org = test_db::sm_organization(conn).await.uuid;
        let member = test_db::member(conn, &org, MembershipType::Owner, &[]).await.1;
        let project = SmProject::new(org.clone(), "2.project".into());
        project.insert(SmActor::Unchecked, conn).await.unwrap();
        let mut account = SmServiceAccount::new(org.clone(), "2.machine".into());
        account.may_change_vault = true;
        let policy = SmAccessPolicy {
            service_account_uuid: account.uuid.clone(),
            project_uuid: project.uuid.clone(),
            can_write: true,
        };
        account.insert(SmActor::Unchecked, &[policy], conn).await.unwrap();

        let cipher = org_login(&org, conn).await;
        let secret = SmSecret::new(org.clone(), Some(project.uuid), "k".into(), "value".into(), "n".into());
        let link = request(&cipher, SmLinkField::Password);
        assert_eq!(secret.insert(SmActor::Unchecked, Some(link), conn).await.unwrap(), SmUpdate::Done);
        Setup {
            org,
            member,
            account: account.uuid,
            secret: secret.uuid,
            cipher: cipher.uuid,
        }
    }

    #[test]
    fn an_entry_which_was_saved_since_it_was_read_is_not_overwritten() {
        test_db::run(async |db| {
            let conn = db.conn();
            let setup = setup(&conn).await;
            let read = SmConnection::find_by_secret(&setup.secret, &conn).await.unwrap();
            // A person saves the entry between the read and the write
            let mut cipher = Cipher::find_by_uuid(&setup.cipher, &conn).await.unwrap();
            cipher.data = login("theirs", Some(LATER));
            cipher.save(&conn).await.unwrap();

            let (org, account, revision) = (setup.org.clone(), setup.account.clone(), read.cipher.updated_at);
            let written = conn
                .run(move |c| {
                    let change = SmVaultPassword {
                        password: encrypted("machine"),
                        last_known_revision: revision,
                    };
                    read.change_vault(&org, &account, change, c).unwrap()
                })
                .await;
            assert_eq!(written, Err(SmUpdate::EntryConflict));
            assert_eq!(Cipher::find_by_uuid(&setup.cipher, &conn).await.unwrap().data, cipher.data);
        });
    }

    #[test]
    fn a_connection_to_an_entry_which_is_gone_does_not_keep_a_secret_read_only() {
        test_db::run(async |db| {
            let conn = db.conn();
            let setup = setup(&conn).await;
            let (secret, org, cipher) = (setup.secret.clone(), setup.org.clone(), setup.cipher.clone());
            conn.run(move |c| {
                assert!(SmSecretLink::is_stored(&secret, c).unwrap());
                // As after a delete without our cleanup, on a database without a foreign key there
                c.batch_execute("PRAGMA foreign_keys = OFF").unwrap();
                diesel::delete(ciphers::table.filter(ciphers::uuid.eq(&cipher))).execute(c).unwrap();
                c.batch_execute("PRAGMA foreign_keys = ON").unwrap();
                assert!(!SmSecretLink::is_stored(&secret, c).unwrap());
                assert!(SmSecretLink::secrets_in_org(&org, c).unwrap().is_empty());
            })
            .await;
        });
    }

    async fn org_login(org: &OrganizationId, conn: &DbConn) -> Cipher {
        let mut cipher = Cipher::new(LOGIN);
        cipher.organization_uuid = Some(org.clone());
        cipher.data = login("password", Some(BASE));
        cipher.save(conn).await.unwrap();
        cipher
    }

    fn request(cipher: &Cipher, field: SmLinkField) -> SmLinkRequest {
        SmLinkRequest {
            cipher_uuid: cipher.uuid.clone(),
            field,
            field_name: None,
            cipher_revision: cipher.updated_at,
            kept_different: false,
        }
    }

    /// `None` also for a connection which doesn't count.
    async fn state(secret: &SmSecretId, org: &OrganizationId, conn: &DbConn) -> Option<SmLinkState> {
        let connection = SmConnection::find_by_secret(secret, conn).await?;
        connection.status(org).map(|status| status.state)
    }

    fn by_machine(account: &SmServiceAccountId) -> SmEditor {
        SmEditor {
            service_account_uuid: Some(account.clone()),
            member_uuid: None,
        }
    }

    /// The machine account changes the value and the entry, as it was at that revision. Returns whether it did both.
    async fn change_both(setup: &Setup, value: &str, revision: NaiveDateTime, conn: &DbConn) -> bool {
        let mut secret = SmSecret::find_by_uuid(&setup.secret, conn).await.unwrap();
        let change = SmSecretChange {
            value: Some(value.into()),
            vault_password: Some(SmVaultPassword {
                password: encrypted(value),
                last_known_revision: revision,
            }),
            ..SmSecretChange::default()
        };
        let (result, entry) =
            secret.update(SmActor::Unchecked, change, by_machine(&setup.account), conn).await.unwrap();
        // The secret is saved either way
        assert_eq!(result, SmUpdate::Done);
        assert_eq!(SmSecret::find_by_uuid(&setup.secret, conn).await.unwrap().value, value);
        assert!(entry.as_ref().is_none_or(|entry| *entry == setup.cipher));
        entry.is_some()
    }

    #[test]
    fn a_machine_changes_secret_and_entry_together() {
        test_db::run(async |db| {
            let conn = db.conn();
            let setup = setup(&conn).await;
            let before = Cipher::find_by_uuid(&setup.cipher, &conn).await.unwrap();
            assert!(change_both(&setup, "first", before.updated_at, &conn).await);

            let after = Cipher::find_by_uuid(&setup.cipher, &conn).await.unwrap();
            let data: Value = serde_json::from_str(&after.data).unwrap();
            assert_eq!(data["password"], encrypted("first"));
            assert!(parse_date(data["passwordRevisionDate"].as_str().unwrap()).unwrap() > date(BASE));
            let history: Value = serde_json::from_str(after.password_history.as_ref().unwrap()).unwrap();
            assert_eq!(history[0]["password"], encrypted("password"));
            assert!(after.updated_at > before.updated_at);
            // The server can't know whether both got the same value, so the web vault still compares them
            let status = SmConnection::find_by_secret(&setup.secret, &conn).await.unwrap().status(&setup.org).unwrap();
            assert_eq!((status.state, status.entry_touched), (SmLinkState::Synced, true));

            // Nothing else of it
            let mut others: Value = serde_json::from_str(&before.data).unwrap();
            for name in ["password", "passwordRevisionDate"] {
                others[name] = data[name].clone();
            }
            assert_eq!(data, others);
            assert_eq!((&after.name, &after.notes, &after.fields), (&before.name, &before.notes, &before.fields));
            assert_eq!(
                (&after.key, after.reprompt, after.created_at),
                (&before.key, before.reprompt, before.created_at)
            );
            assert_eq!(after.organization_uuid, before.organization_uuid);

            // Without a new value it would be hidden, no version and no event of the secret would tell about it
            for (key, expected) in [("k", SmUpdate::Unchanged), ("renamed", SmUpdate::Done)] {
                let mut secret = SmSecret::find_by_uuid(&setup.secret, &conn).await.unwrap();
                let change = SmSecretChange {
                    key: Some(key.into()),
                    value: Some("first".into()),
                    vault_password: Some(SmVaultPassword {
                        password: encrypted("hidden"),
                        last_known_revision: after.updated_at,
                    }),
                    ..SmSecretChange::default()
                };
                let result =
                    secret.update(SmActor::Unchecked, change, by_machine(&setup.account), &conn).await.unwrap();
                assert_eq!(result, (expected, None));
                assert_eq!(Cipher::find_by_uuid(&setup.cipher, &conn).await.unwrap().data, after.data);
            }

            // The same revision doesn't work twice, the new one does as the server sends it
            assert!(!change_both(&setup, "second", before.updated_at, &conn).await);
            assert_eq!(state(&setup.secret, &setup.org, &conn).await, Some(SmLinkState::SecretChanged));
            assert!(change_both(&setup, "third", date(&format_date(&after.updated_at)), &conn).await);
            assert_eq!(state(&setup.secret, &setup.org, &conn).await, Some(SmLinkState::Synced));

            // Somebody saves the entry who loaded it before: the machine's password isn't there anymore
            let mut old_copy = after;
            old_copy.save(&conn).await.unwrap();
            assert_eq!(state(&setup.secret, &setup.org, &conn).await, Some(SmLinkState::BothChanged));
            assert!(!change_both(&setup, "fourth", old_copy.updated_at, &conn).await);
        });
    }

    #[test]
    fn a_machine_does_not_change_the_entry_if_anything_is_missing() {
        test_db::run(async |db| {
            let conn = db.conn();
            let sql = async |sql: String| conn.run(move |c| c.batch_execute(&sql)).await.unwrap();
            let other_org = test_db::sm_organization(&conn).await.uuid;
            let new_password = login("theirs", Some(LATER));
            let old_password = login("theirs", Some(EARLIER));
            for (name, change, expected) in [
                ("nothing", String::new(), SmLinkState::Synced),
                ("another change", format!("UPDATE ciphers SET notes = '{}'", encrypted("x")), SmLinkState::Synced),
                ("switch", "UPDATE sm_service_accounts SET may_change_vault = 0".into(), SmLinkState::SecretChanged),
                // The access checks before don't let it get here, but this doesn't rely on them
                (
                    "machine of another organization",
                    format!("UPDATE sm_service_accounts SET org_uuid = '{other_org}'"),
                    SmLinkState::SecretChanged,
                ),
                ("kept different", "UPDATE sm_secret_links SET kept_different = 1".into(), SmLinkState::SecretChanged),
                ("username", "UPDATE sm_secret_links SET field = 'username'".into(), SmLinkState::SecretChanged),
                ("notes", "UPDATE sm_secret_links SET field = 'notes'".into(), SmLinkState::SecretChanged),
                ("custom", "UPDATE sm_secret_links SET field = 'custom'".into(), SmLinkState::SecretChanged),
                ("private key", "UPDATE sm_secret_links SET field = 'privateKey'".into(), SmLinkState::SecretChanged),
                ("no login", "UPDATE ciphers SET atype = 2".into(), SmLinkState::SecretChanged),
                ("not json", "UPDATE ciphers SET data = '{'".into(), SmLinkState::SecretChanged),
                ("blob", r#"UPDATE ciphers SET data = '{"format_version":1}'"#.into(), SmLinkState::SecretChanged),
                ("trash", "UPDATE ciphers SET deleted_at = updated_at".into(), SmLinkState::SecretChanged),
                ("vault newer", format!("UPDATE ciphers SET data = '{new_password}'"), SmLinkState::BothChanged),
                ("old copy", format!("UPDATE ciphers SET data = '{old_password}'"), SmLinkState::BothChanged),
                (
                    "both newer",
                    format!(
                        "UPDATE ciphers SET data = '{new_password}'; UPDATE sm_secret_links SET secret_changed_at = \
                         '2026-12-31 00:00:00'"
                    ),
                    SmLinkState::BothChanged,
                ),
                (
                    "only the secret newer",
                    "UPDATE sm_secret_links SET secret_changed_at = '2026-12-31 00:00:00'".into(),
                    SmLinkState::Synced,
                ),
            ] {
                let setup = setup(&conn).await;
                sql(change).await;
                let before = Cipher::find_by_uuid(&setup.cipher, &conn).await.unwrap();
                let changed = change_both(&setup, "new", before.updated_at, &conn).await;
                assert_eq!(changed, expected == SmLinkState::Synced, "{name}");
                assert_eq!(state(&setup.secret, &setup.org, &conn).await, Some(expected), "{name}");
                let after = Cipher::find_by_uuid(&setup.cipher, &conn).await.unwrap();
                if !changed {
                    assert_eq!(
                        (after.data, after.password_history, after.updated_at),
                        (before.data, before.password_history, before.updated_at),
                        "{name}"
                    );
                    let connection = SmConnection::find_by_secret(&setup.secret, &conn).await.unwrap();
                    let by = connection.link.secret_changed_by_service_account_uuid;
                    assert_eq!(by.as_ref(), Some(&setup.account), "{name}");
                }
                sql("DELETE FROM sm_secret_links; DELETE FROM sm_secrets; DELETE FROM ciphers".into()).await;
            }

            // Another revision than the one it has seen
            let setup = setup(&conn).await;
            let seen = Cipher::find_by_uuid(&setup.cipher, &conn).await.unwrap().updated_at;
            for revision in [seen - TimeDelta::microseconds(1), seen + TimeDelta::microseconds(1), date(BASE)] {
                assert!(!change_both(&setup, &format!("{revision}"), revision, &conn).await);
            }
            // Not a machine account
            let mut secret = SmSecret::find_by_uuid(&setup.secret, &conn).await.unwrap();
            let change = SmSecretChange {
                value: Some("person".into()),
                vault_password: Some(SmVaultPassword {
                    password: encrypted("person"),
                    last_known_revision: seen,
                }),
                ..SmSecretChange::default()
            };
            let editor = SmEditor {
                service_account_uuid: None,
                member_uuid: Some(setup.member.uuid),
            };
            assert_eq!(secret.update(SmActor::Unchecked, change, editor, &conn).await.unwrap(), (SmUpdate::Done, None));
        });
    }

    #[test]
    fn a_machine_does_not_change_a_password_which_others_get_too() {
        test_db::run(async |db| {
            let conn = db.conn();
            let other_org = test_db::sm_organization(&conn).await.uuid;
            // Where another secret with something of the same entry is, and whether the machine may write there
            let elsewhere = |can_write: Option<bool>| Some(can_write);
            for (name, project, field, is_changed) in [
                ("a project it may write", elsewhere(Some(true)), SmLinkField::Password, true),
                ("a project it may read", elsewhere(Some(false)), SmLinkField::Password, false),
                ("another project", elsewhere(None), SmLinkField::Password, false),
                ("another project, in the trash", elsewhere(None), SmLinkField::Password, false),
                ("another project, only the username", elsewhere(None), SmLinkField::Username, true),
                ("no project", None, SmLinkField::Password, false),
                // Such a connection doesn't count
                ("another organization", None, SmLinkField::Password, true),
            ] {
                let setup = setup(&conn).await;
                let org = if name == "another organization" {
                    &other_org
                } else {
                    &setup.org
                };
                let project_uuid = if let Some(can_write) = project {
                    let project = SmProject::new(org.clone(), "2.other".into());
                    project.insert(SmActor::Unchecked, &conn).await.unwrap();
                    if let Some(can_write) = can_write {
                        let mut policies = SmGrantedAccess::find(&setup.account, &conn).await.unwrap().policies;
                        policies.push(SmAccessPolicy {
                            service_account_uuid: setup.account.clone(),
                            project_uuid: project.uuid.clone(),
                            can_write,
                        });
                        let replaced =
                            SmGrantedAccess::replace(SmActor::Unchecked, &setup.account, policies, None, None, &conn)
                                .await;
                        assert!(replaced.unwrap().is_ok());
                    }
                    Some(project.uuid)
                } else {
                    None
                };
                let entry = Cipher::find_by_uuid(&setup.cipher, &conn).await.unwrap();
                let other = SmSecret::new(org.clone(), project_uuid, "k".into(), "v".into(), "n".into());
                assert_eq!(
                    other.insert(SmActor::Unchecked, Some(request(&entry, field)), &conn).await.unwrap(),
                    SmUpdate::Done
                );
                if name.ends_with("trash") {
                    assert_eq!(SmSecret::trash(SmActor::Unchecked, &[other], &conn).await.unwrap().len(), 1);
                }
                assert_eq!(change_both(&setup, "new", entry.updated_at, &conn).await, is_changed, "{name}");
            }
        });
    }

    #[test]
    fn a_connection_only_counts_in_the_organization_or_to_the_entry_of_an_admin() {
        test_db::run(async |db| {
            let conn = db.conn();
            let setup = setup(&conn).await;
            // For one secret and in lists
            let state = async || {
                let alone = state(&setup.secret, &setup.org, &conn).await;
                let listed = SmConnection::find_by_org(&setup.org, None, &conn).await;
                assert_eq!(listed[&setup.secret].status(&setup.org).map(|status| status.state), alone);
                alone
            };
            assert_eq!(state().await, Some(SmLinkState::Synced));

            let other_org = test_db::sm_organization(&conn).await.uuid;
            let (user, elsewhere) = test_db::member(&conn, &other_org, MembershipType::Owner, &[]).await;
            let mut entry = Cipher::find_by_uuid(&setup.cipher, &conn).await.unwrap();
            entry.organization_uuid = Some(other_org);
            entry.save(&conn).await.unwrap();
            assert_eq!(state().await, None);

            // Of somebody who is an Owner, but not there
            entry.organization_uuid = None;
            entry.user_uuid = Some(user.uuid.clone());
            entry.save(&conn).await.unwrap();
            assert_eq!(state().await, None);

            let mut member = Membership::new(user.uuid, setup.org.clone(), None);
            // As if the connection was made for this membership, the entry was one of the organization then
            let owner = member.uuid.clone();
            conn.run(move |conn| {
                diesel::update(sm_secret_links::table)
                    .set(sm_secret_links::owner_member_uuid.eq(Some(owner)))
                    .execute(conn)
                    .unwrap();
            })
            .await;
            for (role, status, counts) in [
                (MembershipType::Owner, MembershipStatus::Confirmed, true),
                (MembershipType::Manager, MembershipStatus::Confirmed, false),
                (MembershipType::Custom, MembershipStatus::Confirmed, false),
                (MembershipType::User, MembershipStatus::Confirmed, false),
                (MembershipType::Owner, MembershipStatus::Accepted, false),
                (MembershipType::Admin, MembershipStatus::Invited, false),
                (MembershipType::Admin, MembershipStatus::Confirmed, true),
            ] {
                member.atype = role as i32;
                member.status = status as i32;
                member.save(&conn).await.unwrap();
                assert_eq!(state().await.is_some(), counts, "{} {}", member.atype, member.status);
            }
            elsewhere.delete(&conn).await.unwrap();
            assert_eq!(state().await, Some(SmLinkState::Synced));

            assert!(member.revoke());
            member.save(&conn).await.unwrap();
            assert_eq!(state().await, None);
            // It is still stored, and knows what was changed meanwhile when it counts again
            assert!(!change_both(&setup, "meanwhile", entry.updated_at, &conn).await);
            assert_eq!(state().await, None);
            assert!(member.restore());
            member.save(&conn).await.unwrap();
            assert_eq!(state().await, Some(SmLinkState::SecretChanged));

            // Machine accounts never get anything of it
            entry.data = login("theirs", Some(LATER));
            entry.save(&conn).await.unwrap();
            let status = SmConnection::find_by_secret(&setup.secret, &conn).await.unwrap().status(&setup.org).unwrap();
            assert_eq!((status.state, status.vault_entry), (SmLinkState::BothChanged, None));
        });
    }

    #[test]
    fn a_person_connects_settles_and_disconnects() {
        test_db::run(async |db| {
            let conn = db.conn();
            let Setup {
                org,
                secret,
                cipher,
                account,
                ..
            } = setup(&conn).await;
            let cipher = Cipher::find_by_uuid(&cipher, &conn).await.unwrap();
            let update = async |value: Option<&str>, link: SmLinkChange| {
                let mut stored = SmSecret::find_by_uuid(&secret, &conn).await.unwrap();
                let before = stored.updated_at;
                let change = SmSecretChange {
                    value: value.map(str::to_owned),
                    link,
                    ..SmSecretChange::default()
                };
                let (result, entry) =
                    stored.update(SmActor::Unchecked, change, SmEditor::default(), &conn).await.unwrap();
                assert_eq!(entry, None);
                // Its revision is raised for a change only
                let after = SmSecret::find_by_uuid(&secret, &conn).await.unwrap();
                assert_eq!(after.updated_at > before, result == SmUpdate::Done);
                (result, after.from_vault)
            };
            let link = async || SmConnection::find_by_secret(&secret, &conn).await.unwrap().link;
            let sync = |field, kept_different| {
                SmLinkChange::Sync(SmLinkRequest {
                    kept_different,
                    ..request(&cipher, field)
                })
            };
            let state = async || state(&secret, &org, &conn).await;

            // An old client which doesn't know connections
            assert_eq!(update(Some("person"), SmLinkChange::Keep).await, (SmUpdate::Done, false));
            assert_eq!(state().await, Some(SmLinkState::SecretChanged));
            let changed = link().await;
            let stored = SmSecret::find_by_uuid(&secret, &conn).await.unwrap();
            assert_eq!(changed.secret_changed_at, Some(stored.updated_at));
            assert_eq!(update(None, SmLinkChange::Keep).await, (SmUpdate::Unchanged, false));

            // Both sides are settled, or stay different, without a change of the secret
            assert_eq!(update(None, sync(SmLinkField::Password, true)).await, (SmUpdate::Unchanged, false));
            assert_eq!(state().await, Some(SmLinkState::Synced));
            assert!(link().await.kept_different);
            // A new value alone leaves the decision as it is, a sync takes it back
            assert_eq!(update(Some("other"), SmLinkChange::Keep).await, (SmUpdate::Done, false));
            assert!(link().await.kept_different);
            assert_eq!(state().await, Some(SmLinkState::SecretChanged));
            assert_eq!(update(None, sync(SmLinkField::Password, false)).await, (SmUpdate::Unchanged, false));
            assert!(!link().await.kept_different);

            // With a value it came from the vault, and the versions remember that
            assert_eq!(update(Some("vault"), sync(SmLinkField::Password, false)).await, (SmUpdate::Done, true));
            assert_eq!(update(Some("vault"), SmLinkChange::Keep).await, (SmUpdate::Unchanged, true));
            assert_eq!(state().await, Some(SmLinkState::Synced));
            assert_eq!(update(Some("own"), SmLinkChange::Keep).await, (SmUpdate::Done, false));
            let versions = SmSecretVersion::find_by_secret(&secret, &conn).await;
            let versions: Vec<_> = versions.iter().map(|v| (v.value.as_str(), v.from_vault)).collect();
            assert_eq!(versions, [("vault", true), ("other", false), ("person", false), ("value", false)]);

            // Another field or entry is a change of the secret, the same one again isn't
            assert_eq!(update(None, sync(SmLinkField::Notes, false)).await.0, SmUpdate::Done);
            assert_eq!(update(None, sync(SmLinkField::Notes, false)).await.0, SmUpdate::Unchanged);
            let other = org_login(&org, &conn).await;
            let to_other = SmLinkChange::Sync(request(&other, SmLinkField::Notes));
            assert_eq!(update(None, to_other).await.0, SmUpdate::Done);
            assert_eq!(link().await.cipher_uuid, other.uuid);

            // Refused as a whole
            let outdated = SmLinkRequest {
                cipher_revision: cipher.updated_at - TimeDelta::milliseconds(1),
                ..request(&cipher, SmLinkField::Password)
            };
            let before = link().await;
            assert_eq!(update(Some("x"), SmLinkChange::Sync(outdated.clone())).await.0, SmUpdate::EntryConflict);
            let missing = SmLinkRequest {
                cipher_uuid: "missing".to_owned().into(),
                ..outdated.clone()
            };
            assert_eq!(update(Some("x"), SmLinkChange::Sync(missing)).await.0, SmUpdate::Gone);
            assert_eq!(link().await, before);
            assert_eq!(SmSecret::find_by_uuid(&secret, &conn).await.unwrap().value, "own");
            let refused = SmSecret::new(org.clone(), None, "k".into(), "v".into(), "n".into());
            assert_eq!(
                refused.insert(SmActor::Unchecked, Some(outdated), &conn).await.unwrap(),
                SmUpdate::EntryConflict
            );
            assert!(SmSecret::find_by_uuid(&refused.uuid, &conn).await.is_none());

            assert_eq!(update(None, SmLinkChange::Disconnect).await.0, SmUpdate::Done);
            assert_eq!(state().await, None);
            assert_eq!(update(None, SmLinkChange::Disconnect).await.0, SmUpdate::Unchanged);
            assert_eq!(update(Some("free"), SmLinkChange::Keep).await.0, SmUpdate::Done);
            assert_eq!(state().await, None);

            // A machine account can't take back the decision, a person can
            let kept = SmLinkRequest {
                kept_different: true,
                ..request(&other, SmLinkField::Password)
            };
            let sync_again = SmLinkRequest {
                kept_different: false,
                ..kept.clone()
            };
            assert_eq!(update(None, SmLinkChange::Sync(kept)).await.0, SmUpdate::Done);
            let again = Setup {
                member: test_db::member(&conn, &org, MembershipType::Owner, &[]).await.1,
                cipher: other.uuid.clone(),
                org,
                account,
                secret: secret.clone(),
            };
            assert!(!change_both(&again, "refused", other.updated_at, &conn).await);
            assert!(link().await.kept_different);
            assert_eq!(update(None, SmLinkChange::Sync(sync_again)).await.0, SmUpdate::Unchanged);
            assert!(change_both(&again, "machine", other.updated_at, &conn).await);
        });
    }

    #[test]
    fn connections_go_with_the_entry_the_secret_the_member_and_the_organization() {
        test_db::run(async |db| {
            let conn = db.conn();
            for foreign_keys in [true, false] {
                let switch = format!("PRAGMA foreign_keys = {foreign_keys}");
                conn.run(move |c| c.batch_execute(&switch)).await.unwrap();
                let all = async || {
                    let links = sm_secret_links::table.count();
                    conn.run(move |c| links.get_result::<i64>(c)).await.unwrap()
                };
                let personal = async |user: &UserId| {
                    let mut cipher = Cipher::new(LOGIN);
                    cipher.user_uuid = Some(user.clone());
                    cipher.data = login("password", None);
                    cipher.save(&conn).await.unwrap();
                    cipher
                };
                let connect = async |org: &OrganizationId, cipher: &Cipher| {
                    let secret = SmSecret::new(org.clone(), None, "k".into(), "v".into(), "n".into());
                    let link = Some(request(cipher, SmLinkField::Password));
                    assert_eq!(secret.insert(SmActor::Unchecked, link, &conn).await.unwrap(), SmUpdate::Done);
                    secret
                };
                let is_connected = async |secret: &SmSecret| {
                    let find =
                        sm_secret_links::table.filter(sm_secret_links::secret_uuid.eq(secret.uuid.clone())).count();
                    conn.run(move |c| find.get_result::<i64>(c)).await.unwrap() == 1
                };
                assert_eq!(all().await, 0);

                // The entry: in the trash it stays, for good it goes and the secret stays
                let first = setup(&conn).await;
                let mut entry = Cipher::find_by_uuid(&first.cipher, &conn).await.unwrap();
                entry.deleted_at = Some(Utc::now().naive_utc());
                entry.save(&conn).await.unwrap();
                assert_eq!(all().await, 1);
                // The cleanup doesn't care about the switch
                SmSwitch::test_set(&first.org, false, &conn).await;
                entry.delete(&conn).await.unwrap();
                assert_eq!(all().await, 0);
                SmSwitch::test_set(&first.org, true, &conn).await;
                let mut secret = SmSecret::find_by_uuid(&first.secret, &conn).await.unwrap();

                // The secret: in the trash it stays and works again after a restore
                let entry = org_login(&first.org, &conn).await;
                let change = SmSecretChange {
                    link: SmLinkChange::Sync(request(&entry, SmLinkField::Password)),
                    ..SmSecretChange::default()
                };
                assert_eq!(
                    secret.update(SmActor::Unchecked, change, SmEditor::default(), &conn).await.unwrap().0,
                    SmUpdate::Done
                );
                let ids = std::iter::once(&secret.uuid).collect();
                SmSecret::trash(SmActor::Unchecked, std::slice::from_ref(&secret), &conn).await.unwrap();
                assert!(SmSecret::restore(SmActor::Unchecked, &ids, &first.org, &conn).await.unwrap());
                assert_eq!(state(&secret.uuid, &first.org, &conn).await, Some(SmLinkState::Synced));
                SmSecret::trash(SmActor::Unchecked, std::slice::from_ref(&secret), &conn).await.unwrap();
                let trash = SmSecretInfo::find_trashed_by_org(&first.org, &conn).await;
                let trash = trash.iter().map(|secret| (&secret.uuid, secret.updated_at)).collect();
                assert_eq!(
                    SmSecret::empty_trash(SmActor::Unchecked, &trash, &first.org, &conn).await.unwrap(),
                    SmUpdate::Done
                );
                assert_eq!(all().await, 0);

                // The member: only the entries which are theirs, and only in that organization
                let second = test_db::sm_organization(&conn).await;
                let leaving = test_db::member(&conn, &first.org, MembershipType::Admin, &[]).await.1;
                let theirs = personal(&leaving.user_uuid).await;
                let mut also_there = Membership::new(leaving.user_uuid.clone(), second.uuid.clone(), None);
                also_there.status = 2;
                also_there.save(&conn).await.unwrap();
                let gone = connect(&first.org, &theirs).await;
                let elsewhere = connect(&second.uuid, &theirs).await;
                let of_org = connect(&first.org, &entry).await;
                let of_another = connect(&first.org, &personal(&first.member.user_uuid).await).await;
                let user_uuid = leaving.user_uuid.clone();
                leaving.delete(&conn).await.unwrap();
                assert!(!is_connected(&gone).await);
                for secret in [&elsewhere, &of_org, &of_another] {
                    assert!(is_connected(secret).await);
                }
                assert!(SmSecret::find_by_uuid(&gone.uuid, &conn).await.is_some());

                // The person
                User::find_by_uuid(&user_uuid, &conn).await.unwrap().delete(&conn).await.unwrap();
                assert!(!is_connected(&elsewhere).await);

                // The organization, also with entries of another one
                let foreign = connect(&second.uuid, &entry).await;
                connect(&first.org, &org_login(&second.uuid, &conn).await).await;
                Organization::find_by_uuid(&first.org, &conn).await.unwrap().delete(&conn).await.unwrap();
                assert!(!is_connected(&foreign).await);
                assert!(SmSecret::find_by_uuid(&foreign.uuid, &conn).await.is_some());
                assert_eq!(all().await, 0);
                second.delete(&conn).await.unwrap();
            }
        });
    }

    #[test]
    fn only_one_of_two_machines_changes_the_same_entry() {
        test_db::run(async |_| {
            let db = test_db::TestDb::on_disk();
            let (conn, other_conn) = (Arc::new(db.conn()), Arc::new(db.conn()));
            let setup = Arc::new(setup(&conn).await);
            for round in 0..40 {
                let revision = Cipher::find_by_uuid(&setup.cipher, &conn).await.unwrap().updated_at;
                let mut tasks = tokio::task::JoinSet::new();
                for (name, conn) in [("a", &conn), ("b", &other_conn)] {
                    let (setup, conn, value) = (Arc::clone(&setup), Arc::clone(conn), format!("{name}{round}"));
                    tasks.spawn(async move {
                        let mut secret = SmSecret::find_by_uuid(&setup.secret, &conn).await.unwrap();
                        let change = SmSecretChange {
                            value: Some(value.clone()),
                            vault_password: Some(SmVaultPassword {
                                password: encrypted(&value),
                                last_known_revision: revision,
                            }),
                            ..SmSecretChange::default()
                        };
                        let result =
                            secret.update(SmActor::Unchecked, change, by_machine(&setup.account), &conn).await.unwrap();
                        (value, result.1.is_some())
                    });
                }
                let results = tasks.join_all().await;
                let winners: Vec<_> = results.iter().filter(|(_, changed)| *changed).collect();
                assert_eq!(winners.len(), 1);
                let entry = Cipher::find_by_uuid(&setup.cipher, &conn).await.unwrap();
                assert!(entry.data.contains(&encrypted(&winners[0].0)));
                // The other one came after it and only changed the secret, which a person or the next change settles
                assert_eq!(state(&setup.secret, &setup.org, &conn).await, Some(SmLinkState::SecretChanged));
                let history: Vec<Value> = serde_json::from_str(entry.password_history.as_ref().unwrap()).unwrap();
                assert_eq!(history.len(), (round + 1).min(5));
                // And replaced the value of the winner, which is a version now
                let loser = results.iter().find(|(_, changed)| !changed).unwrap();
                let secret = SmSecret::find_by_uuid(&setup.secret, &conn).await.unwrap();
                assert_eq!(secret.value, loser.0);
                let versions = SmSecretVersion::find_by_secret(&setup.secret, &conn).await;
                assert_eq!(versions[0].value, winners[0].0);
            }
        });
    }

    #[test]
    fn the_switch_is_part_of_the_access() {
        test_db::run(async |db| {
            let conn = db.conn();
            let account = setup(&conn).await.account;
            let stored = async || SmGrantedAccess::find(&account, &conn).await.unwrap();
            let replace = async |switch: Option<bool>, known: Option<String>| {
                let policies = stored().await.policies;
                SmGrantedAccess::replace(SmActor::Unchecked, &account, policies, switch, known, &conn)
                    .await
                    .unwrap()
                    .map(|a| a.version())
            };
            let on = stored().await;
            assert!(on.may_change_vault);
            // Missing leaves it on
            assert_eq!(replace(None, Some(on.version())).await, Ok(on.version()));
            let off = replace(Some(false), Some(on.version())).await.unwrap();
            assert_ne!(off, on.version());
            assert_eq!(off, stored().await.version());
            // An outdated dialog doesn't turn it on again
            assert_eq!(replace(Some(true), Some(on.version())).await, Err(SmUpdate::Conflict));
            assert!(!stored().await.may_change_vault);
            assert_eq!(replace(Some(true), None).await, Ok(on.version()));
        });
    }

    /// The cleanup for a removed membership runs after the removal, when the person can be back and connected anew.
    #[test]
    fn a_late_cleanup_keeps_the_connections_of_a_new_membership() {
        test_db::run(async |db| {
            let conn = db.conn();
            conn.run(|c| {
                c.batch_execute(
                    "PRAGMA foreign_keys = OFF;
                    INSERT INTO ciphers (uuid, created_at, updated_at, user_uuid, atype, name, data)
                        VALUES ('own', '2027-01-01', '2027-01-01', 'user', 1, '', '{}');
                    INSERT INTO sm_secrets (uuid, org_uuid, key, value, note, created_at, updated_at, from_vault)
                        VALUES ('a', 'org', '', '', '', '2027-01-01', '2027-01-01', 0);
                    INSERT INTO sm_secret_links
                            (secret_uuid, cipher_uuid, field, kept_different, known_updated_at, owner_member_uuid)
                        VALUES ('a', 'own', 'password', 0, '2027-01-01 00:00:00', 'second');",
                )
            })
            .await
            .unwrap();
            let clean = async |member: &str| {
                let member = MembershipId::from(member.to_owned());
                let (org, user) = (OrganizationId::from("org".to_owned()), UserId::from("user".to_owned()));
                let secret = SmSecretId::from("a".to_owned());
                conn.run(move |c| {
                    SmSecretLink::delete_all_to_personal_entries(&member, &org, &user, c);
                    SmSecretLink::is_stored(&secret, c).unwrap()
                })
                .await
            };
            assert!(clean("first").await);
            assert!(!clean("second").await);
        });
    }

    /// An own entry of an Admin, connected to a secret of the organization.
    async fn own_connection(org: &OrganizationId, conn: &DbConn) -> (Membership, Cipher, SmSecret) {
        let admin = test_db::member(conn, org, MembershipType::Admin, &[]).await.1;
        let mut cipher = Cipher::new(LOGIN);
        cipher.user_uuid = Some(admin.user_uuid.clone());
        cipher.data = login("password", Some(BASE));
        cipher.save(conn).await.unwrap();
        let secret = SmSecret::new(org.clone(), None, "k".into(), "v".into(), "n".into());
        let link = Some(request(&cipher, SmLinkField::Password));
        assert_eq!(secret.insert(SmActor::Unchecked, link, conn).await.unwrap(), SmUpdate::Done);
        (admin, cipher, secret)
    }

    /// As the released image of this fork writes a connection: it doesn't know the column.
    async fn rewritten_by_the_released_image(secret: &SmSecretId, conn: &DbConn) {
        conn.run(move |c| {
            diesel::update(sm_secret_links::table.filter(sm_secret_links::secret_uuid.eq(secret)))
                .set(sm_secret_links::owner_member_uuid.eq(None::<MembershipId>))
                .execute(c)
                .unwrap();
        })
        .await;
    }

    async fn owner_of(secret: &SmSecretId, conn: &DbConn) -> Option<MembershipId> {
        conn.run(move |c| SmConnection::find(secret, c).unwrap().and_then(|c| c.link.owner_member_uuid)).await
    }

    /// Removed and joined again as somebody new, with nothing of ours run in between.
    async fn join_again(member: &Membership, conn: &DbConn) -> Membership {
        let uuid = member.uuid.clone();
        conn.run(move |c| {
            diesel::delete(users_organizations::table.filter(users_organizations::uuid.eq(uuid))).execute(c).unwrap();
        })
        .await;
        let mut again = Membership::new(member.user_uuid.clone(), member.org_uuid.clone(), None);
        again.atype = MembershipType::Admin as i32;
        again.status = MembershipStatus::Confirmed as i32;
        again.save(conn).await.unwrap();
        again
    }

    /// An entry shared into the organization isn't anybody's own anymore.
    async fn share(cipher: &Cipher, org: &OrganizationId, conn: &DbConn) {
        let mut cipher = Cipher::find_by_uuid(&cipher.uuid, conn).await.unwrap();
        cipher.user_uuid = None;
        cipher.organization_uuid = Some(org.clone());
        cipher.save(conn).await.unwrap();
    }

    #[test]
    fn a_connection_rewritten_by_the_released_image_counts_as_before() {
        test_db::run(async |db| {
            let conn = db.conn();
            let org = test_db::sm_organization(&conn).await.uuid;
            // Its membership still exists: it gets it again
            let (kept, _, of_kept) = own_connection(&org, &conn).await;
            rewritten_by_the_released_image(&of_kept.uuid, &conn).await;
            assert_eq!(state(&of_kept.uuid, &org, &conn).await, None);

            // Made by the released image, so there is no record: the membership the person has now
            let (newcomer, _, of_newcomer) = own_connection(&org, &conn).await;
            rewritten_by_the_released_image(&of_newcomer.uuid, &conn).await;
            let uuid = of_newcomer.uuid.clone();
            conn.run(move |c| SmPersonalLink::forget(&uuid, c).unwrap()).await;

            // Removed on purpose, by a removal or already when the migration ran: never again
            let (gone, _, of_gone) = own_connection(&org, &conn).await;
            rewritten_by_the_released_image(&of_gone.uuid, &conn).await;
            join_again(&gone, &conn).await;
            let (unknown, _, of_unknown) = own_connection(&org, &conn).await;
            rewritten_by_the_released_image(&of_unknown.uuid, &conn).await;
            let uuid = of_unknown.uuid.clone();
            conn.run(move |c| {
                diesel::update(sm_personal_links::table.filter(sm_personal_links::secret_uuid.eq(uuid)))
                    .set(sm_personal_links::member_uuid.eq(None::<MembershipId>))
                    .execute(c)
                    .unwrap();
            })
            .await;
            assert!(unknown.has_status(MembershipStatus::Confirmed));

            // The repair runs also for an organization which is off
            SmSwitch::test_set(&org, false, &conn).await;
            for _start in 0..2 {
                sm_repair_at_start(&conn).await;
                assert!(!SmSwitch::is_on(&org, &conn).await);
                assert_eq!(state(&of_kept.uuid, &org, &conn).await, Some(SmLinkState::Synced));
                assert_eq!(owner_of(&of_kept.uuid, &conn).await, Some(kept.uuid.clone()));
                assert_eq!(state(&of_newcomer.uuid, &org, &conn).await, Some(SmLinkState::Synced));
                assert_eq!(owner_of(&of_newcomer.uuid, &conn).await, Some(newcomer.uuid.clone()));
                for never in [&of_gone, &of_unknown] {
                    assert_eq!(state(&never.uuid, &org, &conn).await, None);
                    assert_eq!(owner_of(&never.uuid, &conn).await, None);
                }
            }
        });
    }

    /// Shared while the connection counted, then the official image removed the membership.
    #[test]
    fn a_shared_entry_counts_after_its_sharer_was_removed_by_another_image() {
        test_db::run(async |db| {
            let conn = db.conn();
            let org = test_db::sm_organization(&conn).await.uuid;
            let (member, cipher, secret) = own_connection(&org, &conn).await;
            share(&cipher, &org, &conn).await;
            // Only the row of the membership, nothing of ours runs
            let uuid = member.uuid.clone();
            conn.run(move |c| {
                diesel::delete(users_organizations::table.filter(users_organizations::uuid.eq(uuid)))
                    .execute(c)
                    .unwrap();
            })
            .await;
            for _start in 0..2 {
                sm_repair_at_start(&conn).await;
                assert_eq!(state(&secret.uuid, &org, &conn).await, Some(SmLinkState::Synced));
                assert_eq!(owner_of(&secret.uuid, &conn).await, None);
            }
        });
    }

    /// A connection which was left behind does not come back when its entry is shared into the organization, unlike one
    /// which still counted at that moment.
    #[test]
    fn sharing_an_entry_brings_no_connection_back() {
        test_db::run(async |db| {
            let conn = db.conn();
            let org = test_db::sm_organization(&conn).await.uuid;
            // The cleanup after the removal did not run
            let (gone, left_cipher, left) = own_connection(&org, &conn).await;
            join_again(&gone, &conn).await;
            // No membership when the migration ran
            let (_, unknown_cipher, unknown) = own_connection(&org, &conn).await;
            rewritten_by_the_released_image(&unknown.uuid, &conn).await;
            let uuid = unknown.uuid.clone();
            conn.run(move |c| {
                diesel::update(sm_personal_links::table.filter(sm_personal_links::secret_uuid.eq(uuid)))
                    .set(sm_personal_links::member_uuid.eq(None::<MembershipId>))
                    .execute(c)
                    .unwrap();
            })
            .await;
            let (leaver, shared_cipher, shared) = own_connection(&org, &conn).await;
            for cipher in [&left_cipher, &unknown_cipher, &shared_cipher] {
                share(cipher, &org, &conn).await;
            }
            assert_eq!(state(&left.uuid, &org, &conn).await, None);
            assert_eq!(state(&unknown.uuid, &org, &conn).await, None);
            assert_eq!(state(&shared.uuid, &org, &conn).await, Some(SmLinkState::Synced));

            // The connection of the shared entry stays when the person leaves, and after a start
            leaver.delete(&conn).await.unwrap();
            sm_repair_at_start(&conn).await;
            assert_eq!(state(&shared.uuid, &org, &conn).await, Some(SmLinkState::Synced));
            assert_eq!(state(&left.uuid, &org, &conn).await, None);
            assert_eq!(state(&unknown.uuid, &org, &conn).await, None);

            // A person connects it anew
            let mut secret = SmSecret::find_by_uuid(&unknown.uuid, &conn).await.unwrap();
            let entry = Cipher::find_by_uuid(&unknown_cipher.uuid, &conn).await.unwrap();
            let change = SmSecretChange {
                link: SmLinkChange::Sync(request(&entry, SmLinkField::Password)),
                ..SmSecretChange::default()
            };
            secret.update(SmActor::Unchecked, change, SmEditor::default(), &conn).await.unwrap();
            assert_eq!(state(&unknown.uuid, &org, &conn).await, Some(SmLinkState::Synced));
        });
    }

    #[test]
    fn the_migration_keeps_the_connections_to_own_entries() {
        use diesel::{sql_types::Text, sqlite::SqliteConnection};
        use diesel_migrations::MigrationHarness;

        #[derive(diesel::QueryableByName)]
        struct Row {
            #[diesel(sql_type = Text)]
            row: String,
        }

        let mut conn = SqliteConnection::establish(":memory:").unwrap();
        // Also makes the table which lists the migrations
        let all = conn.pending_migrations(crate::db::sqlite_migrations::MIGRATIONS).unwrap();
        let (before, ours): (Vec<_>, Vec<_>) =
            all.into_iter().partition(|m| m.name().version().to_string().as_str() < "20270101120000");
        for migration in &before {
            conn.run_migration(migration).unwrap();
        }
        // As it is before this migration: an own entry of a member, one of somebody who isn't one anymore, who has a
        // membership elsewhere, and one of the organization
        conn.batch_execute(
            "PRAGMA foreign_keys = OFF;
            INSERT INTO users_organizations (uuid, user_uuid, org_uuid, access_all, akey, status, atype)
                VALUES ('member', 'user', 'org', 0, '', 2, 0), ('elsewhere', 'gone', 'other', 0, '', 2, 0);
            INSERT INTO ciphers (uuid, created_at, updated_at, user_uuid, organization_uuid, atype, name, data)
                VALUES ('own', '2027-01-01', '2027-01-01', 'user', NULL, 1, '', '{}'),
                    ('left', '2027-01-01', '2027-01-01', 'gone', NULL, 1, '', '{}'),
                    ('shared', '2027-01-01', '2027-01-01', NULL, 'org', 1, '', '{}');
            INSERT INTO sm_secrets (uuid, org_uuid, key, value, note, created_at, updated_at, from_vault)
                VALUES ('a', 'org', '', '', '', '2027-01-01', '2027-01-01', 0),
                    ('b', 'org', '', '', '', '2027-01-01', '2027-01-01', 0),
                    ('c', 'org', '', '', '', '2027-01-01', '2027-01-01', 0);
            INSERT INTO sm_secret_links
                    (secret_uuid, cipher_uuid, field, field_name, kept_different, known_updated_at,
                     known_password_date, secret_changed_at, secret_changed_by_service_account_uuid,
                     secret_changed_by_member_uuid)
                VALUES ('a', 'own', 'password', NULL, 0, '2027-01-01', '2026-01-01', '2026-02-02', 'account', NULL),
                    ('b', 'left', 'custom', 'name', 1, '2027-01-02', NULL, NULL, NULL, 'editor'),
                    ('c', 'shared', 'username', NULL, 0, '2027-01-03', NULL, NULL, NULL, NULL);",
        )
        .unwrap();
        let links = |conn: &mut SqliteConnection, owner: &str| {
            let columns = [
                "secret_uuid",
                "cipher_uuid",
                "field",
                "field_name",
                "kept_different",
                "known_updated_at",
                "known_password_date",
                "secret_changed_at",
                "secret_changed_by_service_account_uuid",
                "secret_changed_by_member_uuid",
            ];
            let all: Vec<String> = columns.iter().map(|column| format!("quote({column})")).collect();
            let query =
                format!("SELECT {}{owner} AS row FROM sm_secret_links ORDER BY secret_uuid", all.join(" || ',' || "));
            let rows = diesel::sql_query(query).load::<Row>(conn);
            rows.map(|rows| rows.into_iter().map(|r| r.row).collect::<Vec<_>>())
        };
        let with_owner = " || ',' || quote(owner_member_uuid)";
        let stored = links(&mut conn, "").unwrap();
        assert_eq!(stored.len(), 3);
        for migration in &ours {
            conn.run_migration(migration).unwrap();
        }
        assert_eq!(links(&mut conn, "").unwrap(), stored);
        let expected: Vec<String> =
            stored.iter().zip(["'member'", "NULL", "NULL"]).map(|(row, owner)| format!("{row},{owner}")).collect();
        assert_eq!(links(&mut conn, with_owner).unwrap(), expected);
        // And back, which takes the column away again
        conn.batch_execute(include_str!(
            "../../../migrations/sqlite/2027-01-01-120000_add_secrets_manager_person_access/down.sql"
        ))
        .unwrap();
        assert!(links(&mut conn, with_owner).is_err());
        assert_eq!(links(&mut conn, "").unwrap(), stored);
    }
}
