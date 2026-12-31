//! Connects a secret of the Secrets Manager to one value of a vault entry (cipher), so that both can stay in sync.
//!
//! The server can't read either value. It only compares dates, the clients do the rest. What the state of a connection
//! is, and what a machine account may get from the entry or change in it, is decided in [`SmConnection::status`] only.

use std::collections::HashMap;

use chrono::{DateTime, Datelike, NaiveDateTime, SecondsFormat, TimeDelta, Utc};
use diesel::{
    dsl::{exists, not, select},
    prelude::*,
    result::Error as DieselError,
};
use serde_json::{Value, json};

use crate::{
    api::EmptyResult,
    db::{
        DbConn, DbConnInner,
        schema::{ciphers, sm_access_policies, sm_secret_links, sm_secrets, sm_service_accounts, users_organizations},
    },
    error::MapResult,
    util::{JsonMap, LowerCase, format_date, is_valid_symmetric_encrypted_string, lcase_first, parse_date},
};

use super::{
    CipherId, Membership, MembershipId, OrganizationId, UserId,
    cipher::is_blob_value,
    secrets_manager::{SmEditor, SmProjectId, SmSecretId, SmServiceAccountId, SmUpdate, has_tables},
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
    /// Of a custom field in the entry, if a machine account can be given its value
    field_position: Option<i32>,
    /// What the custom fields looked like then, see [`shape`]
    known_fields: Option<String>,
}

/// What a connection needs of a cipher.
#[derive(Clone, Queryable, Selectable)]
#[diesel(table_name = ciphers)]
pub struct SmLinkedCipher {
    uuid: CipherId,
    updated_at: NaiveDateTime,
    organization_uuid: Option<OrganizationId>,
    key: Option<String>,
    atype: i32,
    data: String,
    notes: Option<String>,
    fields: Option<String>,
    deleted_at: Option<NaiveDateTime>,
}

#[derive(Queryable)]
pub struct SmConnection {
    link: SmSecretLink,
    cipher: SmLinkedCipher,
    /// Of the person whose own entry it is, in the organization of the secret
    owner: Option<Membership>,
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

/// All that a machine account may get to know of a vault entry: the one value a person has connected, with the name of
/// its field if it is a custom one, the key which wraps both, and the revision.
#[derive(Debug, PartialEq, Eq)]
pub struct SmVaultEntry {
    value: Option<String>,
    /// Of the custom field in the entry, together with its value
    name: Option<String>,
    /// The name the secret is connected to, only then. The machine account has to check that both are the same.
    known_name: Option<String>,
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
    /// Of a custom field in the `fields` of the cipher, `None` if the cipher doesn't have it anymore
    pub field_position: Option<i64>,
    /// Of the cipher the person has seen
    pub cipher_revision: NaiveDateTime,
    pub kept_different: bool,
}

/// The new value of a secret for its vault entry too, encrypted with the key of that entry.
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
fn password_date(login: &JsonMap) -> Option<NaiveDateTime> {
    let date = get(login, "passwordRevisionDate")?.as_str()?;
    let valid = parse_date(date).filter(|date| (1..=9999).contains(&date.year()));
    Some(in_milliseconds(valid.unwrap_or_default()))
}

/// The type of a custom field like the clients get it, see `Cipher::to_json`.
fn field_type(field: &Value) -> Value {
    match field.get("type") {
        Some(number @ Value::Number(_)) => number.clone(),
        Some(Value::String(text)) => json!(text.parse::<u8>().unwrap_or(1)),
        _ => json!(1),
    }
}

/// What custom fields look like from outside: for each one its type and the length of its name, which stays the same
/// when the name is encrypted again.
fn shape(fields: &[Value]) -> String {
    let shape: Vec<_> = fields.iter().map(|f| (field_type(f), f["name"].as_str().map(str::len))).collect();
    json!(shape).to_string()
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

    /// Like the clients get them, see `Cipher::to_json`.
    fn custom_fields(&self) -> Vec<Value> {
        let fields = self.fields.as_deref().and_then(|f| serde_json::from_str::<Vec<LowerCase<Value>>>(f).ok());
        fields.unwrap_or_default().into_iter().map(|f| f.data).collect()
    }

    /// The position of a custom field and what the fields look like now, to find it again. `None` if it isn't one with
    /// text of its own.
    fn known_position(&self, position: i64) -> Option<(i32, String)> {
        self.data()?;
        let fields = self.custom_fields();
        let field = fields.get(usize::try_from(position).ok()?)?;
        if !matches!(field_type(field).as_u64(), Some(0 | 1)) {
            return None;
        }
        Some((i32::try_from(position).ok()?, shape(&fields)))
    }

    /// What the entry has now where the secret is connected to, and for a custom field also its name there. Only
    /// encrypted strings, so that nothing else ever leaves the vault.
    fn connected_value(&self, link: &SmSecretLink, data: &JsonMap) -> Option<(String, Option<String>)> {
        let encrypted = |value: Option<&Value>| {
            value.and_then(Value::as_str).filter(|v| is_valid_symmetric_encrypted_string(v)).map(str::to_owned)
        };
        let of_type = |atype, name| encrypted(get(data, name).filter(|_| self.atype == atype));
        let value = match link.field.as_str() {
            "password" => of_type(LOGIN, "password"),
            "username" => of_type(LOGIN, "username"),
            "privateKey" => of_type(SSH_KEY, "privateKey"),
            "notes" => self.notes.clone().filter(|notes| is_valid_symmetric_encrypted_string(notes)),
            "custom" => {
                let fields = self.custom_fields();
                if link.known_fields != Some(shape(&fields)) {
                    return None;
                }
                let field = fields.get(usize::try_from(link.field_position?).ok()?)?;
                return Some((encrypted(field.get("value"))?, Some(encrypted(field.get("name"))?)));
            }
            _ => None,
        };
        Some((value?, None))
    }

    fn find(uuid: &CipherId, conn: &mut DbConnInner) -> Result<Option<Self>, DieselError> {
        ciphers::table.filter(ciphers::uuid.eq(uuid)).select(Self::as_select()).first(conn).optional()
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
            "name": self.name,
            "knownName": self.known_name,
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
            .select((
                SmSecretLink::as_select(),
                SmLinkedCipher::as_select(),
                users_organizations::all_columns.nullable(),
            ))
    };
}

impl SmConnection {
    /// The one place which decides the state, and what machine accounts may get of the entry or change in it.
    ///
    /// `None` if the connection doesn't count, then it has to look like there is none: the entry is in another
    /// organization, or belongs to somebody who isn't an Owner or Admin anymore. The others would see it when that person
    /// changes a password. It stays stored, the person can get the role back.
    pub fn status(&self, secret_org: &OrganizationId) -> Option<SmLinkStatus> {
        let Self {
            link,
            cipher,
            owner,
        } = self;
        let is_in_same_org = cipher.organization_uuid.as_ref() == Some(secret_org);
        let is_own_of_admin =
            cipher.organization_uuid.is_none() && owner.as_ref().is_some_and(Membership::is_secrets_manager_admin);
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
            let (value, name) = has_new_value.then(|| cipher.connected_value(link, &data)).flatten().unzip();
            let name = name.flatten();
            SmVaultEntry {
                value,
                known_name: name.as_ref().and_then(|_| link.field_name.clone()),
                name,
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

    pub async fn find_by_secret(secret_uuid: &SmSecretId, conn: &DbConn) -> Option<Self> {
        conn.run(move |conn| Self::find(secret_uuid, conn).expect("Error loading the connection of a secret")).await
    }

    /// Of the secrets in the organization, or only in one of its projects.
    pub async fn find_by_org(
        org_uuid: &OrganizationId,
        only_project: Option<&SmProjectId>,
        conn: &DbConn,
    ) -> HashMap<SmSecretId, Self> {
        let connections: Vec<Self> = conn
            .run(move |conn| {
                let connections = connections!().filter(sm_secrets::org_uuid.eq(org_uuid));
                match only_project {
                    Some(project_uuid) => connections.filter(sm_secrets::project_uuid.eq(project_uuid)).load(conn),
                    None => connections.load(conn),
                }
                .expect("Error loading the connections of secrets")
            })
            .await;
        connections.into_iter().map(|connection| (connection.link.secret_uuid.clone(), connection)).collect()
    }

    pub(super) fn find(secret_uuid: &SmSecretId, conn: &mut DbConnInner) -> Result<Option<Self>, DieselError> {
        connections!().filter(sm_secret_links::secret_uuid.eq(secret_uuid)).first(conn).optional()
    }

    /// Whether it is about the same value, however it is synced.
    pub(super) fn is_to_same_value(&self, other: &SmSecretLink) -> bool {
        let link = &self.link;
        (&link.cipher_uuid, &link.field, &link.field_name) == (&other.cipher_uuid, &other.field, &other.field_name)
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
    /// checked that it may write the secret, and is in a transaction which has written before. Returns the entry if it
    /// was changed, the caller then has to tell its users about it after the commit.
    pub(super) fn change_vault(
        &self,
        secret_org: &OrganizationId,
        service_account_uuid: &SmServiceAccountId,
        change: SmVaultPassword,
        conn: &mut DbConnInner,
    ) -> Result<Option<CipherId>, DieselError> {
        let cipher = &self.cipher;
        let vault_entry = self.status(secret_org).and_then(|status| status.vault_entry);
        if !vault_entry.is_some_and(|entry| entry.changeable)
            || !is_exact_revision(cipher.updated_at, change.last_known_revision)
        {
            return Ok(None);
        }
        let allowed: Option<bool> = sm_service_accounts::table
            .filter(sm_service_accounts::uuid.eq(service_account_uuid))
            .filter(sm_service_accounts::org_uuid.eq(secret_org))
            .select(sm_service_accounts::may_change_vault)
            .first(conn)
            .optional()?;
        let (Some(true), Some(login)) = (allowed, cipher.login()) else {
            return Ok(None);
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
            return Ok(None);
        }

        let row = ciphers::table.filter(ciphers::uuid.eq(&cipher.uuid));
        let history: Option<String> = row.select(ciphers::password_history).first(conn)?;
        // Later than the one before, so that saving an old copy of the entry over it is always noticed
        let password_date = in_milliseconds(later_than(password_date(&login)));
        let updated_at = later_than(Some(cipher.updated_at));
        let (data, history) = with_new_password(login, history, change.password, password_date);
        diesel::update(row)
            .set((ciphers::data.eq(data), ciphers::password_history.eq(history), ciphers::updated_at.eq(updated_at)))
            .execute(conn)?;

        // Not the new `updated_at`: the server can't know whether both got the same value, so the web vault compares them
        SmSecretLink {
            known_password_date: Some(password_date),
            secret_changed_at: None,
            secret_changed_by_service_account_uuid: None,
            secret_changed_by_member_uuid: None,
            ..self.link.clone()
        }
        .store(conn)?;
        Ok(Some(cipher.uuid.clone()))
    }
}

impl SmSecretLink {
    /// In sync with the cipher as it is now. In a transaction which has written before, so that it stays like this.
    pub(super) fn new(
        secret_uuid: &SmSecretId,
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
        // From the same cipher as the known dates, so that they fit together
        let (field_position, known_fields) =
            request.field_position.and_then(|position| cipher.known_position(position)).unzip();
        // Without a position the entry has no such field anymore, so it never counts as in sync
        let is_gone = request.field == SmLinkField::Custom && request.field_position.is_none();
        Ok(Ok(Self {
            secret_uuid: secret_uuid.clone(),
            cipher_uuid: request.cipher_uuid,
            field: request.field.as_str().to_owned(),
            field_name: request.field_name,
            field_position,
            known_fields,
            kept_different: request.kept_different,
            known_updated_at: if is_gone {
                DateTime::UNIX_EPOCH.naive_utc()
            } else {
                cipher.updated_at
            },
            known_password_date: cipher.login().as_ref().and_then(password_date),
            secret_changed_at: None,
            secret_changed_by_service_account_uuid: None,
            secret_changed_by_member_uuid: None,
        }))
    }

    /// Instead of the one the secret had.
    pub(super) fn store(&self, conn: &mut DbConnInner) -> Result<(), DieselError> {
        Self::delete(&self.secret_uuid, conn)?;
        diesel::insert_into(sm_secret_links::table).values(self).execute(conn)?;
        Ok(())
    }

    /// Returns whether there was one.
    pub(super) fn delete(secret_uuid: &SmSecretId, conn: &mut DbConnInner) -> Result<bool, DieselError> {
        diesel::delete(sm_secret_links::table.filter(sm_secret_links::secret_uuid.eq(secret_uuid)))
            .execute(conn)
            .map(|count| count > 0)
    }

    /// For an entry which is deleted for good. Explicit, since not every connection enforces the foreign keys.
    pub(super) async fn delete_all_by_cipher(cipher_uuid: &CipherId, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            if !has_tables(conn) {
                return Ok(());
            }
            diesel::delete(sm_secret_links::table.filter(sm_secret_links::cipher_uuid.eq(cipher_uuid)))
                .execute(conn)
                .map_res("Error disconnecting secrets from a cipher")
        })
        .await
    }

    /// For somebody who leaves the organization for good. A connection which only doesn't count for a while, see
    /// [`SmConnection::status`], would be back with a later membership, and with it the password they have by then.
    pub(super) fn delete_all_to_personal_entries(
        org_uuid: &OrganizationId,
        user_uuid: &UserId,
        conn: &mut DbConnInner,
    ) -> Result<(), DieselError> {
        if !has_tables(conn) {
            return Ok(());
        }
        let secrets = sm_secrets::table.filter(sm_secrets::org_uuid.eq(org_uuid)).select(sm_secrets::uuid);
        let entries = ciphers::table.filter(ciphers::user_uuid.eq(user_uuid)).select(ciphers::uuid);
        diesel::delete(
            sm_secret_links::table
                .filter(sm_secret_links::secret_uuid.eq_any(secrets))
                .filter(sm_secret_links::cipher_uuid.eq_any(entries)),
        )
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
            Cipher, MembershipStatus, MembershipType, Organization, SmAccessPolicy, SmGrantedAccess, SmLinkChange,
            SmProject, SmSecret, SmSecretChange, SmSecretInfo, SmSecretVersion, SmServiceAccount, User,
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
                field_position: None,
                known_fields: None,
                kept_different: false,
                known_updated_at: date(BASE),
                known_password_date: Some(date(BASE)),
                secret_changed_at: None,
                secret_changed_by_service_account_uuid: None,
                secret_changed_by_member_uuid: None,
            },
            cipher: SmLinkedCipher {
                uuid: "cipher".to_owned().into(),
                updated_at: date(BASE),
                organization_uuid: Some("org".to_owned().into()),
                key: Some("2.key".to_owned()),
                atype: LOGIN,
                data: login("password", Some(BASE)),
                notes: None,
                fields: None,
                deleted_at: None,
            },
            owner: None,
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
        connection.owner = Some(owner());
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
        for invalid in ["", "yesterday", "9999-12-31T23:59:59-23:59", "0000-01-01T00:00:00+23:59"] {
            assert_eq!(read(json!({"passwordRevisionDate": invalid})), Some(start), "{invalid}");
        }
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
                "value": null, "name": null, "knownName": null, "key": key, "mayChange": true,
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
            assert_eq!((&entry["name"], &entry["knownName"]), (&Value::Null, &Value::Null));
            assert_eq!(entry.as_object().unwrap().len(), 6);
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

    const FIELDS: [SmLinkField; 5] = [
        SmLinkField::Password,
        SmLinkField::Username,
        SmLinkField::PrivateKey,
        SmLinkField::Notes,
        SmLinkField::Custom,
    ];

    fn custom(field_type: u8, name: &str, value: &str) -> Value {
        json!({"type": field_type, "name": encrypted(name), "value": encrypted(value), "linkedId": null})
    }

    fn fields(fields: &[Value]) -> Option<String> {
        Some(json!(fields).to_string())
    }

    /// In sync, with an entry which has the field. A custom one is the second of three.
    fn connection_to(field: SmLinkField) -> SmConnection {
        let mut connection = connection(field);
        connection.cipher.notes = Some(encrypted("notes"));
        connection.cipher.fields =
            fields(&[custom(2, "checkbox", "true"), custom(1, "token", "custom"), custom(0, "other", "other")]);
        if field == SmLinkField::PrivateKey {
            connection.cipher.atype = SSH_KEY;
            connection.cipher.data = json!({"privateKey": encrypted("privateKey"), "publicKey": "2.p"}).to_string();
        }
        if field == SmLinkField::Custom {
            connection.link.field_name = Some(encrypted("linked name"));
            (connection.link.field_position, connection.link.known_fields) =
                connection.cipher.known_position(1).unzip();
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
    fn every_connected_value_reaches_machines_while_only_the_vault_is_newer() {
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
            let (name, known_name) = if field == SmLinkField::Custom {
                (json!(encrypted("token")), json!(encrypted("linked name")))
            } else {
                (Value::Null, Value::Null)
            };
            assert_eq!(
                entry_json(&connection),
                json!({
                    "value": value, "name": name, "knownName": known_name, "key": "2.key", "mayChange": false,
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
                match field {
                    SmLinkField::Notes => connection.cipher.notes = invalid.as_str().map(str::to_owned),
                    SmLinkField::Custom => {
                        let mut entry: Vec<Value> =
                            serde_json::from_str(connection.cipher.fields.as_ref().unwrap()).unwrap();
                        entry[1]["value"] = invalid.clone();
                        connection.cipher.fields = fields(&entry);
                    }
                    _ => {
                        let data = json!({field.as_str(): invalid, "passwordRevisionDate": LATER});
                        connection.cipher.data = data.to_string();
                    }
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

        let mut connection = connection_to(SmLinkField::Custom);
        touch(&mut connection);
        let old = |field_type: Value, name: &str, value: &str| json!({"Type": field_type, "Name": encrypted(name), "Value": encrypted(value)});
        connection.cipher.fields = fields(&[
            old(json!("2"), "checkbox", "true"),
            old(json!("1"), "token", "old"),
            old(json!("0"), "other", "x"),
        ]);
        let entry = entry_json(&connection);
        assert_eq!((&entry["value"], &entry["name"]), (&json!(encrypted("old")), &json!(encrypted("token"))));
        // What isn't a type at all is a hidden field for the clients
        assert_eq!(field_type(&json!({"type": "x"})), 1);
        assert_eq!(field_type(&json!({})), 1);
    }

    #[test]
    fn a_custom_field_is_only_given_while_the_fields_look_the_same() {
        let checkbox = custom(2, "checkbox", "true");
        let token = custom(1, "token", "new");
        let other = custom(0, "other", "other");
        // Of the same length, and longer than what fits in the same block
        let renamed = custom(1, "tokem", "new");
        let longer = custom(1, "a much longer name than before", "new");
        let same = [checkbox.clone(), token.clone(), other.clone()];
        for (name, entry, is_given) in [
            ("same", same.to_vec(), true),
            ("renamed to the same length", vec![checkbox.clone(), renamed, other.clone()], true),
            ("renamed", vec![checkbox.clone(), longer, other.clone()], false),
            ("added", [&same[..], &[custom(0, "new", "x")]].concat(), false),
            ("added in front", [&[custom(0, "new", "x")], &same[..]].concat(), false),
            ("removed", vec![checkbox.clone(), token.clone()], false),
            ("reordered", vec![token.clone(), checkbox.clone(), other.clone()], false),
            ("another type", vec![checkbox.clone(), custom(0, "token", "new"), other.clone()], false),
            ("none", Vec::new(), false),
        ] {
            let mut connection = connection_to(SmLinkField::Custom);
            touch(&mut connection);
            connection.cipher.fields = fields(&entry);
            assert_eq!(entry_json(&connection) != Value::Null, is_given, "{name}");
        }

        // Without a position, and with a name which would give away what it is called
        let mut connection = connection_to(SmLinkField::Custom);
        touch(&mut connection);
        connection.link.field_position = None;
        assert_eq!(entry_json(&connection), Value::Null);
        let mut connection = connection_to(SmLinkField::Custom);
        touch(&mut connection);
        let mut entry = same.to_vec();
        entry[1]["name"] = json!("x".repeat(entry[1]["name"].as_str().unwrap().len()));
        connection.cipher.fields = fields(&entry);
        assert_eq!(entry_json(&connection), Value::Null);

        // Which positions are stored
        let mut cipher = connection_to(SmLinkField::Custom).cipher;
        cipher.fields = fields(&[checkbox, token, other, custom(3, "linked", "x")]);
        for (position, is_stored) in
            [(-1, false), (0, false), (1, true), (2, true), (3, false), (4, false), (i64::MAX, false)]
        {
            assert_eq!(cipher.known_position(position).is_some(), is_stored, "{position}");
        }
        for unreadable in [r#"{"format_version":1}"#, "{"] {
            cipher.data = unreadable.into();
            assert_eq!(cipher.known_position(1), None);
        }
        cipher.data = "{}".into();
        for damaged in [None, Some("{".to_owned()), Some("[1]".to_owned())] {
            cipher.fields = damaged;
            assert_eq!(cipher.known_position(0), None);
        }
    }

    #[test]
    fn a_sync_stores_where_the_custom_field_is() {
        test_db::run(async |db| {
            let conn = db.conn();
            let Setup {
                org,
                secret,
                ..
            } = setup(&conn).await;
            let mut cipher = org_login(&org, &conn).await;
            cipher.fields = fields(&[custom(0, "a", "first"), custom(1, "token", "second")]);
            cipher.save(&conn).await.unwrap();
            let sync = async |field_position, cipher: &Cipher| {
                let mut stored = SmSecret::find_by_uuid(&secret, &conn).await.unwrap();
                let change = SmSecretChange {
                    link: SmLinkChange::Sync(SmLinkRequest {
                        field_name: Some(encrypted("token")),
                        field_position,
                        ..request(cipher, SmLinkField::Custom)
                    }),
                    ..SmSecretChange::default()
                };
                stored.update(change, SmEditor::default(), &conn).await.unwrap();
                SmConnection::find_by_secret(&secret, &conn).await.unwrap()
            };
            let connection = sync(Some(1), &cipher).await;
            assert_eq!(connection.link.field_position, Some(1));
            assert!(connection.link.known_fields.is_some());

            // Saved again with another value
            cipher.fields = fields(&[custom(0, "a", "first"), custom(1, "token", "third")]);
            cipher.save(&conn).await.unwrap();
            let connection = SmConnection::find_by_secret(&secret, &conn).await.unwrap();
            let entry = connection.status(&org).unwrap().vault_entry.unwrap().to_json(false);
            assert_eq!(entry["value"], encrypted("third"));

            // The entry doesn't have it anymore, so nothing else gets to machines and it never counts as in sync
            for _ in 0..2 {
                let connection = sync(None, &cipher).await;
                assert_eq!((&connection.link.field_position, &connection.link.known_fields), (&None, &None));
                let status = connection.status(&org).unwrap();
                assert_eq!((status.state, status.entry_touched), (SmLinkState::VaultChanged, true));
                assert_eq!(status.vault_entry.unwrap().to_json(true), Value::Null);
            }
            // Not the same as an entry the server can't read
            cipher.data = json!({"format_version": 1}).to_string();
            cipher.save(&conn).await.unwrap();
            let connection = sync(Some(1), &cipher).await;
            assert_eq!(connection.link.field_position, None);
            assert_eq!(connection.status(&org).unwrap().state, SmLinkState::Synced);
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
        let org = test_db::organization(conn).await.uuid;
        let member = test_db::member(conn, &org, MembershipType::Owner, &[]).await.1;
        let project = SmProject::new(org.clone(), "2.project".into());
        project.insert(conn).await.unwrap();
        let mut account = SmServiceAccount::new(org.clone(), "2.machine".into());
        account.may_change_vault = true;
        let policy = SmAccessPolicy {
            service_account_uuid: account.uuid.clone(),
            project_uuid: project.uuid.clone(),
            can_write: true,
        };
        account.insert(&[policy], conn).await.unwrap();

        let cipher = org_login(&org, conn).await;
        let secret = SmSecret::new(org.clone(), Some(project.uuid), "k".into(), "value".into(), "n".into());
        let link = request(&cipher, SmLinkField::Password);
        assert_eq!(secret.insert(Some(link), conn).await.unwrap(), SmUpdate::Done);
        Setup {
            org,
            member,
            account: account.uuid,
            secret: secret.uuid,
            cipher: cipher.uuid,
        }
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
            field_position: None,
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
        let (result, entry) = secret.update(change, by_machine(&setup.account), conn).await.unwrap();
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
                let result = secret.update(change, by_machine(&setup.account), &conn).await.unwrap();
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
            let other_org = test_db::organization(&conn).await.uuid;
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
            assert_eq!(secret.update(change, editor, &conn).await.unwrap(), (SmUpdate::Done, None));
        });
    }

    #[test]
    fn a_machine_does_not_change_a_password_which_others_get_too() {
        test_db::run(async |db| {
            let conn = db.conn();
            let other_org = test_db::organization(&conn).await.uuid;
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
                    project.insert(&conn).await.unwrap();
                    if let Some(can_write) = can_write {
                        let mut policies = SmGrantedAccess::find(&setup.account, &conn).await.unwrap().policies;
                        policies.push(SmAccessPolicy {
                            service_account_uuid: setup.account.clone(),
                            project_uuid: project.uuid.clone(),
                            can_write,
                        });
                        let replaced = SmGrantedAccess::replace(&setup.account, policies, None, None, &conn).await;
                        assert!(replaced.unwrap().is_ok());
                    }
                    Some(project.uuid)
                } else {
                    None
                };
                let entry = Cipher::find_by_uuid(&setup.cipher, &conn).await.unwrap();
                let other = SmSecret::new(org.clone(), project_uuid, "k".into(), "v".into(), "n".into());
                assert_eq!(other.insert(Some(request(&entry, field)), &conn).await.unwrap(), SmUpdate::Done);
                if name.ends_with("trash") {
                    assert_eq!(SmSecret::trash(&[other], &conn).await.unwrap().len(), 1);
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

            let other_org = test_db::organization(&conn).await.uuid;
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
                let (result, entry) = stored.update(change, SmEditor::default(), &conn).await.unwrap();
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
            assert_eq!(refused.insert(Some(outdated), &conn).await.unwrap(), SmUpdate::EntryConflict);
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
                    assert_eq!(secret.insert(link, &conn).await.unwrap(), SmUpdate::Done);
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
                entry.delete(&conn).await.unwrap();
                assert_eq!(all().await, 0);
                let mut secret = SmSecret::find_by_uuid(&first.secret, &conn).await.unwrap();

                // The secret: in the trash it stays and works again after a restore
                let entry = org_login(&first.org, &conn).await;
                let change = SmSecretChange {
                    link: SmLinkChange::Sync(request(&entry, SmLinkField::Password)),
                    ..SmSecretChange::default()
                };
                assert_eq!(secret.update(change, SmEditor::default(), &conn).await.unwrap().0, SmUpdate::Done);
                let ids = std::iter::once(&secret.uuid).collect();
                SmSecret::trash(std::slice::from_ref(&secret), &conn).await.unwrap();
                assert!(SmSecret::restore(&ids, &first.org, &conn).await.unwrap());
                assert_eq!(state(&secret.uuid, &first.org, &conn).await, Some(SmLinkState::Synced));
                SmSecret::trash(std::slice::from_ref(&secret), &conn).await.unwrap();
                let trash = SmSecretInfo::find_trashed_by_org(&first.org, &conn).await;
                let trash = trash.iter().map(|secret| (&secret.uuid, secret.updated_at)).collect();
                assert_eq!(SmSecret::empty_trash(&trash, &first.org, &conn).await.unwrap(), SmUpdate::Done);
                assert_eq!(all().await, 0);

                // The member: only the entries which are theirs, and only in that organization
                let second = test_db::organization(&conn).await;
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
                        let result = secret.update(change, by_machine(&setup.account), &conn).await.unwrap();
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
                SmGrantedAccess::replace(&account, policies, switch, known, &conn).await.unwrap().map(|a| a.version())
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
}
