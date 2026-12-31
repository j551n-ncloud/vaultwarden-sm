//! The Secrets Manager API, proof of concept. The paths and models follow the AGPL controllers of Bitwarden's server.
//! Not supported yet: groups and member policies, importing and exporting, and other databases than SQLite.
//!
//! Ref: <https://github.com/bitwarden/server/tree/main/src/Api/SecretsManager/Controllers>

use std::{
    collections::{HashMap, HashSet},
    hash::Hash,
};

use chrono::{DateTime, NaiveDateTime, TimeDelta, Utc};
use rocket::{
    Data, Request, Route,
    form::FromForm,
    route::{Handler, Outcome},
    serde::json::Json,
};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};

use super::events::{SmEventTarget, log_sm_event, try_log_sm_event};
use crate::{
    CONFIG,
    api::{ApiResult, EmptyResult, JsonResult, Notify, UpdateType},
    auth::{Headers, SmHeaders},
    db::{
        DbConn,
        models::{
            Cipher, CipherAccessScope, CipherId, Event, EventPosition, EventType, OrganizationId, SmAccess,
            SmAccessPolicy, SmAccessToken, SmAccessTokenId, SmConnection, SmGrantedAccess, SmLinkChange, SmLinkField,
            SmLinkRequest, SmLinkStatus, SmPrincipal, SmProject, SmProjectChange, SmProjectId, SmSecret,
            SmSecretChange, SmSecretId, SmSecretInfo, SmSecretVersion, SmSecretVersionId, SmServiceAccount,
            SmServiceAccountId, SmUpdate, SmVaultPassword, sm_is_supported, sm_unsupported_error,
        },
    },
    error::MapResult,
    util::{is_valid_symmetric_encrypted_string, parse_date},
};

pub fn routes() -> Vec<Route> {
    routes_with(sm_is_supported())
}

/// Without the tables every endpoint only answers why it doesn't work.
fn routes_with(supported: bool) -> Vec<Route> {
    let mut routes = routes![
        get_projects,
        post_project,
        put_project,
        delete_projects,
        get_secrets,
        get_project_secrets,
        get_secret,
        post_secret,
        put_secret,
        delete_secrets,
        get_trash,
        restore_secrets,
        empty_trash,
        get_secret_versions,
        restore_secret_version,
        get_service_accounts,
        post_service_account,
        put_service_account,
        delete_service_accounts,
        get_granted_policies,
        put_granted_policies,
        get_access_tokens,
        post_access_token,
        revoke_access_tokens,
        get_sm_events,
    ];
    if !supported {
        for route in &mut routes {
            route.handler = Box::new(Unsupported);
        }
    }
    routes
}

#[derive(Clone)]
struct Unsupported;

#[rocket::async_trait]
impl Handler for Unsupported {
    async fn handle<'r>(&self, request: &'r Request<'_>, _: Data<'r>) -> Outcome<'r> {
        Outcome::from(request, sm_unsupported_error())
    }
}

/// Like upstream, missing and forbidden look the same.
macro_rules! not_found {
    ($log:expr) => {
        err_code!("Resource not found.", $log, 404)
    };
}

/// The server can't read the values, but it can refuse one which clearly isn't encrypted.
fn check_encrypted(value: &str, max_len: usize, field: &str) -> EmptyResult {
    if value.len() > max_len || !is_valid_symmetric_encrypted_string(value) {
        err!(format!("The field {field} is not a valid encrypted string or is too long"))
    }
    Ok(())
}

async fn check_admin(principal: &SmPrincipal, org_id: &OrganizationId, conn: &DbConn) -> EmptyResult {
    if !principal.is_admin_of(org_id, conn).await {
        not_found!("Not an Admin or Owner of the organization")
    }
    Ok(())
}

/// The machine account, if the user may manage it.
async fn managed_account(id: &SmServiceAccountId, headers: &SmHeaders, conn: &DbConn) -> ApiResult<SmServiceAccount> {
    let Some(account) = SmServiceAccount::find_by_uuid(id, conn).await else {
        not_found!("Machine account doesn't exist")
    };
    check_admin(&headers.principal, &account.org_uuid, conn).await?;
    Ok(account)
}

/// Each entry costs a few queries, so one request can't bring any number of them.
const MAX_IDS: usize = 500;

fn check_count(count: usize) -> EmptyResult {
    if count > MAX_IDS {
        err!(format!("Only {MAX_IDS} entries are allowed at once"))
    }
    Ok(())
}

fn unique_ids<T: Eq + Hash>(ids: &[T]) -> ApiResult<HashSet<&T>> {
    check_count(ids.len())?;
    Ok(ids.iter().collect())
}

/// The error is the same for missing and forbidden, so it doesn't tell what exists.
fn bulk_results<T: Serialize + Eq + Hash>(ids: &[T], done: &HashSet<T>) -> Json<Value> {
    let results: Vec<Value> = ids
        .iter()
        .map(|id| {
            json!({
                "id": id,
                "error": (!done.contains(id)).then_some("access denied"),
                "object": "BulkDeleteResponseModel",
            })
        })
        .collect();
    list(&results)
}

async fn log_account_event(event_type: EventType, account: &SmServiceAccount, headers: &SmHeaders, conn: &DbConn) {
    log_sm_event(event_type, SmEventTarget::ServiceAccount(&account.uuid), &account.org_uuid, headers, conn).await;
}

fn list(data: &[Value]) -> Json<Value> {
    Json(json!({
        "data": data,
        "object": "list",
        "continuationToken": null,
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NameData {
    name: String,
}

#[get("/organizations/<org_id>/projects")]
async fn get_projects(org_id: OrganizationId, headers: SmHeaders, conn: DbConn) -> JsonResult {
    if !headers.principal.belongs_to(&org_id, &conn).await {
        return Ok(list(&[]));
    }
    let mut projects = Vec::new();
    for project in SmProject::find_by_org(&org_id, &conn).await {
        let access = headers.principal.access_to(&org_id, Some(&project.uuid), &conn).await;
        if access.read {
            projects.push(project.to_json(access));
        }
    }
    Ok(list(&projects))
}

#[post("/organizations/<org_id>/projects", data = "<data>")]
async fn post_project(org_id: OrganizationId, data: Json<NameData>, headers: Headers, conn: DbConn) -> JsonResult {
    let headers = SmHeaders::from(headers);
    let data = data.into_inner();
    check_admin(&headers.principal, &org_id, &conn).await?;
    check_encrypted(&data.name, 1000, "Name")?;

    let project = SmProject::new(org_id, data.name);
    project.insert(&conn).await?;
    log_sm_event(EventType::ProjectCreated, SmEventTarget::Project(&project.uuid), &project.org_uuid, &headers, &conn)
        .await;
    Ok(Json(project.to_json(SmAccess::FULL)))
}

/// Only Owners and Admins, so not a machine account with write access: that one is for the secrets in it.
#[put("/projects/<project_id>", data = "<data>")]
async fn put_project(project_id: SmProjectId, data: Json<NameData>, headers: Headers, conn: DbConn) -> JsonResult {
    let headers = SmHeaders::from(headers);
    let data = data.into_inner();
    let Some(mut project) = SmProject::find_by_uuid(&project_id, &conn).await else {
        not_found!("Project doesn't exist")
    };
    check_admin(&headers.principal, &project.org_uuid, &conn).await?;
    check_encrypted(&data.name, 1000, "Name")?;

    if !project.rename(data.name, &conn).await? {
        not_found!("The project was deleted in the meantime")
    }
    log_sm_event(EventType::ProjectEdited, SmEventTarget::Project(&project.uuid), &project.org_uuid, &headers, &conn)
        .await;
    Ok(Json(project.to_json(SmAccess::FULL)))
}

/// The secrets in them stay, but without a project, so only Owners and Admins can reach them from then on.
#[post("/projects/delete", data = "<ids>")]
async fn delete_projects(ids: Json<Vec<SmProjectId>>, headers: Headers, conn: DbConn) -> JsonResult {
    let headers = SmHeaders::from(headers);
    let mut allowed = Vec::new();
    for id in unique_ids(&ids)? {
        if let Some(project) = SmProject::find_by_uuid(id, &conn).await
            && headers.principal.is_admin_of(&project.org_uuid, &conn).await
        {
            allowed.push(project);
        }
    }
    let done = SmProject::delete(&allowed, &conn).await?;
    for project in allowed.iter().filter(|project| done.contains(&project.uuid)) {
        let target = SmEventTarget::Project(&project.uuid);
        log_sm_event(EventType::ProjectDeleted, target, &project.org_uuid, &headers, &conn).await;
    }
    Ok(bulk_results(&ids, &done))
}

/// What persons and machine accounts get to know about the connection to a vault entry, in lists and alone.
fn add_connection(
    json: &mut Value,
    principal: &SmPrincipal,
    org_id: &OrganizationId,
    connection: Option<&SmConnection>,
) {
    let status = connection.and_then(|connection| connection.status(org_id));
    json["outdated"] = Value::Bool(status.as_ref().is_some_and(SmLinkStatus::is_outdated));
    json["link"] = Value::Null;
    match principal {
        SmPrincipal::User(_) => {
            if let (Some(connection), Some(status)) = (connection, status) {
                json["link"] = connection.to_json(&status);
            }
        }
        SmPrincipal::Machine {
            ..
        } => json["connected"] = Value::Bool(status.is_some()),
    }
}

/// The secrets without their values, and those of the projects which they are in.
fn secrets_with_projects(
    principal: &SmPrincipal,
    secrets: &[(SmSecretInfo, SmAccess)],
    projects: &[SmProject],
    connections: &HashMap<SmSecretId, SmConnection>,
) -> Value {
    let projects: HashMap<&SmProjectId, &SmProject> = projects.iter().map(|p| (&p.uuid, p)).collect();
    let mut used_projects = HashMap::new();
    let mut secrets_json = Vec::new();
    for (secret, access) in secrets {
        let project = secret.project_uuid.as_ref().and_then(|id| projects.get(id).copied());
        let mut json = secret.to_json(project, *access);
        add_connection(&mut json, principal, &secret.org_uuid, connections.get(&secret.uuid));
        secrets_json.push(json);
        if let Some(project) = project {
            used_projects.insert(&project.uuid, json!({"id": project.uuid, "name": project.name}));
        }
    }
    json!({
        "secrets": secrets_json,
        "projects": used_projects.into_values().collect::<Vec<_>>(),
        "object": "SecretsWithProjectsList",
    })
}

/// The secrets the principal can read.
async fn list_secrets(
    principal: &SmPrincipal,
    org_id: &OrganizationId,
    only_project: Option<&SmProjectId>,
    conn: &DbConn,
) -> Value {
    if !principal.belongs_to(org_id, conn).await {
        return secrets_with_projects(principal, &[], &[], &HashMap::new());
    }
    let projects = SmProject::find_by_org(org_id, conn).await;
    let mut access_by_project: HashMap<Option<SmProjectId>, SmAccess> = HashMap::new();
    let mut secrets = Vec::new();

    for secret in SmSecretInfo::find_by_org(org_id, only_project, conn).await {
        let access = if let Some(access) = access_by_project.get(&secret.project_uuid) {
            *access
        } else {
            let access = principal.access_to(org_id, secret.project_uuid.as_ref(), conn).await;
            access_by_project.insert(secret.project_uuid.clone(), access);
            access
        };
        if access.read {
            secrets.push((secret, access));
        }
    }
    let connections = SmConnection::find_by_org(org_id, only_project, conn).await;
    secrets_with_projects(principal, &secrets, &projects, &connections)
}

#[get("/organizations/<org_id>/secrets")]
async fn get_secrets(org_id: OrganizationId, headers: SmHeaders, conn: DbConn) -> JsonResult {
    Ok(Json(list_secrets(&headers.principal, &org_id, None, &conn).await))
}

#[get("/projects/<project_id>/secrets")]
async fn get_project_secrets(project_id: SmProjectId, headers: SmHeaders, conn: DbConn) -> JsonResult {
    let Some(project) = SmProject::find_by_uuid(&project_id, &conn).await else {
        not_found!("Project doesn't exist")
    };
    if !headers.principal.access_to(&project.org_uuid, Some(&project.uuid), &conn).await.read {
        not_found!("No access to the project")
    }
    Ok(Json(list_secrets(&headers.principal, &project.org_uuid, Some(&project.uuid), &conn).await))
}

#[get("/secrets/<secret_id>")]
async fn get_secret(secret_id: SmSecretId, headers: SmHeaders, conn: DbConn) -> JsonResult {
    let Some((secret, connection)) = SmSecret::find_with_connection(&secret_id, &conn).await else {
        not_found!("Secret doesn't exist")
    };
    let access = headers.principal.access_to(&secret.org_uuid, secret.project_uuid.as_ref(), &conn).await;
    if !access.read {
        not_found!("No access to the secret")
    }
    log_secret_read(&secret, &headers, &conn).await?;

    let mut json = secret_json(&headers.principal, &secret, access, connection.as_ref(), &conn).await;
    json["value"] = Value::String(secret.value);
    json["note"] = Value::String(secret.note);
    if matches!(headers.principal, SmPrincipal::Machine { .. }) {
        let status = connection.and_then(|connection| connection.status(&secret.org_uuid));
        let entry = status.and_then(|status| status.vault_entry);
        json["vaultEntry"] = match entry {
            Some(entry) => entry.to_json(access.write && headers.principal.may_change_vault(&conn).await),
            None => Value::Null,
        };
    }
    Ok(Json(json))
}

async fn secret_json(
    principal: &SmPrincipal,
    secret: &SmSecret,
    access: SmAccess,
    connection: Option<&SmConnection>,
    conn: &DbConn,
) -> Value {
    let project = match &secret.project_uuid {
        Some(id) => SmProject::find_by_uuid_and_org(id, &secret.org_uuid, conn).await,
        None => None,
    };
    let mut json = secret.to_json(project.as_ref(), access);
    add_connection(&mut json, principal, &secret.org_uuid, connection);
    if matches!(principal, SmPrincipal::User(_)) {
        json["valueFromVault"] = Value::Bool(secret.from_vault);
    }
    json
}

/// The secret as it is after a change, without its value. A machine account also gets to know whether that changed the
/// vault entry too.
async fn changed_secret_json(
    principal: &SmPrincipal,
    secret: &SmSecret,
    access: SmAccess,
    is_entry_changed: bool,
    conn: &DbConn,
) -> Json<Value> {
    let connection = SmConnection::find_by_secret(&secret.uuid, conn).await;
    let mut json = secret_json(principal, secret, access, connection.as_ref(), conn).await;
    if matches!(principal, SmPrincipal::Machine { .. }) {
        json["vaultEntryChanged"] = Value::Bool(is_entry_changed);
    }
    Json(json)
}

/// The connection to a vault entry in a request: `null` isn't the same as missing.
#[derive(Default)]
enum LinkInput {
    #[default]
    Missing,
    Null,
    Object(LinkData),
}

impl<'de> Deserialize<'de> for LinkInput {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Option::deserialize(deserializer)?.map_or(Self::Null, Self::Object))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LinkData {
    cipher_id: CipherId,
    field: SmLinkField,
    field_name: Option<String>,
    /// Of a custom field in the `fields` of the cipher as the server sent it, missing if it isn't there anymore
    field_position: Option<i64>,
    /// The `revisionDate` of the cipher which the person has seen
    cipher_revision_date: String,
    kept_different: Option<bool>,
}

/// Only for persons, and only to an entry whose password they can see themselves. It has to be their own or one of the
/// organization of the secret.
async fn check_link(
    link: LinkInput,
    org_id: &OrganizationId,
    has_value: bool,
    principal: &SmPrincipal,
    conn: &DbConn,
) -> ApiResult<SmLinkChange> {
    let user_id = match (&link, principal) {
        (LinkInput::Missing, _) => return Ok(SmLinkChange::Keep),
        (_, SmPrincipal::User(user_id)) => user_id,
        (
            _,
            SmPrincipal::Machine {
                ..
            },
        ) => err!("A machine account can't change the connection of a secret"),
    };
    let LinkInput::Object(data) = link else {
        return Ok(SmLinkChange::Disconnect);
    };

    match (data.field, &data.field_name) {
        (SmLinkField::Custom, Some(name)) => check_encrypted(name, 1000, "FieldName")?,
        (SmLinkField::Custom, None) => err!("The field FieldName is required for a custom field"),
        (_, Some(_)) => err!("The field FieldName is only for a custom field"),
        (_, None) => {}
    }
    if data.field != SmLinkField::Custom && data.field_position.is_some() {
        err!("The field FieldPosition is only for a custom field")
    }
    let kept_different = data.kept_different.unwrap_or(false);
    if kept_different && has_value {
        err!("Both sides can't stay different with a new value")
    }
    let cipher_revision = parse_date(&data.cipher_revision_date).map_res("Invalid cipherRevisionDate")?;

    let Some(cipher) = Cipher::find_by_uuid(&data.cipher_id, conn).await else {
        not_found!("Cipher doesn't exist")
    };
    let access = cipher.get_access_restrictions(user_id, CipherAccessScope::User, None, conn).await;
    if access.is_none_or(|(_, hide_passwords, _)| hide_passwords) {
        not_found!("No access to the cipher or its passwords")
    }
    if cipher.deleted_at.is_some() {
        not_found!("The cipher is in the trash")
    }
    if cipher.organization_uuid.as_ref().is_some_and(|cipher_org| cipher_org != org_id) {
        err!("A secret can't be connected to an entry of another organization")
    }
    if !data.field.exists_in(cipher.atype) {
        err!("An entry of this type doesn't have the field")
    }
    Ok(SmLinkChange::Sync(SmLinkRequest {
        cipher_uuid: cipher.uuid,
        field: data.field,
        field_name: data.field_name,
        field_position: data.field_position,
        cipher_revision,
        kept_different,
    }))
}

/// The same new value as for the secret, encrypted with the key of the connected vault entry.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VaultPasswordData {
    password: String,
    /// The `revisionDate` of the `vaultEntry` which the machine account has seen
    last_known_revision_date: String,
}

/// Only for machine accounts, a person changes the entry in the vault.
fn check_vault_password(
    data: Option<VaultPasswordData>,
    has_value: bool,
    principal: &SmPrincipal,
) -> ApiResult<Option<SmVaultPassword>> {
    let Some(data) = data else {
        return Ok(None);
    };
    if matches!(principal, SmPrincipal::User(_)) {
        err!("Only a machine account can change a vault entry together with a secret")
    }
    if !has_value {
        err!("The vault entry can only be changed together with the value of the secret")
    }
    check_encrypted(&data.password, MAX_VALUE_LEN, "Password")?;
    Ok(Some(SmVaultPassword {
        password: data.password,
        last_known_revision: parse_date(&data.last_known_revision_date).map_res("Invalid lastKnownRevisionDate")?,
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SecretData {
    key: String,
    value: String,
    note: String,
    /// Ours, of the value
    expiry_date: Option<String>,
    project_ids: Option<Vec<SmProjectId>>,
    /// Ours, like the ones for an update
    #[serde(default)]
    link: LinkInput,
    vault_password: Option<VaultPasswordData>,
}

const MAX_VALUE_LEN: usize = 35_000;
/// A date as text is short
const MAX_EXPIRY_DATE_LEN: usize = 200;

/// The project a secret is to be in, if any. The caller must have write access there.
async fn target_project(
    mut project_ids: Vec<SmProjectId>,
    org_id: &OrganizationId,
    headers: &SmHeaders,
    conn: &DbConn,
) -> ApiResult<(Option<SmProjectId>, SmAccess)> {
    if project_ids.len() > 1 {
        err!("Only one project assignment is supported.")
    }
    let project_id = project_ids.pop();
    let access = headers.principal.access_to(org_id, project_id.as_ref(), conn).await;
    if !access.write {
        not_found!("No write access to the project")
    }
    if let Some(id) = &project_id
        && SmProject::find_by_uuid_and_org(id, org_id, conn).await.is_none()
    {
        not_found!("Project doesn't exist in this organization")
    }
    Ok((project_id, access))
}

async fn log_secret_event(
    event_type: EventType,
    id: &SmSecretId,
    org_id: &OrganizationId,
    headers: &SmHeaders,
    conn: &DbConn,
) {
    log_sm_event(event_type, SmEventTarget::Secret(id), org_id, headers, conn).await;
}

/// For the requests which hand out values. If the event can't be saved, for example while the database is locked for
/// too long, they fail: the event log has to tell about every value which left the server.
async fn log_secret_read(secret: &SmSecret, headers: &SmHeaders, conn: &DbConn) -> EmptyResult {
    let target = SmEventTarget::Secret(&secret.uuid);
    if let Err(error) = try_log_sm_event(EventType::SecretRetrieved, target, &secret.org_uuid, headers, conn).await {
        let log = format!("The event of a read can't be saved, so nothing is handed out: {error:#?}");
        err_code!("The event log can't be written right now. Try again.", log, 503)
    }
    Ok(())
}

#[post("/organizations/<org_id>/secrets", data = "<data>")]
async fn post_secret(org_id: OrganizationId, data: Json<SecretData>, headers: SmHeaders, conn: DbConn) -> JsonResult {
    let data = data.into_inner();
    let (project_id, access) = target_project(data.project_ids.unwrap_or_default(), &org_id, &headers, &conn).await?;
    check_encrypted(&data.key, 1000, "Key")?;
    check_encrypted(&data.value, MAX_VALUE_LEN, "Value")?;
    check_encrypted(&data.note, 10_000, "Note")?;
    if let Some(date) = &data.expiry_date {
        check_encrypted(date, MAX_EXPIRY_DATE_LEN, "ExpiryDate")?;
    }

    if data.vault_password.is_some() {
        err!("A new secret isn't connected to a vault entry yet")
    }
    let link = match check_link(data.link, &org_id, true, &headers.principal, &conn).await? {
        SmLinkChange::Sync(link) => Some(link),
        SmLinkChange::Keep | SmLinkChange::Disconnect => None,
    };

    let mut secret = SmSecret::new(org_id, project_id, data.key, data.value, data.note);
    secret.from_vault = link.is_some();
    secret.expiry_date = data.expiry_date;
    check_update(&secret.insert(link, &conn).await?)?;
    log_secret_event(EventType::SecretCreated, &secret.uuid, &secret.org_uuid, &headers, &conn).await;
    Ok(changed_secret_json(&headers.principal, &secret, access, false, &conn).await)
}

/// What is missing stays as it is. An empty list of projects isn't missing: it takes the secret out of its project.
///
/// Older clients also send `valueChanged`. It isn't needed, a value which is sent and differs replaces the stored one.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SecretUpdateData {
    key: Option<String>,
    value: Option<String>,
    note: Option<String>,
    project_ids: Option<Vec<SmProjectId>>,
    /// Ours, only together with a `value`
    expiry_date: Option<String>,
    /// The `revisionDate` the change is based on, exactly as the server sent it
    last_known_revision_date: Option<String>,
    /// Ours, only for persons
    #[serde(default)]
    link: LinkInput,
    /// Ours, only for machine accounts
    vault_password: Option<VaultPasswordData>,
}

fn parse_last_known_revision(date: Option<&str>) -> ApiResult<Option<NaiveDateTime>> {
    date.map(|date| parse_date(date).map_res("Invalid lastKnownRevisionDate")).transpose()
}

/// Needs write access where the secret is, and also where it goes if it moves to another project.
#[put("/secrets/<secret_id>", data = "<data>")]
async fn put_secret(
    secret_id: SmSecretId,
    data: Json<SecretUpdateData>,
    headers: SmHeaders,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    let data = data.into_inner();
    let Some(mut secret) = SmSecret::find_by_uuid(&secret_id, &conn).await else {
        not_found!("Secret doesn't exist")
    };
    let mut access = headers.principal.access_to(&secret.org_uuid, secret.project_uuid.as_ref(), &conn).await;
    if !access.write {
        not_found!("No write access to the secret")
    }
    let mut project = SmProjectChange::Keep;
    if let Some(project_ids) = data.project_ids {
        let (target, target_access) = target_project(project_ids, &secret.org_uuid, &headers, &conn).await?;
        project = SmProjectChange::MoveTo(target);
        access = target_access;
    }
    if data.expiry_date.is_some() && data.value.is_none() {
        err!("The expiry date can only be set together with the value")
    }
    for (value, max_len, field) in [
        (&data.key, 1000, "Key"),
        (&data.value, MAX_VALUE_LEN, "Value"),
        (&data.note, 10_000, "Note"),
        (&data.expiry_date, MAX_EXPIRY_DATE_LEN, "ExpiryDate"),
    ] {
        if let Some(value) = value {
            check_encrypted(value, max_len, field)?;
        }
    }
    let last_known_revision = parse_last_known_revision(data.last_known_revision_date.as_deref())?;
    let vault_password = check_vault_password(data.vault_password, data.value.is_some(), &headers.principal)?;
    let link = check_link(data.link, &secret.org_uuid, data.value.is_some(), &headers.principal, &conn).await?;

    let change = SmSecretChange {
        project,
        key: data.key,
        value: data.value,
        expiry_date: data.expiry_date,
        note: data.note,
        last_known_revision,
        link,
        from_vault: false,
        vault_password,
    };
    let is_entry_changed = update_secret(&mut secret, change, &headers, &conn, &nt).await?;
    Ok(changed_secret_json(&headers.principal, &secret, access, is_entry_changed, &conn).await)
}

/// Returns whether that also changed the vault entry it is connected to.
async fn update_secret(
    secret: &mut SmSecret,
    change: SmSecretChange,
    headers: &SmHeaders,
    conn: &DbConn,
    nt: &Notify<'_>,
) -> ApiResult<bool> {
    let editor = headers.principal.as_editor_in(&secret.org_uuid, conn).await;
    let (result, changed_entry) = secret.update(change, editor, conn).await?;
    check_update(&result)?;
    if result == SmUpdate::Done {
        log_secret_event(EventType::SecretEdited, &secret.uuid, &secret.org_uuid, headers, conn).await;
    }
    let Some(cipher_id) = changed_entry else {
        return Ok(false);
    };
    // It is saved already, now the same follows as when a person changes the entry
    if let Some(cipher) = Cipher::find_by_uuid(&cipher_id, conn).await {
        let user_ids = cipher.update_users_revision(conn).await;
        nt.send_cipher_update(UpdateType::SyncCipherUpdate, &cipher, &user_ids, None, None, conn).await;
    }
    let target = SmEventTarget::VaultEntry(&cipher_id, &secret.uuid);
    log_sm_event(EventType::CipherUpdated, target, &secret.org_uuid, headers, conn).await;
    Ok(true)
}

fn check_update(result: &SmUpdate) -> EmptyResult {
    match result {
        SmUpdate::Done | SmUpdate::Unchanged => Ok(()),
        SmUpdate::Gone => not_found!("The secret or the vault entry was moved or deleted in the meantime"),
        SmUpdate::Conflict => {
            err_code!("The secret was changed in the meantime. Get it again and repeat the change.", 409)
        }
        SmUpdate::EntryConflict => {
            err_code!("The vault entry was changed in the meantime. Get it again and repeat the change.", 409)
        }
    }
}

/// Moves secrets to the trash, from where only an Owner or Admin can restore them.
#[post("/secrets/delete", data = "<ids>")]
async fn delete_secrets(ids: Json<Vec<SmSecretId>>, headers: SmHeaders, conn: DbConn) -> JsonResult {
    let mut allowed = Vec::new();
    for id in unique_ids(&ids)? {
        if let Some(secret) = SmSecret::find_by_uuid(id, &conn).await
            && headers.principal.access_to(&secret.org_uuid, secret.project_uuid.as_ref(), &conn).await.write
        {
            allowed.push(secret);
        }
    }
    let done = SmSecret::trash(&allowed, &conn).await?;
    for secret in allowed.iter().filter(|secret| done.contains(&secret.uuid)) {
        log_secret_event(EventType::SecretDeleted, &secret.uuid, &secret.org_uuid, &headers, &conn).await;
    }
    Ok(bulk_results(&ids, &done))
}

#[get("/secrets/<org_id>/trash")]
async fn get_trash(org_id: OrganizationId, headers: Headers, conn: DbConn) -> JsonResult {
    let headers = SmHeaders::from(headers);
    check_admin(&headers.principal, &org_id, &conn).await?;
    // With the projects they return to when they are restored
    let projects = SmProject::find_by_org(&org_id, &conn).await;
    let secrets: Vec<_> = SmSecretInfo::find_trashed_by_org(&org_id, &conn)
        .await
        .into_iter()
        .map(|secret| (secret, SmAccess::FULL))
        .collect();
    // Without the connections, they only matter again after a restore
    Ok(Json(secrets_with_projects(&headers.principal, &secrets, &projects, &HashMap::new())))
}

#[post("/secrets/<org_id>/trash/restore", data = "<ids>")]
async fn restore_secrets(
    org_id: OrganizationId,
    ids: Json<Vec<SmSecretId>>,
    headers: Headers,
    conn: DbConn,
) -> EmptyResult {
    let headers = SmHeaders::from(headers);
    check_admin(&headers.principal, &org_id, &conn).await?;
    let ids = unique_ids(&ids)?;
    if !SmSecret::restore(&ids, &org_id, &conn).await? {
        not_found!("Not all of the secrets are in the trash of the organization")
    }
    for id in ids {
        log_secret_event(EventType::SecretRestored, id, &org_id, &headers, &conn).await;
    }
    Ok(())
}

/// With the revision that was shown, so that a secret which was changed since then isn't deleted.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TrashedSecret {
    id: SmSecretId,
    revision_date: String,
}

/// Deletes for good, with the versions, but only what is in the trash.
#[post("/secrets/<org_id>/trash/empty", data = "<secrets>")]
async fn empty_trash(
    org_id: OrganizationId,
    secrets: Json<Vec<TrashedSecret>>,
    headers: Headers,
    conn: DbConn,
) -> EmptyResult {
    let headers = SmHeaders::from(headers);
    check_admin(&headers.principal, &org_id, &conn).await?;
    check_count(secrets.len())?;
    let mut revisions = HashMap::new();
    for secret in secrets.iter() {
        revisions.insert(&secret.id, parse_date(&secret.revision_date).map_res("Invalid revisionDate")?);
    }
    match SmSecret::empty_trash(&revisions, &org_id, &conn).await? {
        SmUpdate::Done => {}
        SmUpdate::Conflict => {
            err_code!("One of the secrets was changed in the meantime, so nothing was deleted.", 409)
        }
        _ => not_found!("Not all of the secrets are in the trash of the organization"),
    }
    for id in revisions.into_keys() {
        log_secret_event(EventType::SecretPermanentlyDeleted, id, &org_id, &headers, &conn).await;
    }
    Ok(())
}

/// The values the secret had before, the newest first.
#[get("/secrets/<secret_id>/versions")]
async fn get_secret_versions(secret_id: SmSecretId, headers: SmHeaders, conn: DbConn) -> JsonResult {
    let Some(secret) = SmSecret::find_by_uuid(&secret_id, &conn).await else {
        not_found!("Secret doesn't exist")
    };
    if !headers.principal.access_to(&secret.org_uuid, secret.project_uuid.as_ref(), &conn).await.read {
        not_found!("No access to the secret")
    }
    let versions = SmSecretVersion::find_by_secret(&secret.uuid, &conn).await;
    // It hands out values, like getting the secret itself
    log_secret_read(&secret, &headers, &conn).await?;
    let is_person = matches!(headers.principal, SmPrincipal::User(_));
    let versions: Vec<Value> = versions
        .iter()
        .map(|version| {
            let mut json = version.to_json();
            if is_person {
                json["fromVault"] = Value::Bool(version.from_vault);
            }
            json
        })
        .collect();
    Ok(list(&versions))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RestoreVersionData {
    version_id: SmSecretVersionId,
    /// Like for [`SecretUpdateData`]
    last_known_revision_date: Option<String>,
    /// The value of that version for the vault entry
    vault_password: Option<VaultPasswordData>,
}

/// Puts an earlier value back. The current one becomes a version, so this can be undone the same way.
#[put("/secrets/<secret_id>/versions/restore", data = "<data>")]
async fn restore_secret_version(
    secret_id: SmSecretId,
    data: Json<RestoreVersionData>,
    headers: SmHeaders,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    let data = data.into_inner();
    let Some(mut secret) = SmSecret::find_by_uuid(&secret_id, &conn).await else {
        not_found!("Secret doesn't exist")
    };
    let access = headers.principal.access_to(&secret.org_uuid, secret.project_uuid.as_ref(), &conn).await;
    if !access.write {
        not_found!("No write access to the secret")
    }
    let Some(version) = SmSecretVersion::find_by_uuid_and_secret(&data.version_id, &secret.uuid, &conn).await else {
        not_found!("Version doesn't exist or belongs to another secret")
    };

    let change = SmSecretChange {
        value: Some(version.value),
        expiry_date: version.expiry_date,
        from_vault: version.from_vault,
        last_known_revision: parse_last_known_revision(data.last_known_revision_date.as_deref())?,
        vault_password: check_vault_password(data.vault_password, true, &headers.principal)?,
        ..SmSecretChange::default()
    };
    let is_entry_changed = update_secret(&mut secret, change, &headers, &conn, &nt).await?;
    Ok(changed_secret_json(&headers.principal, &secret, access, is_entry_changed, &conn).await)
}

#[get("/organizations/<org_id>/service-accounts")]
async fn get_service_accounts(org_id: OrganizationId, headers: Headers, conn: DbConn) -> JsonResult {
    let headers = SmHeaders::from(headers);
    check_admin(&headers.principal, &org_id, &conn).await?;
    let accounts = SmServiceAccount::find_by_org(&org_id, &conn).await;
    Ok(list(&accounts.iter().map(SmServiceAccount::to_json).collect::<Vec<_>>()))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ServiceAccountData {
    name: String,
    /// Ours, upstream needs a second request for it
    project_granted_policy_requests: Option<Vec<GrantedPolicyData>>,
    /// Ours
    may_change_vault: Option<bool>,
}

#[post("/organizations/<org_id>/service-accounts", data = "<data>")]
async fn post_service_account(
    org_id: OrganizationId,
    data: Json<ServiceAccountData>,
    headers: Headers,
    conn: DbConn,
) -> JsonResult {
    let headers = SmHeaders::from(headers);
    let data = data.into_inner();
    check_admin(&headers.principal, &org_id, &conn).await?;
    check_encrypted(&data.name, 1000, "Name")?;

    let mut account = SmServiceAccount::new(org_id, data.name);
    account.may_change_vault = data.may_change_vault.unwrap_or(false);
    let requests = data.project_granted_policy_requests.unwrap_or_default();
    let policies = check_granted_policies(&account, requests, &conn).await?;
    account.insert(&policies, &conn).await?;
    log_account_event(EventType::ServiceAccountCreated, &account, &headers, &conn).await;
    if !policies.is_empty() || account.may_change_vault {
        log_account_event(EventType::ServiceAccountAccessChanged, &account, &headers, &conn).await;
    }
    Ok(Json(account.to_json()))
}

#[put("/service-accounts/<account_id>", data = "<data>")]
async fn put_service_account(
    account_id: SmServiceAccountId,
    data: Json<NameData>,
    headers: Headers,
    conn: DbConn,
) -> JsonResult {
    let headers = SmHeaders::from(headers);
    let data = data.into_inner();
    let mut account = managed_account(&account_id, &headers, &conn).await?;
    check_encrypted(&data.name, 1000, "Name")?;
    if !account.rename(data.name, &conn).await? {
        not_found!("The machine account was deleted in the meantime")
    }
    log_account_event(EventType::ServiceAccountRenamed, &account, &headers, &conn).await;
    Ok(Json(account.to_json()))
}

/// Deletes their access tokens too, which ends their sessions at once.
#[post("/service-accounts/delete", data = "<ids>")]
async fn delete_service_accounts(ids: Json<Vec<SmServiceAccountId>>, headers: Headers, conn: DbConn) -> JsonResult {
    let headers = SmHeaders::from(headers);
    let mut allowed = Vec::new();
    for id in unique_ids(&ids)? {
        if let Some(account) = SmServiceAccount::find_by_uuid(id, &conn).await
            && headers.principal.is_admin_of(&account.org_uuid, &conn).await
        {
            allowed.push(account);
        }
    }
    let done = SmServiceAccount::delete(&allowed, &conn).await?;
    for account in allowed.iter().filter(|account| done.contains(&account.uuid)) {
        log_account_event(EventType::ServiceAccountDeleted, account, &headers, &conn).await;
    }
    Ok(bulk_results(&ids, &done))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GrantedPoliciesData {
    project_granted_policy_requests: Vec<GrantedPolicyData>,
    /// Ours: the `accessVersion` the change is based on, exactly as the server sent it
    last_known_access_version: Option<String>,
    /// Ours. Missing leaves it as it is
    may_change_vault: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GrantedPolicyData {
    granted_id: SmProjectId,
    read: bool,
    write: bool,
}

async fn check_granted_policies(
    account: &SmServiceAccount,
    requests: Vec<GrantedPolicyData>,
    conn: &DbConn,
) -> ApiResult<Vec<SmAccessPolicy>> {
    check_count(requests.len())?;
    let mut seen = HashSet::new();
    let mut policies = Vec::new();
    for request in requests {
        if !request.read {
            err!("Resources must be granted read access")
        }
        if !seen.insert(request.granted_id.clone()) {
            err!("Resources must be unique")
        }
        if SmProject::find_by_uuid_and_org(&request.granted_id, &account.org_uuid, conn).await.is_none() {
            not_found!("Project doesn't exist in the organization of the machine account")
        }
        policies.push(SmAccessPolicy {
            service_account_uuid: account.uuid.clone(),
            project_uuid: request.granted_id,
            can_write: request.write,
        });
    }
    Ok(policies)
}

fn granted_access_json(access: &SmGrantedAccess) -> Json<Value> {
    let granted: Vec<Value> = access
        .policies
        .iter()
        .map(|p| json!({"accessPolicy": {"grantedProjectId": p.project_uuid, "read": true, "write": p.can_write}}))
        .collect();
    Json(json!({
        "grantedProjectPolicies": granted,
        "mayChangeVault": access.may_change_vault,
        "accessVersion": access.version(),
        "object": "ServiceAccountGrantedPoliciesPermissionDetails",
    }))
}

#[get("/service-accounts/<account_id>/granted-policies")]
async fn get_granted_policies(account_id: SmServiceAccountId, headers: Headers, conn: DbConn) -> JsonResult {
    let headers = SmHeaders::from(headers);
    let account = managed_account(&account_id, &headers, &conn).await?;
    let Some(access) = SmGrantedAccess::find(&account.uuid, &conn).await else {
        not_found!("The machine account was deleted in the meantime")
    };
    Ok(granted_access_json(&access))
}

#[put("/service-accounts/<account_id>/granted-policies", data = "<data>")]
async fn put_granted_policies(
    account_id: SmServiceAccountId,
    data: Json<GrantedPoliciesData>,
    headers: Headers,
    conn: DbConn,
) -> JsonResult {
    let headers = SmHeaders::from(headers);
    let account = managed_account(&account_id, &headers, &conn).await?;
    let data = data.into_inner();
    let policies = check_granted_policies(&account, data.project_granted_policy_requests, &conn).await?;
    let known = data.last_known_access_version;
    let access = match SmGrantedAccess::replace(&account.uuid, policies, data.may_change_vault, known, &conn).await? {
        Ok(access) => access,
        Err(SmUpdate::Conflict) => {
            err_code!("The access was changed in the meantime. Get it again and repeat the change.", 409)
        }
        Err(_) => not_found!("The machine account was deleted in the meantime"),
    };
    log_account_event(EventType::ServiceAccountAccessChanged, &account, &headers, &conn).await;

    Ok(granted_access_json(&access))
}

#[get("/service-accounts/<account_id>/access-tokens")]
async fn get_access_tokens(account_id: SmServiceAccountId, headers: Headers, conn: DbConn) -> JsonResult {
    let headers = SmHeaders::from(headers);
    let account = managed_account(&account_id, &headers, &conn).await?;
    let tokens = SmAccessToken::find_by_service_account(&account.uuid, &conn).await;
    Ok(list(&tokens.iter().map(SmAccessToken::to_json).collect::<Vec<_>>()))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AccessTokenData {
    name: String,
    encrypted_payload: String,
    key: String,
    expire_at: Option<DateTime<Utc>>,
}

#[post("/service-accounts/<account_id>/access-tokens", data = "<data>")]
async fn post_access_token(
    account_id: SmServiceAccountId,
    data: Json<AccessTokenData>,
    headers: Headers,
    conn: DbConn,
) -> JsonResult {
    let headers = SmHeaders::from(headers);
    let data = data.into_inner();
    let account = managed_account(&account_id, &headers, &conn).await?;
    check_encrypted(&data.name, 200, "Name")?;
    check_encrypted(&data.encrypted_payload, 4000, "EncryptedPayload")?;
    check_encrypted(&data.key, 4000, "Key")?;
    if data.expire_at.is_some_and(|expire_at| expire_at <= Utc::now()) {
        err!("Please select an expiration date that is in the future.")
    }

    let (token, client_secret) = SmAccessToken::new(
        account.uuid.clone(),
        data.name,
        data.encrypted_payload,
        data.key,
        data.expire_at.map(|expire_at| expire_at.naive_utc()),
    );
    token.insert(&conn).await?;
    log_account_event(EventType::ServiceAccountTokenCreated, &account, &headers, &conn).await;

    // The only time the client secret is sent
    let mut json = token.to_json();
    json["clientSecret"] = Value::String(client_secret);
    json["object"] = Value::String("accessTokenCreation".to_owned());
    Ok(Json(json))
}

#[derive(Deserialize)]
struct RevokeData {
    ids: Vec<SmAccessTokenId>,
}

#[post("/service-accounts/<account_id>/access-tokens/revoke", data = "<data>")]
async fn revoke_access_tokens(
    account_id: SmServiceAccountId,
    data: Json<RevokeData>,
    headers: Headers,
    conn: DbConn,
) -> EmptyResult {
    let headers = SmHeaders::from(headers);
    let account = managed_account(&account_id, &headers, &conn).await?;
    let ids = unique_ids(&data.ids)?;
    if !SmAccessToken::revoke(&ids, &account.uuid, &conn).await? {
        not_found!("Not all of the tokens belong to the machine account")
    }
    // One for each token, though the event log has no column for which one it was
    for _ in &ids {
        log_account_event(EventType::ServiceAccountTokenRevoked, &account, &headers, &conn).await;
    }
    Ok(())
}

/// Both ends are optional, like upstream: without them it is the last 30 days.
#[derive(FromForm)]
struct SmEventRange {
    start: Option<String>,
    end: Option<String>,
    #[field(name = "continuationToken")]
    continuation_token: Option<String>,
}

impl SmEventRange {
    fn dates(&self) -> ApiResult<(NaiveDateTime, NaiveDateTime)> {
        let end = match &self.end {
            Some(end) => parse_date(end).map_res("Invalid end date")?,
            None => Utc::now().naive_utc(),
        };
        let start = match &self.start {
            Some(start) => parse_date(start).map_res("Invalid start date")?,
            None => end.checked_sub_signed(TimeDelta::days(30)).map_res("Invalid end date")?,
        };
        Ok((start, end))
    }
}

/// All Secrets Manager events of the organization, the newest first and in pages. This endpoint is ours, upstream has
/// none for the whole organization. It is empty when the event log is off (`ORG_EVENTS_ENABLED`).
#[get("/organizations/<org_id>/sm-events?<range..>")]
async fn get_sm_events(org_id: OrganizationId, range: SmEventRange, headers: Headers, conn: DbConn) -> JsonResult {
    const PAGE_SIZE: usize = 200;

    let headers = SmHeaders::from(headers);
    check_admin(&headers.principal, &org_id, &conn).await?;
    let (start, end) = range.dates()?;
    let after = match &range.continuation_token {
        Some(token) => Some(EventPosition::from_token(token).map_res("Invalid continuation token")?),
        None => None,
    };
    let (events, next) = if CONFIG.org_events_enabled() {
        Event::find_secrets_manager_by_org(&org_id, &start, &end, after, PAGE_SIZE, &conn).await
    } else {
        (Vec::new(), None)
    };
    Ok(Json(json!({
        "data": events.iter().map(Event::to_json).collect::<Vec<_>>(),
        "object": "list",
        "continuationToken": next.map(|next| next.to_token()),
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::notifications::{WS_USERS, WebSocketUsers};
    #[cfg(sqlite)]
    use crate::{
        auth::ClientIp,
        db::{
            models::{
                Collection, CollectionCipher, CollectionId, CollectionUser, Device, Membership, MembershipType, User,
            },
            test_db,
        },
    };
    use std::sync::Arc;

    fn rocket_with_notify() -> rocket::Rocket<rocket::Build> {
        rocket::build().manage::<Arc<WebSocketUsers>>(Arc::clone(&WS_USERS))
    }

    #[cfg(sqlite)]
    async fn headers(member: &Membership, conn: &DbConn) -> Headers {
        Headers {
            host: "http://localhost".into(),
            device: Device::new("test".to_owned().into(), member.user_uuid.clone(), "test".into(), 9),
            user: User::find_by_uuid(&member.user_uuid, conn).await.unwrap(),
            ip: ClientIp {
                ip: "127.0.0.1".parse().unwrap(),
            },
        }
    }

    /// Of the form the server expects from the clients.
    #[cfg(sqlite)]
    fn encrypted(text: &str) -> String {
        let part = |text: String| data_encoding::BASE64.encode(text.as_bytes());
        format!("2.{}|{}|{}", part("i".repeat(16)), part(format!("{text:16}")), part("m".repeat(32)))
    }

    #[cfg(sqlite)]
    #[test]
    fn the_trash_tells_the_project_a_secret_returns_to() {
        test_db::run(async |db| {
            let conn = db.conn();
            let org = test_db::organization(&conn).await.uuid;
            let owner = test_db::member(&conn, &org, MembershipType::Owner, &[]).await.1;
            let projects = ["used", "kept", "deleted"].map(|name| SmProject::new(org.clone(), encrypted(name)));
            let [used, kept, deleted] = &projects;
            let mut secrets = Vec::new();
            for project in [Some(used), Some(used), Some(kept), Some(deleted), None] {
                if let Some(project) = project
                    && SmProject::find_by_uuid(&project.uuid, &conn).await.is_none()
                {
                    project.insert(&conn).await.unwrap();
                }
                let new = || encrypted("text");
                let secret = SmSecret::new(org.clone(), project.map(|p| p.uuid.clone()), new(), new(), new());
                secret.insert(None, &conn).await.unwrap();
                secrets.push(secret);
            }
            let before = list_secrets(&SmPrincipal::User(owner.user_uuid.clone()), &org, None, &conn).await;

            // All but the one in the project `kept`
            let trashed: Vec<SmSecret> =
                secrets.iter().filter(|s| s.project_uuid.as_ref() != Some(&kept.uuid)).cloned().collect();
            assert_eq!(SmSecret::trash(&trashed, &conn).await.unwrap().len(), 4);
            SmProject::delete(std::slice::from_ref(deleted), &conn).await.unwrap();

            let trash = get_trash(org.clone(), headers(&owner, &conn).await, db.conn()).await.unwrap().0;
            let in_used = json!([{"id": used.uuid, "name": used.name}]);
            assert_eq!(trash["projects"], in_used);
            assert_eq!(trash["object"], before["object"]);
            let listed = trash["secrets"].as_array().unwrap();
            assert_eq!(listed.len(), 4);
            for secret in &trashed {
                let json = listed.iter().find(|json| json["id"] == *secret.uuid).unwrap();
                let expected = if secret.project_uuid.as_ref() == Some(&used.uuid) {
                    in_used.clone()
                } else {
                    json!([])
                };
                assert_eq!(json["projects"], expected);
                // The same form as before in the normal list
                let normal =
                    before["secrets"].as_array().unwrap().iter().find(|json| json["id"] == *secret.uuid).unwrap();
                let keys = |json: &Value| json.as_object().unwrap().keys().cloned().collect::<HashSet<_>>();
                assert_eq!(keys(json), keys(normal));
            }

            // And that is where it goes
            let ids = Json(vec![trashed[0].uuid.clone()]);
            restore_secrets(org.clone(), ids, headers(&owner, &conn).await, db.conn()).await.unwrap();
            let restored = SmSecret::find_by_uuid(&trashed[0].uuid, &conn).await.unwrap();
            assert_eq!(restored.project_uuid.as_ref(), Some(&used.uuid));
        });
    }

    #[cfg(sqlite)]
    #[test]
    fn restoring_a_version_checks_the_known_revision() {
        test_db::run(async |db| {
            let conn = db.conn();
            let org = test_db::organization(&conn).await.uuid;
            let owner = test_db::member(&conn, &org, MembershipType::Owner, &[]).await.1;
            let secret = SmSecret::new(org.clone(), None, encrypted("key"), encrypted("first"), encrypted("note"));
            secret.insert(None, &conn).await.unwrap();
            let id = &secret.uuid;
            let rocket = rocket_with_notify();
            let nt = rocket::State::get(&rocket).unwrap();
            let put = async |body: Value| {
                let data = Json(serde_json::from_value(body).unwrap());
                put_secret(id.clone(), data, headers(&owner, &conn).await.into(), db.conn(), nt).await.unwrap().0
            };
            let restore = async |known: Option<Value>| {
                let versions = SmSecretVersion::find_by_secret(id, &conn).await;
                let first = versions.iter().map(SmSecretVersion::to_json).find(|v| v["value"] == encrypted("first"));
                let mut body = json!({"versionId": first.unwrap()["id"]});
                if let Some(known) = known {
                    body["lastKnownRevisionDate"] = known;
                }
                let data = Json(serde_json::from_value(body).unwrap());
                restore_secret_version(id.clone(), data, headers(&owner, &conn).await.into(), db.conn(), nt).await
            };
            let value = async || SmSecret::find_by_uuid(id, &conn).await.unwrap().value;

            let opened = put(json!({"value": encrypted("second")})).await["revisionDate"].clone();
            let current = put(json!({"value": encrypted("third")})).await["revisionDate"].clone();
            let conflict = restore(Some(opened)).await.unwrap_err();
            assert!(conflict.message().contains("changed in the meantime"));
            assert!(restore(Some(json!("yesterday"))).await.unwrap_err().message().contains("lastKnownRevisionDate"));
            assert_eq!(value().await, encrypted("third"));

            restore(Some(current)).await.unwrap();
            assert_eq!(value().await, encrypted("first"));
            // The CLI doesn't send it
            for known in [None, Some(Value::Null)] {
                put(json!({"value": encrypted("other")})).await;
                restore(known).await.unwrap();
                assert_eq!(value().await, encrypted("first"));
            }
        });
    }

    #[cfg(sqlite)]
    #[test]
    fn the_access_has_a_version_for_the_next_change() {
        test_db::run(async |db| {
            let conn = db.conn();
            let org = test_db::organization(&conn).await.uuid;
            let owner = test_db::member(&conn, &org, MembershipType::Owner, &[]).await.1;
            let project = SmProject::new(org.clone(), encrypted("project"));
            project.insert(&conn).await.unwrap();
            let account = SmServiceAccount::new(org.clone(), encrypted("machine"));
            account.insert(&[], &conn).await.unwrap();
            let id = &account.uuid;
            let get =
                async || get_granted_policies(id.clone(), headers(&owner, &conn).await, db.conn()).await.unwrap().0;
            let put = async |mut body: Value, granted: bool| {
                let grant = json!({"grantedId": project.uuid, "read": true, "write": false});
                body["projectGrantedPolicyRequests"] = json!(granted.then_some(grant).as_slice());
                let data = Json(serde_json::from_value(body).unwrap());
                put_granted_policies(id.clone(), data, headers(&owner, &conn).await, db.conn()).await
            };

            let none = get().await;
            assert_eq!(none["grantedProjectPolicies"], json!([]));
            assert!(none["accessVersion"].is_string());

            let granted = put(json!({"lastKnownAccessVersion": none["accessVersion"]}), true).await.unwrap().0;
            assert_ne!(granted["accessVersion"], none["accessVersion"]);
            assert_eq!(granted, get().await);

            let conflict = put(json!({"lastKnownAccessVersion": none["accessVersion"]}), false).await.unwrap_err();
            assert!(conflict.message().contains("changed in the meantime"));
            assert_eq!(granted, get().await);

            // The dialog renames the account in between
            let name = Json(NameData {
                name: encrypted("renamed"),
            });
            put_service_account(id.clone(), name, headers(&owner, &conn).await, db.conn()).await.unwrap();
            let revoked = put(json!({"lastKnownAccessVersion": granted["accessVersion"]}), false).await.unwrap().0;
            assert_eq!(revoked, none);

            for unknown in [json!({}), json!({"lastKnownAccessVersion": null})] {
                assert_eq!(put(unknown, true).await.unwrap().0, granted);
            }

            // The switch is off until somebody turns it on, and stays when it is missing
            assert_eq!(granted["mayChangeVault"], false);
            let on = put(json!({"mayChangeVault": true}), true).await.unwrap().0;
            assert_eq!(on["mayChangeVault"], true);
            assert_ne!(on["accessVersion"], granted["accessVersion"]);
            assert_eq!(put(json!({}), true).await.unwrap().0, on);
            let accounts = get_service_accounts(org.clone(), headers(&owner, &conn).await, db.conn()).await.unwrap().0;
            assert_eq!(accounts["data"][0]["mayChangeVault"], true);
            for (switch, expected) in [(json!(null), false), (json!(false), false), (json!(true), true)] {
                let data = json!({"name": encrypted("new"), "mayChangeVault": switch});
                let data = Json(serde_json::from_value(data).unwrap());
                let account = post_service_account(org.clone(), data, headers(&owner, &conn).await, db.conn()).await;
                assert_eq!(account.unwrap().0["mayChangeVault"], expected);
            }
        });
    }

    #[test]
    fn too_many_entries_are_refused() {
        assert!(check_count(0).is_ok());
        assert!(check_count(MAX_IDS).is_ok());
        assert!(check_count(MAX_IDS + 1).is_err());
    }

    #[test]
    fn every_endpoint_tells_when_the_database_is_not_supported() {
        let routes = routes_with(false);
        assert_eq!(routes.len(), 25);
        let requests: Vec<_> = routes.iter().map(|r| (r.method, r.uri.path().replace(['<', '>'], ""))).collect();
        let client = rocket::local::blocking::Client::untracked(rocket_with_notify().mount("/", routes)).unwrap();
        for (method, path) in requests {
            let response = client.req(method, path.clone()).dispatch();
            assert_eq!(response.status().code, 400, "{method} {path}");
            assert!(response.into_string().unwrap().contains("only available with a SQLite database"));
        }
    }

    /// A login of the organization, in a collection if there is one.
    #[cfg(sqlite)]
    async fn entry(org: Option<&OrganizationId>, collection: Option<&CollectionId>, conn: &DbConn) -> Cipher {
        let mut cipher = Cipher::new(1);
        cipher.organization_uuid = org.cloned();
        cipher.key = Some(encrypted("cipher key"));
        cipher.data = json!({"username": encrypted("user"), "password": encrypted("password")}).to_string();
        cipher.save(conn).await.unwrap();
        if let Some(collection) = collection {
            CollectionCipher::save(&cipher.uuid, collection, conn).await.unwrap();
        }
        cipher
    }

    #[cfg(sqlite)]
    fn link_to(cipher: &Cipher) -> Value {
        json!({
            "cipherId": cipher.uuid,
            "field": "password",
            "cipherRevisionDate": crate::util::format_date(&cipher.updated_at),
        })
    }

    #[cfg(sqlite)]
    #[test]
    fn the_expiry_date_is_only_set_with_a_value() {
        test_db::run(async |db| {
            let conn = db.conn();
            let rocket = rocket_with_notify();
            let nt = rocket::State::get(&rocket).unwrap();
            let org = test_db::organization(&conn).await.uuid;
            let owner = test_db::member(&conn, &org, MembershipType::Owner, &[]).await.1;
            let post = async |date: Value| {
                let body = json!({
                    "key": encrypted("k"), "value": encrypted("v"), "note": encrypted("n"), "expiryDate": date,
                });
                let data = Json(serde_json::from_value(body).unwrap());
                post_secret(org.clone(), data, headers(&owner, &conn).await.into(), db.conn()).await
            };
            let too_long = format!("2.{}|{}|{}", "A".repeat(22) + "==", "A".repeat(200), "A".repeat(43) + "=");
            // Only its length is wrong
            assert!(is_valid_symmetric_encrypted_string(&too_long));
            let invalid = [json!("2026-12-31T00:00:00Z"), json!(""), json!(too_long)];
            for date in &invalid {
                assert!(post(date.clone()).await.unwrap_err().message().contains("ExpiryDate"));
            }
            assert_eq!(post(Value::Null).await.unwrap().0["expiryDate"], Value::Null);
            let created = post(json!(encrypted("first"))).await.unwrap().0;
            assert_eq!(created["expiryDate"], encrypted("first"));

            let id: SmSecretId = serde_json::from_value(created["id"].clone()).unwrap();
            let put = async |body: Value| {
                let data = Json(serde_json::from_value(body).unwrap());
                put_secret(id.clone(), data, headers(&owner, &conn).await.into(), db.conn(), nt).await
            };
            let error = put(json!({"expiryDate": encrypted("alone")})).await.unwrap_err();
            assert!(error.message().contains("together with the value"));
            for date in &invalid {
                let error = put(json!({"value": encrypted("x"), "expiryDate": date})).await.unwrap_err();
                assert!(error.message().contains("ExpiryDate"));
            }
            assert_eq!(put(json!({"note": encrypted("x")})).await.unwrap().0["expiryDate"], encrypted("first"));
            let body = json!({"value": encrypted("second"), "expiryDate": encrypted("second")});
            assert_eq!(put(body).await.unwrap().0["expiryDate"], encrypted("second"));
            assert_eq!(put(json!({"value": encrypted("third")})).await.unwrap().0["expiryDate"], Value::Null);

            // A version brings its date back
            let versions = SmSecretVersion::find_by_secret(&id, &conn).await;
            let version = versions.iter().find(|v| v.value == encrypted("second")).unwrap();
            assert_eq!(version.to_json().get("expiryDate"), None);
            let data = Json(serde_json::from_value(json!({"versionId": version.uuid})).unwrap());
            let headers_of_owner = headers(&owner, &conn).await.into();
            let restored = restore_secret_version(id.clone(), data, headers_of_owner, db.conn(), nt).await.unwrap().0;
            assert_eq!(restored["expiryDate"], encrypted("second"));

            // In all lists
            let listed = get_secrets(org.clone(), headers(&owner, &conn).await.into(), db.conn()).await.unwrap().0;
            let find = |list: &Value| {
                list["secrets"].as_array().unwrap().iter().find(|json| json["id"] == *id).unwrap()["expiryDate"].clone()
            };
            assert_eq!(find(&listed), encrypted("second"));
            let ids = Json(vec![id.clone()]);
            delete_secrets(ids, headers(&owner, &conn).await.into(), db.conn()).await.unwrap();
            let trash = get_trash(org.clone(), headers(&owner, &conn).await, db.conn()).await.unwrap().0;
            assert_eq!(find(&trash), encrypted("second"));
        });
    }

    #[cfg(sqlite)]
    #[test]
    fn a_machine_gets_the_custom_field_a_person_has_connected() {
        test_db::run(async |db| {
            let conn = db.conn();
            let org = test_db::organization(&conn).await.uuid;
            let owner = test_db::member(&conn, &org, MembershipType::Owner, &[]).await.1;
            let project = SmProject::new(org.clone(), encrypted("project"));
            project.insert(&conn).await.unwrap();
            let account = SmServiceAccount::new(org.clone(), encrypted("machine"));
            let policy = SmAccessPolicy {
                service_account_uuid: account.uuid.clone(),
                project_uuid: project.uuid.clone(),
                can_write: true,
            };
            account.insert(&[policy], &conn).await.unwrap();
            let mut cipher = entry(Some(&org), None, &conn).await;
            let fields = |value: &str| {
                let field =
                    |name: &str, value: &str| json!({"type": 1, "name": encrypted(name), "value": encrypted(value)});
                Some(json!([field("first", "not connected"), field("second", value)]).to_string())
            };
            cipher.fields = fields("old");
            cipher.save(&conn).await.unwrap();

            let mut link = link_to(&cipher);
            link.as_object_mut().unwrap().extend(
                json!({"field": "custom", "fieldName": encrypted("linked"), "fieldPosition": 1})
                    .as_object()
                    .unwrap()
                    .clone(),
            );
            let body = json!({
                "key": encrypted("k"), "value": encrypted("v"), "note": encrypted("n"),
                "projectIds": [project.uuid], "link": link,
            });
            let data = Json(serde_json::from_value(body).unwrap());
            let created = post_secret(org.clone(), data, headers(&owner, &conn).await.into(), db.conn());
            let id: SmSecretId = serde_json::from_value(created.await.unwrap().0["id"].clone()).unwrap();

            cipher.fields = fields("new");
            cipher.save(&conn).await.unwrap();
            let as_machine = || SmHeaders {
                principal: SmPrincipal::Machine {
                    service_account_uuid: account.uuid.clone(),
                    org_uuid: org.clone(),
                },
                device_type: None,
                ip: ClientIp {
                    ip: "127.0.0.1".parse().unwrap(),
                },
            };
            let json = get_secret(id.clone(), as_machine(), db.conn()).await.unwrap().0;
            assert_eq!(json["vaultEntry"]["value"], encrypted("new"));
            assert_eq!(json["vaultEntry"]["name"], encrypted("second"));
            assert_eq!(json["vaultEntry"]["knownName"], encrypted("linked"));
            assert!(!json.to_string().contains(&encrypted("not connected")));
            // Lists never have values of an entry
            let list = get_secrets(org.clone(), as_machine(), db.conn()).await.unwrap().0.to_string();
            for of_entry in ["new", "second", "not connected"] {
                assert!(!list.contains(&encrypted(of_entry)), "{of_entry}");
            }
        });
    }

    #[cfg(sqlite)]
    #[test]
    fn persons_only_connect_entries_they_can_see() {
        const NOT_FOUND: &str = "Resource not found.";
        test_db::run(async |db| {
            let conn = db.conn();
            let rocket = rocket_with_notify();
            let nt = rocket::State::get(&rocket).unwrap();
            let org = test_db::organization(&conn).await.uuid;
            let owner = test_db::member(&conn, &org, MembershipType::Owner, &[]).await.1;
            let other_owner = test_db::member(&conn, &org, MembershipType::Owner, &[]).await.1;
            // In the other organization, the owner of the first one is only a user
            let other_org = test_db::organization(&conn).await.uuid;
            let mut other_member = Membership::new(owner.user_uuid.clone(), other_org.clone(), None);
            other_member.atype = MembershipType::User as i32;
            other_member.status = 2;
            other_member.save(&conn).await.unwrap();
            let collection = async |assigned: Option<bool>| {
                let collection = Collection::new(other_org.clone(), "2.c".into(), None);
                collection.save(&conn).await.unwrap();
                if let Some(hide) = assigned {
                    CollectionUser::save(&owner.user_uuid, &collection.uuid, true, hide, false, &conn).await.unwrap();
                }
                collection.uuid
            };

            let own = entry(Some(&org), None, &conn).await;
            let visible = entry(Some(&other_org), Some(&collection(Some(false)).await), &conn).await;
            let hidden = entry(Some(&other_org), Some(&collection(Some(true)).await), &conn).await;
            let unassigned = entry(Some(&other_org), Some(&collection(None).await), &conn).await;
            let mut personal = entry(None, None, &conn).await;
            personal.user_uuid = Some(owner.user_uuid.clone());
            personal.save(&conn).await.unwrap();
            let mut of_other = entry(None, None, &conn).await;
            of_other.user_uuid = Some(other_owner.user_uuid.clone());
            of_other.save(&conn).await.unwrap();
            let mut trashed = entry(Some(&org), None, &conn).await;
            trashed.deleted_at = Some(Utc::now().naive_utc());
            trashed.save(&conn).await.unwrap();
            let mut missing = entry(Some(&org), None, &conn).await;
            missing.delete(&conn).await.unwrap();
            missing.uuid = crate::util::get_uuid().into();
            let mut note = entry(Some(&org), None, &conn).await;
            note.atype = 2;
            note.save(&conn).await.unwrap();

            let secret = SmSecret::new(org.clone(), None, encrypted("key"), encrypted("value"), encrypted("note"));
            secret.insert(None, &conn).await.unwrap();
            let put = async |body: Value| {
                let data = Json(serde_json::from_value(body).unwrap());
                put_secret(secret.uuid.clone(), data, headers(&owner, &conn).await.into(), db.conn(), nt).await
            };
            let post = async |link: Value| {
                let body =
                    json!({"key": encrypted("k"), "value": encrypted("v"), "note": encrypted("n"), "link": link});
                let data = Json(serde_json::from_value(body).unwrap());
                post_secret(org.clone(), data, headers(&owner, &conn).await.into(), db.conn()).await
            };
            let count = async || SmSecretInfo::find_by_org(&org, None, &conn).await.len();

            for (name, cipher) in [("own", &own), ("personal", &personal)] {
                let json = put(json!({"link": link_to(cipher)})).await.unwrap().0;
                assert_eq!(json["link"]["cipherId"], *cipher.uuid, "{name}");
                assert_eq!((&json["link"]["state"], &json["outdated"]), (&json!("synced"), &json!(false)), "{name}");
                assert_eq!(json["valueFromVault"], false);
                assert_eq!(post(link_to(cipher)).await.unwrap().0["valueFromVault"], true, "{name}");
            }
            let connected = SmConnection::find_by_secret(&secret.uuid, &conn).await.unwrap();
            let before = connected.to_json(&connected.status(&org).unwrap());
            let secrets = count().await;

            // They all look the same, whether there is such an entry or not. A wrong date doesn't change that
            for (name, cipher) in [
                ("hidden passwords", &hidden),
                ("unassigned", &unassigned),
                ("personal entry of somebody else", &of_other),
                ("trash", &trashed),
                ("missing", &missing),
            ] {
                let mut outdated = link_to(cipher);
                outdated["cipherRevisionDate"] = json!("2020-01-01T00:00:00Z");
                for link in [link_to(cipher), outdated] {
                    let body = json!({"value": encrypted("x"), "link": link});
                    assert_eq!(put(body).await.unwrap_err().message(), NOT_FOUND, "{name}");
                    assert_eq!(post(link).await.unwrap_err().message(), NOT_FOUND, "{name}");
                }
            }

            let with = |changes: Value| {
                let mut link = link_to(&own);
                link.as_object_mut().unwrap().extend(changes.as_object().unwrap().clone());
                link
            };
            for (link, message) in [
                (with(json!({"cipherRevisionDate": "2020-01-01T00:00:00Z"})), "vault entry was changed"),
                (with(json!({"cipherRevisionDate": "today"})), "cipherRevisionDate"),
                (with(json!({"field": "custom"})), "FieldName"),
                (with(json!({"field": "custom", "fieldName": "plain"})), "FieldName"),
                (with(json!({"field": "custom", "fieldName": format!("2.{}", "a".repeat(1000))})), "FieldName"),
                (with(json!({"fieldName": encrypted("name")})), "FieldName"),
                (with(json!({"fieldPosition": 0})), "FieldPosition"),
                (with(json!({"field": "privateKey"})), "doesn't have the field"),
                (link_to(&visible), "another organization"),
                (link_to(&note), "doesn't have the field"),
                (with(json!({"cipherId": note.uuid, "field": "username"})), "doesn't have the field"),
            ] {
                let error = put(json!({"value": encrypted("x"), "link": link})).await.unwrap_err();
                assert!(error.message().contains(message), "{link}: {}", error.message());
                assert!(post(link).await.unwrap_err().message().contains(message));
            }
            let different = with(json!({"keptDifferent": true}));
            let error = put(json!({"value": encrypted("x"), "link": different})).await.unwrap_err();
            assert!(error.message().contains("different"));
            assert!(post(different.clone()).await.unwrap_err().message().contains("different"));
            let vault_password = json!({"password": encrypted("x"), "lastKnownRevisionDate": "2026-12-31T00:00:00Z"});
            let error = put(json!({"value": encrypted("x"), "vaultPassword": vault_password})).await.unwrap_err();
            assert!(error.message().contains("Only a machine account"));

            // Nothing of all that was saved
            let connected = SmConnection::find_by_secret(&secret.uuid, &conn).await.unwrap();
            assert_eq!(connected.to_json(&connected.status(&org).unwrap()), before);
            assert_eq!(SmSecret::find_by_uuid(&secret.uuid, &conn).await.unwrap().value, encrypted("value"));
            assert_eq!(count().await, secrets);

            // JavaScript only has milliseconds
            let mut link = with(json!({"keptDifferent": true}));
            let date = own.updated_at.and_utc().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            link["cipherRevisionDate"] = json!(date);
            assert_eq!(put(json!({"link": link})).await.unwrap().0["link"]["keptDifferent"], true);
            // Without a position the entry doesn't have the custom field anymore. That can be sent again and again
            for (kept_different, position) in [(true, None), (false, None), (false, Some(Value::Null))] {
                let mut custom = with(json!({
                    "field": "custom", "fieldName": encrypted("name"), "keptDifferent": kept_different,
                }));
                if let Some(position) = position {
                    custom["fieldPosition"] = position;
                }
                let link = put(json!({"link": custom})).await.unwrap().0["link"].take();
                assert_eq!(link["fieldName"], encrypted("name"));
                assert_eq!(link["keptDifferent"], kept_different);
                assert_eq!((&link["state"], &link["entryTouched"]), (&json!("vaultChanged"), &json!(true)));
            }
            // Missing isn't null
            assert_ne!(put(json!({"note": encrypted("other")})).await.unwrap().0["link"], Value::Null);
            assert_eq!(put(json!({"link": null})).await.unwrap().0["link"], Value::Null);
        });
    }

    #[cfg(sqlite)]
    #[test]
    fn persons_and_machines_get_their_own_answers() {
        test_db::run(async |db| {
            let conn = db.conn();
            let rocket = rocket_with_notify();
            let nt = rocket::State::get(&rocket).unwrap();
            let org = test_db::organization(&conn).await.uuid;
            let owner = test_db::member(&conn, &org, MembershipType::Owner, &[]).await.1;
            let project = SmProject::new(org.clone(), encrypted("project"));
            project.insert(&conn).await.unwrap();
            let mut machines = Vec::new();
            for (can_write, may_change_vault) in [(true, true), (true, false), (false, true)] {
                let mut account = SmServiceAccount::new(org.clone(), encrypted("machine"));
                account.may_change_vault = may_change_vault;
                let policy = SmAccessPolicy {
                    service_account_uuid: account.uuid.clone(),
                    project_uuid: project.uuid.clone(),
                    can_write,
                };
                account.insert(&[policy], &conn).await.unwrap();
                machines.push(account.uuid);
            }
            let as_machine = |i: usize| SmHeaders {
                principal: SmPrincipal::Machine {
                    service_account_uuid: machines[i].clone(),
                    org_uuid: org.clone(),
                },
                device_type: None,
                ip: ClientIp {
                    ip: "127.0.0.1".parse().unwrap(),
                },
            };
            let as_owner = async || SmHeaders::from(headers(&owner, &conn).await);
            // The answers to changes, no event tells about a value which was read there
            let without_value = |json: Value| {
                assert_eq!((json.get("value"), json.get("note")), (None, None));
                json
            };

            let new = async |link: Value| {
                let body = json!({
                    "key": encrypted("k"), "value": encrypted("v"), "note": encrypted("n"),
                    "projectIds": [project.uuid], "link": link,
                });
                let data = Json(serde_json::from_value(body).unwrap());
                without_value(post_secret(org.clone(), data, as_owner().await, db.conn()).await.unwrap().0)
            };
            // Like upstream, the affected ones are those with a collection the entry is in
            let collection = Collection::new(org.clone(), "2.c".into(), None);
            collection.save(&conn).await.unwrap();
            let (reader, _) = test_db::member(&conn, &org, MembershipType::User, &[]).await;
            CollectionUser::save(&reader.uuid, &collection.uuid, true, false, false, &conn).await.unwrap();
            let cipher = entry(Some(&org), Some(&collection.uuid), &conn).await;
            let connected = new(link_to(&cipher)).await;
            let id: SmSecretId = serde_json::from_value(connected["id"].clone()).unwrap();
            let free: SmSecretId = serde_json::from_value(new(Value::Null).await["id"].clone()).unwrap();
            let get =
                async |id: &SmSecretId, headers: SmHeaders| get_secret(id.clone(), headers, db.conn()).await.unwrap().0;
            let put = async |id: &SmSecretId, body: Value, headers: SmHeaders| {
                let data = Json(serde_json::from_value(body).unwrap());
                put_secret(id.clone(), data, headers, db.conn(), nt).await.map(|json| without_value(json.0))
            };

            // Persons: the connection, and never the vault entry
            let mut json = get(&id, as_owner().await).await;
            assert_eq!((json["value"].take(), json["note"].take()), (json!(encrypted("v")), json!(encrypted("n"))));
            json.as_object_mut().unwrap().retain(|name, _| !["value", "note"].contains(&name.as_str()));
            assert_eq!(json, connected);
            let link = json["link"].as_object().unwrap();
            let names: HashSet<&str> = link.keys().map(String::as_str).collect();
            let expected = [
                "cipherId",
                "field",
                "fieldName",
                "keptDifferent",
                "state",
                "entryTouched",
                "passwordDateKnown",
                "entryInTrash",
                "secretChangedDate",
                "secretChangedByServiceAccountId",
                "secretChangedByOrganizationUserId",
            ];
            assert_eq!(names, HashSet::from(expected));
            for name in ["vaultEntry", "vaultEntryChanged", "connected"] {
                assert_eq!(json.get(name), None, "{name}");
            }
            let listed = get_secrets(org.clone(), as_owner().await, db.conn()).await.unwrap().0;
            let find = |list: &Value, id: &SmSecretId| {
                list["secrets"].as_array().unwrap().iter().find(|json| json["id"] == **id).unwrap().clone()
            };
            assert_eq!(find(&listed, &id)["link"], json["link"]);
            assert_eq!(find(&listed, &id).get("valueFromVault"), None);
            assert_eq!(
                (&find(&listed, &free)["link"], &find(&listed, &free)["outdated"]),
                (&Value::Null, &json!(false))
            );

            // Machine accounts: whether there is a connection, but not to what
            for i in 0..3 {
                let json = get(&id, as_machine(i)).await;
                assert_eq!(
                    (&json["connected"], &json["outdated"], &json["link"]),
                    (&json!(true), &json!(false), &Value::Null)
                );
                assert_eq!(json.get("valueFromVault"), None);
                assert!(!json.to_string().contains(&*cipher.uuid));
                assert_eq!(json["vaultEntry"].is_object(), i == 0);
                let list = get_project_secrets(project.uuid.clone(), as_machine(i), db.conn()).await.unwrap().0;
                assert_eq!(find(&list, &id)["connected"], true);
                assert_eq!(find(&list, &id).get("vaultEntry"), None);
                assert_eq!(find(&list, &free)["connected"], false);
                assert!(!list.to_string().contains(&*cipher.uuid));
            }
            assert_eq!(get(&free, as_machine(0)).await["vaultEntry"], Value::Null);

            // What they must not send
            let vault =
                |password: &str, revision: &Value| json!({"password": password, "lastKnownRevisionDate": revision});
            let revision = get(&id, as_machine(0)).await["vaultEntry"]["revisionDate"].clone();
            let new_value = encrypted("new");
            for (body, message) in [
                (json!({"link": link_to(&cipher)}), "A machine account can't"),
                (json!({"link": null}), "A machine account can't"),
                (json!({"note": encrypted("x"), "vaultPassword": vault(&new_value, &revision)}), "together with"),
                (json!({"value": new_value, "vaultPassword": vault("plain", &revision)}), "Password"),
                (json!({"value": new_value, "vaultPassword": vault("", &revision)}), "Password"),
                (json!({"value": new_value, "vaultPassword": vault(&new_value, &json!("now"))}), "RevisionDate"),
            ] {
                let error = put(&id, body.clone(), as_machine(0)).await.unwrap_err();
                assert!(error.message().contains(message), "{body}: {}", error.message());
            }
            let huge =
                format!("2.{}|{}|{}", "a".repeat(22) + "==", "A".repeat(MAX_VALUE_LEN + 4), "a".repeat(43) + "=");
            let body = json!({"value": new_value, "vaultPassword": vault(&huge, &revision)});
            assert!(put(&id, body, as_machine(0)).await.is_err());
            let body = json!({"value": new_value, "vaultPassword": vault(&new_value, &revision)});
            assert_eq!(put(&id, body.clone(), as_machine(2)).await.unwrap_err().message(), "Resource not found.");
            assert_eq!(SmSecret::find_by_uuid(&id, &conn).await.unwrap().value, encrypted("v"));

            // Without the switch only the secret changes, with it both do
            let json = put(&id, body.clone(), as_machine(1)).await.unwrap();
            assert_eq!((&json["vaultEntryChanged"], &json["connected"]), (&json!(false), &json!(true)));
            let link = get(&id, as_owner().await).await["link"].clone();
            assert_eq!(link["state"], "secretChanged");
            assert_eq!(link["secretChangedByServiceAccountId"], *machines[1]);
            assert_eq!(put(&free, body.clone(), as_machine(0)).await.unwrap()["vaultEntryChanged"], false);
            // Only with a new value
            assert_eq!(put(&id, body, as_machine(0)).await.unwrap()["vaultEntryChanged"], false);
            let new_value = encrypted("newer");
            let body = json!({"value": new_value, "vaultPassword": vault(&new_value, &revision)});
            let user_revision = async || User::find_by_uuid(&reader.uuid, &conn).await.unwrap().updated_at;
            let before = user_revision().await;
            assert_eq!(put(&id, body, as_machine(0)).await.unwrap()["vaultEntryChanged"], true);
            assert!(user_revision().await > before);
            assert_eq!(get(&id, as_owner().await).await["link"]["state"], "synced");
            let changed = Cipher::find_by_uuid(&cipher.uuid, &conn).await.unwrap();
            assert!(changed.data.contains(&new_value));

            // An earlier value for both
            let versions = get_secret_versions(id.clone(), as_owner().await, db.conn()).await.unwrap().0;
            let first = versions["data"].as_array().unwrap().iter().find(|v| v["value"] == encrypted("v")).unwrap();
            assert_eq!(first["fromVault"], true);
            let for_machine = get_secret_versions(id.clone(), as_machine(0), db.conn()).await.unwrap().0;
            assert_eq!(for_machine["data"][0]["id"], versions["data"][0]["id"]);
            assert!(!for_machine.to_string().contains("fromVault"));
            let revision = get(&id, as_machine(0)).await["vaultEntry"]["revisionDate"].clone();
            let restore = async |revision: &Value, headers: SmHeaders| {
                let body = json!({"versionId": first["id"], "vaultPassword": vault(&encrypted("v"), revision)});
                let data = Json(serde_json::from_value(body).unwrap());
                let restored = restore_secret_version(id.clone(), data, headers, db.conn(), nt).await;
                restored.map(|json| without_value(json.0))
            };
            assert!(restore(&revision, as_owner().await).await.unwrap_err().message().contains("Only a machine"));
            assert_eq!(restore(&revision, as_machine(0)).await.unwrap()["vaultEntryChanged"], true);
            let secret = get(&id, as_owner().await).await;
            assert_eq!((&secret["value"], &secret["valueFromVault"]), (&json!(encrypted("v")), &json!(true)));

            // The vault has something newer: every machine account which may read the secret can get it
            let mut cipher = Cipher::find_by_uuid(&cipher.uuid, &conn).await.unwrap();
            cipher.data =
                json!({"password": encrypted("theirs"), "passwordRevisionDate": "2099-01-01T00:00:00Z"}).to_string();
            cipher.save(&conn).await.unwrap();
            for i in 0..3 {
                let json = get(&id, as_machine(i)).await;
                assert_eq!(json["outdated"], true);
                assert_eq!(json["vaultEntry"]["value"], encrypted("theirs"));
                assert_eq!(json["vaultEntry"]["mayChange"], false);
            }
            let secret = get(&id, as_owner().await).await;
            assert_eq!((&secret["outdated"], &secret["link"]["state"]), (&json!(true), &json!("vaultChanged")));

            // In the trash the connection isn't shown, but still there after a restore
            let ids = || Json(vec![id.clone()]);
            delete_secrets(ids(), as_owner().await, db.conn()).await.unwrap();
            let trash = get_trash(org.clone(), headers(&owner, &conn).await, db.conn()).await.unwrap().0;
            assert_eq!((&trash["secrets"][0]["link"], &trash["secrets"][0]["outdated"]), (&Value::Null, &json!(false)));
            restore_secrets(org.clone(), ids(), headers(&owner, &conn).await, db.conn()).await.unwrap();
            assert_eq!(get(&id, as_owner().await).await["link"]["state"], "vaultChanged");
        });
    }
}
