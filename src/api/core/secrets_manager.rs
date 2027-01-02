//! The Secrets Manager API, proof of concept. The paths and models follow the AGPL controllers of Bitwarden's server.
//!
//! Each organization switches it on for itself, with the only two paths which are ours alone and answer while it is off.
//! All others answer 404 for such an organization, like for one which doesn't exist.
//! Not supported yet: importing and exporting.
//!
//! Ref: <https://github.com/bitwarden/server/tree/main/src/Api/SecretsManager/Controllers>

use std::{
    collections::{HashMap, HashSet},
    hash::Hash,
};

use chrono::{DateTime, Datelike, NaiveDateTime, TimeDelta, Utc};
use rocket::{Route, form::FromForm, serde::json::Json};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};

use super::events::{SmEventTarget, log_sm_event, save_sm_event, sm_event};
use crate::{
    CONFIG,
    api::{ApiResult, EmptyResult, JsonResult, Notify, UpdateType},
    auth::{Headers, ManageUsersHeaders, SmHeaders},
    db::{
        DbConn,
        models::{
            Cipher, CipherAccessScope, CipherId, Event, EventPosition, EventType, GroupId, MembershipId,
            OrganizationId, SM_TOKEN_GONE, SmAccess, SmAccessPolicy, SmAccessToken, SmAccessTokenId, SmActor,
            SmConnection, SmGrantedAccess, SmLinkChange, SmLinkField, SmLinkRequest, SmLinkStatus, SmListed, SmListing,
            SmMemberAccess, SmPrincipal, SmProject, SmProjectAccess, SmProjectChange, SmProjectId, SmSecret,
            SmSecretChange, SmSecretId, SmSecretInfo, SmSecretRead, SmSecretVersion, SmSecretVersionId, SmSecretView,
            SmServiceAccount, SmServiceAccountId, SmSubject, SmSwitch, SmSwitched, SmUpdate, SmVaultPassword,
            SmWritten, User, UserId, sm_body_id, sm_groups_enabled,
        },
    },
    error::MapResult,
    util::{format_date, is_valid_symmetric_encrypted_string, parse_date},
};

pub fn routes() -> Vec<Route> {
    routes![
        get_projects,
        post_project,
        put_project,
        delete_projects,
        get_secrets,
        get_project_secrets,
        get_project,
        get_secret,
        get_secrets_by_ids,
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
        get_project_policies,
        put_project_policies,
        get_switch,
        put_switch,
    ]
}

/// Like upstream, missing and forbidden look the same.
macro_rules! not_found {
    ($log:expr) => {
        err_code!("Resource not found.", $log, 404)
    };
}

/// An organization which is off has no paths. Only needed where nothing else asks what the principal may do there.
async fn check_on(org_id: &OrganizationId, conn: &DbConn) -> EmptyResult {
    if !SmSwitch::is_on(org_id, conn).await {
        not_found!("The Secrets Manager is off for the organization")
    }
    Ok(())
}

/// A bulk route is like a path which doesn't exist while nothing is on, and if all it names is in organizations of the
/// caller which are off. `orgs` are those of the entries which exist. For everybody else an entry of an organization
/// which is off looks exactly like one which doesn't exist, so that they can't tell the two apart.
async fn check_bulk(principal: &SmPrincipal, orgs: &[OrganizationId], conn: &DbConn) -> EmptyResult {
    if !SmSwitch::is_any_on(conn).await {
        not_found!("The Secrets Manager is off for every organization")
    }
    let (mut is_one_on, mut is_own_off) = (false, false);
    for org_id in orgs {
        if SmSwitch::is_on(org_id, conn).await {
            is_one_on = true;
        } else if principal.is_of(org_id, conn).await {
            is_own_off = true;
        }
    }
    if is_own_off && !is_one_on {
        not_found!("The Secrets Manager is off for all of these entries")
    }
    Ok(())
}

#[get("/organizations/<org_id>/secrets-manager")]
async fn get_switch(org_id: OrganizationId, headers: SmHeaders, conn: DbConn) -> JsonResult {
    let Some(enabled) = SmSwitch::read(&headers.principal, &org_id, &conn).await? else {
        not_found!("Not an Admin or Owner of the organization")
    };
    Ok(Json(json!({"enabled": enabled})))
}

#[derive(Deserialize)]
struct SwitchData {
    enabled: bool,
}

/// Only an Owner. Nothing is deleted when it goes off.
#[put("/organizations/<org_id>/secrets-manager", data = "<data>")]
async fn put_switch(
    org_id: OrganizationId,
    data: Json<SwitchData>,
    headers: SmHeaders,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    let enabled = data.enabled;
    let event = sm_event(EventType::SecretsManagerSwitched, SmEventTarget::Organization, &org_id, &headers);
    match SmSwitch::set(&headers.principal, &org_id, enabled, event, &conn).await? {
        SmSwitched::Refused => not_found!("Not an Owner of the organization"),
        SmSwitched::Unchanged => {}
        SmSwitched::Done(members) => sync_people(members.into_iter().collect(), &conn, &nt).await,
    }
    Ok(Json(json!({"enabled": enabled})))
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

/// The event log has no column for the token, so the server log says which one it was, and who did it.
fn log_token_change(what: &str, token: &SmAccessTokenId, account: &SmServiceAccount, headers: &SmHeaders) {
    if let SmPrincipal::User(user_id) = &headers.principal {
        info!("Access token {token} of machine account {} {what} by user {user_id}", account.uuid);
    }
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
    check_on(&org_id, &conn).await?;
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

/// Whoever has it in the list of projects, as it is there.
#[get("/projects/<project_id>")]
async fn get_project(project_id: SmProjectId, headers: SmHeaders, conn: DbConn) -> JsonResult {
    let Some(project) = SmProject::find_by_uuid(&project_id, &conn).await else {
        not_found!("Project doesn't exist")
    };
    let access = headers.principal.access_to(&project.org_uuid, Some(&project.uuid), &conn).await;
    if !access.read {
        not_found!("No access to the project")
    }
    Ok(Json(project.to_json(access)))
}

#[post("/organizations/<org_id>/projects", data = "<data>")]
async fn post_project(org_id: OrganizationId, data: Json<NameData>, headers: Headers, conn: DbConn) -> JsonResult {
    let headers = SmHeaders::from(headers);
    let data = data.into_inner();
    check_admin(&headers.principal, &org_id, &conn).await?;
    check_name(&data.name, "Name")?;

    let project = SmProject::new(org_id, data.name);
    if !project.insert(SmActor::Of(&headers.principal), &conn).await? {
        not_found!("Not an Admin or Owner of the organization anymore")
    }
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
    check_name(&data.name, "Name")?;

    if !project.rename(SmActor::Of(&headers.principal), data.name, &conn).await? {
        not_found!("The project was deleted in the meantime")
    }
    log_sm_event(EventType::ProjectEdited, SmEventTarget::Project(&project.uuid), &project.org_uuid, &headers, &conn)
        .await;
    Ok(Json(project.to_json(SmAccess::FULL)))
}

/// The secrets in them stay, but without a project, so only Owners and Admins can reach them from then on.
#[post("/projects/delete", data = "<ids>")]
async fn delete_projects(ids: Json<Vec<SmProjectId>>, headers: Headers, conn: DbConn, nt: Notify<'_>) -> JsonResult {
    let headers = SmHeaders::from(headers);
    let mut found = Vec::new();
    for id in unique_ids(&ids)? {
        found.extend(SmProject::find_by_uuid(id, &conn).await);
    }
    check_bulk(&headers.principal, &found.iter().map(|project| project.org_uuid.clone()).collect::<Vec<_>>(), &conn)
        .await?;
    let mut allowed = Vec::new();
    for project in found {
        if headers.principal.is_admin_of(&project.org_uuid, &conn).await {
            allowed.push(project);
        }
    }
    let (done, people) = SmProject::delete(SmActor::Of(&headers.principal), &allowed, &conn).await?;
    sync_people(people, &conn, &nt).await;
    for project in allowed.iter().filter(|project| done.contains(&project.uuid)) {
        let target = SmEventTarget::Project(&project.uuid);
        log_sm_event(EventType::ProjectDeleted, target, &project.org_uuid, &headers, &conn).await;
    }
    Ok(bulk_results(&ids, &done))
}

/// What persons and machine accounts get to know about the connection to a vault entry, in lists and alone.
/// `member_connected` is only there for a member, and says whether the secret has a connection at all.
fn add_connection(
    json: &mut Value,
    principal: &SmPrincipal,
    org_id: &OrganizationId,
    connection: Option<&SmConnection>,
    member_connected: Option<bool>,
) {
    let status = connection.and_then(|connection| connection.status(org_id));
    json["outdated"] = Value::Bool(status.as_ref().is_some_and(SmLinkStatus::is_outdated));
    json["link"] = Value::Null;
    match principal {
        // A member never gets to know the entry
        SmPrincipal::User(_) if member_connected.is_some() => {
            json["connected"] = Value::Bool(member_connected == Some(true));
        }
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
    // Only for a member: the secrets which have a connection
    member_connected: Option<&HashSet<SmSecretId>>,
) -> Value {
    let projects: HashMap<&SmProjectId, &SmProject> = projects.iter().map(|p| (&p.uuid, p)).collect();
    let mut used_projects = HashMap::new();
    let mut secrets_json = Vec::new();
    for (secret, access) in secrets {
        let project = secret.project_uuid.as_ref().and_then(|id| projects.get(id).copied());
        let is_connected = member_connected.map(|connected| connected.contains(&secret.uuid));
        let mut json = secret.to_json(project, access.for_secret(is_connected.is_some(), is_connected == Some(true)));
        add_connection(&mut json, principal, &secret.org_uuid, connections.get(&secret.uuid), is_connected);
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

/// The listed secrets as the answer.
fn listing_json(principal: &SmPrincipal, listing: &SmListing) -> Value {
    secrets_with_projects(
        principal,
        &listing.secrets,
        &listing.projects,
        &listing.connections,
        listing.member_connected.as_ref(),
    )
}

/// The secrets the principal can read.
async fn list_secrets(
    principal: &SmPrincipal,
    org_id: &OrganizationId,
    listed: SmListed<'_>,
    conn: &DbConn,
) -> JsonResult {
    let listing = SmListing::load(principal, org_id, listed, conn).await?;
    Ok(Json(listing_json(principal, &listing)))
}

#[get("/organizations/<org_id>/secrets")]
async fn get_secrets(org_id: OrganizationId, headers: SmHeaders, conn: DbConn) -> JsonResult {
    check_on(&org_id, &conn).await?;
    list_secrets(&headers.principal, &org_id, SmListed::All, &conn).await
}

#[get("/projects/<project_id>/secrets")]
async fn get_project_secrets(project_id: SmProjectId, headers: SmHeaders, conn: DbConn) -> JsonResult {
    let Some(project) = SmProject::find_by_uuid(&project_id, &conn).await else {
        not_found!("Project doesn't exist")
    };
    if !headers.principal.access_to(&project.org_uuid, Some(&project.uuid), &conn).await.read {
        not_found!("No access to the project")
    }
    list_secrets(&headers.principal, &project.org_uuid, SmListed::InProject(&project.uuid), &conn).await
}

#[get("/secrets/<secret_id>")]
async fn get_secret(secret_id: SmSecretId, headers: SmHeaders, conn: DbConn) -> JsonResult {
    let read = read_secret(&secret_id, false, &headers, &conn).await?;
    let may_change_vault = headers.principal.may_change_vault(&conn).await;
    Ok(Json(read_secret_json(&headers.principal, read, may_change_vault)))
}

/// A secret with its value and note. `read` comes from a load which saved the event of the read.
fn read_secret_json(principal: &SmPrincipal, read: SmSecretRead, may_change_vault: bool) -> Value {
    let SmSecretRead {
        secret,
        access,
        view,
        ..
    } = read;

    let mut json = secret_json(principal, &secret, access, &view);
    json["value"] = Value::String(secret.value);
    json["note"] = Value::String(secret.note);
    if matches!(principal, SmPrincipal::Machine { .. }) {
        let status = view.connection.and_then(|connection| connection.status(&secret.org_uuid));
        let entry = status.and_then(|status| status.vault_entry);
        json["vaultEntry"] = match entry {
            Some(entry) => entry.to_json(access.write && may_change_vault),
            None => Value::Null,
        };
    }
    json
}

#[derive(Deserialize)]
struct SecretIdsData {
    ids: Vec<SmSecretId>,
}

/// Several secrets at once, each one like [`get_secret`] gives it. All or nothing: if one of them isn't there or may
/// not be read, also because its organization is off, the answer is 404 and nothing is logged. An id which is listed
/// twice is given once.
#[post("/secrets/get-by-ids", data = "<data>")]
async fn get_secrets_by_ids(data: Json<SecretIdsData>, headers: SmHeaders, conn: DbConn) -> JsonResult {
    check_count(data.ids.len())?;
    // Like every bulk route it is like a path which doesn't exist while nothing is on, also for an empty list
    check_bulk(&headers.principal, &[], &conn).await?;
    let mut seen = HashSet::new();
    let ids: Vec<&SmSecretId> = data.ids.iter().filter(|id| seen.insert(*id)).collect();
    let event_of = |secret: &SmSecret| read_event(secret, &headers);
    let Some(reads) = SmSecretRead::load_all(&headers.principal, &ids, false, event_of, &conn).await? else {
        not_found!("Not all of the secrets exist, or no access to one of them")
    };
    let may_change_vault = headers.principal.may_change_vault(&conn).await;
    let secrets: Vec<Value> =
        reads.into_iter().map(|read| read_secret_json(&headers.principal, read, may_change_vault)).collect();
    Ok(list(&secrets))
}

fn secret_json(principal: &SmPrincipal, secret: &SmSecret, access: SmAccess, view: &SmSecretView) -> Value {
    let member_connected = view.member_connected;
    let access = access.for_secret(member_connected.is_some(), member_connected == Some(true));
    let mut json = secret.to_json(view.project.as_ref(), access);
    add_connection(&mut json, principal, &secret.org_uuid, view.connection.as_ref(), member_connected);
    if matches!(principal, SmPrincipal::User(_)) && member_connected.is_none() {
        json["valueFromVault"] = Value::Bool(secret.from_vault);
    }
    json
}

/// The secret as it is after a change, without its value and note: stored ones only leave the server together with an
/// event, see [`echo_to_machine`] for what a machine gets back. It also gets to know whether the change changed the
/// vault entry too.
///
/// `view` was read in the transaction of the change, so that nothing can fail here anymore.
fn changed_secret_json(
    principal: &SmPrincipal,
    secret: &SmSecret,
    access: SmAccess,
    is_entry_changed: bool,
    view: &SmSecretView,
) -> Value {
    let mut json = secret_json(principal, secret, access, view);
    if matches!(principal, SmPrincipal::Machine { .. }) {
        json["vaultEntryChanged"] = Value::Bool(is_entry_changed);
    }
    json
}

/// Bitwarden's `bws` wants `value` and `note` in the answer to a write. A machine account gets back what it sent in this
/// request, never what is stored: what it didn't send stays out.
fn echo_to_machine(json: &mut Value, principal: &SmPrincipal, value: Option<String>, note: Option<String>) {
    if !matches!(principal, SmPrincipal::Machine { .. }) {
        return;
    }
    for (field, sent) in [("value", value), ("note", note)] {
        if let Some(sent) = sent {
            json[field] = Value::String(sent);
        }
    }
}

/// The connection to a vault entry in a request: `null` isn't the same as missing.
#[derive(Default)]
enum LinkInput {
    #[default]
    Missing,
    Null,
    /// Read only after it is clear that the sender may send one at all, so that all others get the same answer
    Object(Value),
}

impl<'de> Deserialize<'de> for LinkInput {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Option::deserialize(deserializer)?.map_or(Self::Null, Self::Object))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LinkData {
    #[serde(deserialize_with = "sm_body_id")]
    cipher_id: CipherId,
    field: SmLinkField,
    field_name: Option<String>,
    /// The `revisionDate` of the cipher which the person has seen
    cipher_revision_date: String,
    kept_different: Option<bool>,
}

const ONLY_ADMINS_CONNECT: &str = "Only an Owner or Admin can connect a secret to a vault entry";

/// A member who may write in the project of the secret gets the same answer for any `link`, also `null`, and also for a
/// secret which is read only for them because it is connected. Others get the answer for missing access.
async fn refuse_member_link(
    link: &LinkInput,
    secret: &SmSecret,
    principal: &SmPrincipal,
    conn: &DbConn,
) -> EmptyResult {
    if !matches!(link, LinkInput::Missing)
        && principal.is_member_in(&secret.org_uuid, conn).await
        && principal.access_to(&secret.org_uuid, secret.project_uuid.as_ref(), conn).await.write
    {
        err!(ONLY_ADMINS_CONNECT)
    }
    Ok(())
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
    if !principal.is_admin_of(org_id, conn).await {
        err!(ONLY_ADMINS_CONNECT)
    }
    let LinkInput::Object(data) = link else {
        return Ok(SmLinkChange::Disconnect);
    };
    let data: LinkData = match serde_json::from_value(data) {
        Ok(data) => data,
        // The error of serde quotes what was sent, so only its kind is logged
        Err(e) => err_code!("Invalid link", format!("Invalid link: {:?}", e.classify()), 422),
    };

    match (data.field, &data.field_name) {
        (SmLinkField::Custom, Some(name)) => check_encrypted(name, 1000, "FieldName")?,
        (SmLinkField::Custom, None) => err!("The field FieldName is required for a custom field"),
        (_, Some(_)) => err!("The field FieldName is only for a custom field"),
        (_, None) => {}
    }
    let kept_different = data.kept_different.unwrap_or(false);
    if kept_different && has_value {
        err!("Both sides can't stay different with a new value")
    }
    let cipher_revision = parse_date(&data.cipher_revision_date).map_res("Invalid cipherRevisionDate")?;

    // The database may ignore case
    let found = Cipher::find_by_uuid(&data.cipher_id, conn).await.filter(|cipher| cipher.uuid == data.cipher_id);
    let Some(cipher) = found else {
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
    check_value(&data.password, "Password")?;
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

/// A limit from the settings
fn setting(limit: u32) -> usize {
    limit as usize
}

/// Like [`check_encrypted`], with a limit from the settings and an error of its own for it.
fn check_size(value: &str, max_len: u32, field: &str, name: &str) -> EmptyResult {
    if value.len() > setting(max_len) {
        err!(format!("The field {field} is too long. The server allows {max_len} encrypted characters ({name})"))
    }
    check_encrypted(value, setting(max_len), field)
}

fn check_name(name: &str, field: &str) -> EmptyResult {
    check_size(name, CONFIG.sm_max_name_length(), field, "SM_MAX_NAME_LENGTH")
}

fn check_value(value: &str, field: &str) -> EmptyResult {
    check_size(value, CONFIG.sm_max_value_length(), field, "SM_MAX_VALUE_LENGTH")
}

fn check_note(note: &str) -> EmptyResult {
    check_size(note, CONFIG.sm_max_note_length(), "Note", "SM_MAX_NOTE_LENGTH")
}

/// Before a new secret. Several at the very same time can end up a few above the limit, which is fine for a disk.
async fn check_secret_count(org_id: &OrganizationId, conn: &DbConn) -> EmptyResult {
    let max = CONFIG.sm_max_secrets_per_organization();
    if SmSecret::count_in(org_id, conn).await? >= i64::from(max) {
        err!(format!(
            "The organization already has {max} secrets, the most the server allows \
            (SM_MAX_SECRETS_PER_ORGANIZATION). Secrets in the trash count too."
        ))
    }
    Ok(())
}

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

/// The event "Accessed secret", none while events are off.
fn read_event(secret: &SmSecret, headers: &SmHeaders) -> Option<Event> {
    let target = SmEventTarget::Secret(&secret.uuid);
    sm_event(EventType::SecretRetrieved, target, &secret.org_uuid, headers)
}

/// A secret for a request which hands out values, with the event "Accessed secret". If that can't be saved, for example
/// while the database is locked for too long, the request fails: the event log has to tell about every value which left
/// the server.
async fn read_secret(
    id: &SmSecretId,
    with_versions: bool,
    headers: &SmHeaders,
    conn: &DbConn,
) -> ApiResult<SmSecretRead> {
    let event_of = |secret: &SmSecret| read_event(secret, headers);
    let Some(read) = SmSecretRead::load(&headers.principal, id, with_versions, event_of, conn).await? else {
        not_found!("Secret doesn't exist, or no access to it")
    };
    Ok(read)
}

#[post("/organizations/<org_id>/secrets", data = "<data>")]
async fn post_secret(org_id: OrganizationId, data: Json<SecretData>, headers: SmHeaders, conn: DbConn) -> JsonResult {
    check_on(&org_id, &conn).await?;
    let data = data.into_inner();
    let (project_id, access) = target_project(data.project_ids.unwrap_or_default(), &org_id, &headers, &conn).await?;
    check_name(&data.key, "Key")?;
    check_value(&data.value, "Value")?;
    check_note(&data.note)?;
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

    check_secret_count(&org_id, &conn).await?;
    let (value, note) = (data.value.clone(), data.note.clone());
    let mut secret = SmSecret::new(org_id, project_id, data.key, data.value, data.note);
    secret.from_vault = link.is_some();
    secret.expiry_date = data.expiry_date;
    let view = match secret.insert_with_view(&headers.principal, link, &conn).await? {
        Ok(view) => view,
        Err(refused) => return refusal(&refused),
    };
    log_secret_event(EventType::SecretCreated, &secret.uuid, &secret.org_uuid, &headers, &conn).await;
    let mut json = changed_secret_json(&headers.principal, &secret, access, false, &view);
    echo_to_machine(&mut json, &headers.principal, Some(value), Some(note));
    Ok(Json(json))
}

/// What is missing stays as it is. An empty list of projects isn't missing: it takes the secret out of its project.
///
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
    /// `false` from a machine account says that the value it sends is the one which is stored, see
    /// [`Self::drop_unchanged_value`]
    value_changed: Option<bool>,
}

impl SecretUpdateData {
    /// The server can't compare encrypted values, every encryption looks different. So a machine account which writes
    /// the same value again has to say so. Otherwise it would push the earlier values out of the versions and out of the
    /// password history of the vault entry.
    fn drop_unchanged_value(&mut self, principal: &SmPrincipal) {
        if self.value_changed == Some(false) && matches!(principal, SmPrincipal::Machine { .. }) {
            self.value = None;
            self.expiry_date = None;
            self.vault_password = None;
        }
    }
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
    let mut data = data.into_inner();
    // Before an unchanged value is dropped, the answer tells what was sent
    let (value, note) = (data.value.clone(), data.note.clone());
    data.drop_unchanged_value(&headers.principal);
    let Some(mut secret) = SmSecret::find_by_uuid(&secret_id, &conn).await else {
        not_found!("Secret doesn't exist")
    };
    refuse_member_link(&data.link, &secret, &headers.principal, &conn).await?;
    let mut access = headers.principal.access_to_secret(&secret, &conn).await;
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
    if let Some(key) = &data.key {
        check_name(key, "Key")?;
    }
    if let Some(value) = &data.value {
        check_value(value, "Value")?;
    }
    if let Some(note) = &data.note {
        check_note(note)?;
    }
    if let Some(date) = &data.expiry_date {
        check_encrypted(date, MAX_EXPIRY_DATE_LEN, "ExpiryDate")?;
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
        restore_version: None,
    };
    let (is_entry_changed, view) = update_secret(&mut secret, change, &headers, &conn, &nt).await?;
    let mut json = changed_secret_json(&headers.principal, &secret, access, is_entry_changed, &view);
    echo_to_machine(&mut json, &headers.principal, value, note);
    Ok(Json(json))
}

/// Returns whether that also changed the vault entry it is connected to, and what the answer says about the secret.
async fn update_secret(
    secret: &mut SmSecret,
    change: SmSecretChange,
    headers: &SmHeaders,
    conn: &DbConn,
    nt: &Notify<'_>,
) -> ApiResult<(bool, SmSecretView)> {
    let editor = headers.principal.as_editor_in(&secret.org_uuid, conn).await;
    let SmWritten {
        result,
        changed_entry,
        view,
    } = match secret.update_with_view(&headers.principal, change, editor, conn).await? {
        Ok(written) => written,
        Err(refused) => return refusal(&refused),
    };
    if result == SmUpdate::Done {
        log_secret_event(EventType::SecretEdited, &secret.uuid, &secret.org_uuid, headers, conn).await;
    }
    let Some(cipher_id) = changed_entry else {
        return Ok((false, view));
    };
    // It is saved already, now the same follows as when a person changes the entry
    if let Some(cipher) = Cipher::find_by_uuid(&cipher_id, conn).await {
        let user_ids = cipher.update_users_revision(conn).await;
        nt.send_cipher_update(UpdateType::SyncCipherUpdate, &cipher, &user_ids, None, None, conn).await;
    } else {
        error!("The vault entry {cipher_id} was changed, but it can't be read to tell its users about it");
    }
    log_entry_event(&cipher_id, &secret.uuid, &secret.org_uuid, headers, conn).await;
    Ok((true, view))
}

/// The event of the password manager for an entry which a machine account changed together with its secret. The entry
/// is changed by now, so it is written also if the organization was switched off since then.
async fn log_entry_event(
    cipher_id: &CipherId,
    secret_id: &SmSecretId,
    org_id: &OrganizationId,
    headers: &SmHeaders,
    conn: &DbConn,
) {
    let target = SmEventTarget::VaultEntry(cipher_id, secret_id);
    if let Some(event) = sm_event(EventType::CipherUpdated, target, org_id, headers) {
        save_sm_event(&event, conn).await;
    }
}

/// The error for a change of a secret which was refused.
fn refusal<T>(refused: &SmUpdate) -> ApiResult<T> {
    match refused {
        // Never refused
        SmUpdate::Done | SmUpdate::Unchanged => err!("The secret was not saved"),
        SmUpdate::VersionGone => not_found!("Version doesn't exist or belongs to another secret"),
        SmUpdate::Gone => not_found!("The secret or the vault entry was moved or deleted in the meantime"),
        SmUpdate::Conflict => {
            err_code!("The secret was changed in the meantime. Get it again and repeat the change.", 409)
        }
        SmUpdate::EntryConflict => {
            err_code!("The vault entry was changed in the meantime. Get it again and repeat the change.", 409)
        }
        SmUpdate::EntryTooLarge => {
            err!("The old password does not fit into the history of the vault entry. Change the password in the vault.")
        }
        SmUpdate::Unauthorized => err_code!(SM_TOKEN_GONE, 401),
    }
}

/// Moves secrets to the trash, see [`restore_secrets`] for the way back.
#[post("/secrets/delete", data = "<ids>")]
async fn delete_secrets(ids: Json<Vec<SmSecretId>>, headers: SmHeaders, conn: DbConn) -> JsonResult {
    let (mut orgs, mut allowed) = (Vec::new(), Vec::new());
    let ids_once = unique_ids(&ids)?;
    for id in &ids_once {
        orgs.extend(SmSecret::org_of(id, &conn).await);
    }
    check_bulk(&headers.principal, &orgs, &conn).await?;
    for id in ids_once {
        if let Some(secret) = SmSecret::find_by_uuid(id, &conn).await
            && headers.principal.access_to_secret(&secret, &conn).await.write
        {
            allowed.push(secret);
        }
    }
    let done = SmSecret::trash(SmActor::Of(&headers.principal), &allowed, &conn).await?;
    for secret in allowed.iter().filter(|secret| done.contains(&secret.uuid)) {
        log_secret_event(EventType::SecretDeleted, &secret.uuid, &secret.org_uuid, &headers, &conn).await;
    }
    Ok(bulk_results(&ids, &done))
}

#[get("/secrets/<org_id>/trash")]
async fn get_trash(org_id: OrganizationId, headers: Headers, conn: DbConn) -> JsonResult {
    let headers = SmHeaders::from(headers);
    let principal = &headers.principal;
    if !principal.belongs_to(&org_id, &conn).await {
        not_found!("No access to the Secrets Manager of the organization")
    }
    list_secrets(principal, &org_id, SmListed::Trash, &conn).await
}

#[post("/secrets/<org_id>/trash/restore", data = "<ids>")]
async fn restore_secrets(
    org_id: OrganizationId,
    ids: Json<Vec<SmSecretId>>,
    headers: Headers,
    conn: DbConn,
) -> EmptyResult {
    let headers = SmHeaders::from(headers);
    let principal = &headers.principal;
    if !principal.belongs_to(&org_id, &conn).await {
        not_found!("No access to the Secrets Manager of the organization")
    }
    let ids = unique_ids(&ids)?;
    let restored = SmSecret::restore(SmActor::Of(principal), &ids, &org_id, &conn).await?;
    if !restored {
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
        let revision = parse_date(&secret.revision_date).map_res("Invalid revisionDate")?;
        // Which one is meant can't be known
        if revisions.insert(&secret.id, revision).is_some_and(|other| format_date(&other) != format_date(&revision)) {
            err!("A secret is listed twice with different revisions")
        }
    }
    match SmSecret::empty_trash(SmActor::Of(&headers.principal), &revisions, &org_id, &conn).await? {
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
    // It hands out values, like getting the secret itself
    let read = read_secret(&secret_id, true, &headers, &conn).await?;
    let versions: Vec<Value> = read
        .versions
        .iter()
        .map(|version| {
            let mut json = version.to_json();
            // Only Owners and Admins get to know that and who made the change, not members or machine accounts
            if read.is_admin {
                json["fromVault"] = Value::Bool(version.from_vault);
            } else {
                json["editorServiceAccountId"] = Value::Null;
                json["editorOrganizationUserId"] = Value::Null;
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
    /// Not used, a restore changes no connection. Only refused for a member like on the other changes.
    #[serde(default)]
    link: LinkInput,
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
    refuse_member_link(&data.link, &secret, &headers.principal, &conn).await?;
    let access = headers.principal.access_to_secret(&secret, &conn).await;
    if !access.write {
        not_found!("No write access to the secret")
    }
    // Only for the order of the answers. The version which is restored is read in the transaction of the write.
    if SmSecretVersion::find_by_uuid_and_secret(&data.version_id, &secret.uuid, &conn).await.is_none() {
        return refusal(&SmUpdate::VersionGone);
    }

    let change = SmSecretChange {
        restore_version: Some(data.version_id),
        last_known_revision: parse_last_known_revision(data.last_known_revision_date.as_deref())?,
        vault_password: check_vault_password(data.vault_password, true, &headers.principal)?,
        ..SmSecretChange::default()
    };
    let (is_entry_changed, view) = update_secret(&mut secret, change, &headers, &conn, &nt).await?;
    Ok(Json(changed_secret_json(&headers.principal, &secret, access, is_entry_changed, &view)))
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
    check_name(&data.name, "Name")?;

    let mut account = SmServiceAccount::new(org_id, data.name);
    account.may_change_vault = data.may_change_vault.unwrap_or(false);
    let requests = data.project_granted_policy_requests.unwrap_or_default();
    let policies = check_granted_policies(&account, requests, &conn).await?;
    if !account.insert(SmActor::Of(&headers.principal), &policies, &conn).await? {
        not_found!("Not an Admin anymore, or a project was deleted in the meantime")
    }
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
    check_name(&data.name, "Name")?;
    if !account.rename(SmActor::Of(&headers.principal), data.name, &conn).await? {
        not_found!("The machine account was deleted in the meantime")
    }
    log_account_event(EventType::ServiceAccountRenamed, &account, &headers, &conn).await;
    Ok(Json(account.to_json()))
}

/// Deletes their access tokens too, which ends their sessions at once.
#[post("/service-accounts/delete", data = "<ids>")]
async fn delete_service_accounts(ids: Json<Vec<SmServiceAccountId>>, headers: Headers, conn: DbConn) -> JsonResult {
    let headers = SmHeaders::from(headers);
    let mut found = Vec::new();
    for id in unique_ids(&ids)? {
        found.extend(SmServiceAccount::find_by_uuid(id, &conn).await);
    }
    check_bulk(&headers.principal, &found.iter().map(|account| account.org_uuid.clone()).collect::<Vec<_>>(), &conn)
        .await?;
    let mut allowed = Vec::new();
    for account in found {
        if headers.principal.is_admin_of(&account.org_uuid, &conn).await {
            allowed.push(account);
        }
    }
    let done = SmServiceAccount::delete(SmActor::Of(&headers.principal), &allowed, &conn).await?;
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
    let actor = SmActor::Of(&headers.principal);
    let replaced =
        SmGrantedAccess::replace(actor, &account.uuid, policies, data.may_change_vault, known, &conn).await?;
    let access = match replaced {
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
    // MySQL stores no later years
    if data.expire_at.is_some_and(|expire_at| expire_at.year() > 9999) {
        err!("Please select an expiration date before the year 10000.")
    }

    let (token, client_secret) = SmAccessToken::new(
        account.uuid.clone(),
        data.name,
        data.encrypted_payload,
        data.key,
        data.expire_at.map(|expire_at| expire_at.naive_utc()),
    );
    if !token.insert(SmActor::Of(&headers.principal), &conn).await? {
        not_found!("The machine account was deleted in the meantime")
    }
    log_account_event(EventType::ServiceAccountTokenCreated, &account, &headers, &conn).await;
    log_token_change("created", &token.uuid, &account, &headers);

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
    if !SmAccessToken::revoke(SmActor::Of(&headers.principal), &ids, &account.uuid, &conn).await? {
        not_found!("Not all of the tokens belong to the machine account")
    }
    // One for each token, though the event log has no column for which one it was
    for id in &ids {
        log_account_event(EventType::ServiceAccountTokenRevoked, &account, &headers, &conn).await;
        log_token_change("revoked", id, &account, &headers);
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProjectPoliciesData {
    user_granted_policy_requests: Vec<PersonPolicyData<MembershipId>>,
    group_granted_policy_requests: Vec<PersonPolicyData<GroupId>>,
    /// Ours: those which the client takes away. Changes nothing about what is written.
    user_removed_policy_requests: Option<Vec<RemovedPolicyData<MembershipId>>>,
    group_removed_policy_requests: Option<Vec<RemovedPolicyData<GroupId>>>,
    /// Ours: the `accessVersion` the change is based on, exactly as the server sent it
    last_known_access_version: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
#[serde(bound(deserialize = "T: From<String>"))]
struct PersonPolicyData<T> {
    #[serde(deserialize_with = "sm_body_id")]
    granted_id: T,
    read: bool,
    write: bool,
    /// Ours: the group name or member email the client showed, not stored
    expected_name: Option<String>,
}

/// An entry which is taken away, with the name the client showed for it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
#[serde(bound(deserialize = "T: From<String>"))]
struct RemovedPolicyData<T> {
    #[serde(deserialize_with = "sm_body_id")]
    granted_id: T,
    expected_name: String,
}

/// Whether the members and groups are of the organization is checked when they are saved.
fn check_project_policies(data: ProjectPoliciesData) -> ApiResult<(SmProjectAccess, HashMap<SmSubject, String>)> {
    let members = data.user_granted_policy_requests;
    let groups = data.group_granted_policy_requests;
    let removed_members = data.user_removed_policy_requests.unwrap_or_default();
    let removed_groups = data.group_removed_policy_requests.unwrap_or_default();
    check_count(members.len() + groups.len() + removed_members.len() + removed_groups.len())?;
    if !(sm_groups_enabled() || groups.is_empty() && removed_groups.is_empty()) {
        err!("Groups are not enabled")
    }
    let requests = members
        .into_iter()
        .map(|r| (SmSubject::Member(r.granted_id), r.read, r.write, r.expected_name))
        .chain(groups.into_iter().map(|r| (SmSubject::Group(r.granted_id), r.read, r.write, r.expected_name)));
    let mut access = SmProjectAccess::default();
    let mut expected_names = HashMap::new();
    for (subject, read, write, expected_name) in requests {
        if !read {
            err!("Resources must be granted read access")
        }
        if let Some(name) = expected_name {
            expected_names.insert(subject.clone(), name);
        }
        if access.entries.insert(subject, write).is_some() {
            err!("Resources must be unique")
        }
    }
    let removed = removed_members
        .into_iter()
        .map(|r| (SmSubject::Member(r.granted_id), r.expected_name))
        .chain(removed_groups.into_iter().map(|r| (SmSubject::Group(r.granted_id), r.expected_name)));
    for (subject, expected_name) in removed {
        if access.entries.contains_key(&subject) {
            err!("An entry can't be granted and removed at once")
        }
        // The granted ones with a name are all entries, so this one is from the removed ones
        if expected_names.insert(subject, expected_name).is_some() {
            err!("Resources must be unique")
        }
    }
    Ok((access, expected_names))
}

/// The check box of a member, as the invite and the edit of a member in the official project get it. Only a change has
/// an event and tells the person to sync. Call it after the membership is saved.
pub(super) async fn set_member_access(
    member_id: &MembershipId,
    allowed: bool,
    headers: &ManageUsersHeaders,
    conn: &DbConn,
    nt: &Notify<'_>,
) -> EmptyResult {
    let org_id = &headers.org_id;
    let by = SmHeaders {
        principal: SmPrincipal::User(headers.user.uuid.clone()),
        device_type: Some(headers.device.atype),
        ip: headers.ip,
    };
    let event = sm_event(EventType::MemberAccessChanged, SmEventTarget::Member(member_id), org_id, &by);
    if let Some(user_id) = SmMemberAccess::set(member_id, org_id, allowed, event, conn).await? {
        sync_people(HashSet::from([user_id]), conn, nt).await;
    }
    Ok(())
}

/// `checked` are the members whose check box is set, see [`SmMemberAccess::checked_in`]. Their entries say so, and the
/// version of the entries doesn't depend on it.
fn project_policies_json(access: &SmProjectAccess, checked: &HashSet<MembershipId>) -> Json<Value> {
    let mut members = Vec::new();
    let mut groups = Vec::new();
    for (subject, can_write) in &access.entries {
        match subject {
            SmSubject::Member(id) => members.push((id.to_string(), *can_write)),
            SmSubject::Group(id) => groups.push((id.to_string(), *can_write)),
        }
    }
    let checked: HashSet<String> = checked.iter().map(ToString::to_string).collect();
    let policies = |mut entries: Vec<(String, bool)>, id_name: &str| -> Vec<Value> {
        entries.sort_unstable();
        entries.into_iter().map(|(id, write)| json!({id_name: id, "read": true, "write": write})).collect()
    };
    let mut members = policies(members, "organizationUserId");
    for entry in &mut members {
        entry["allowed"] = json!(entry["organizationUserId"].as_str().is_some_and(|id| checked.contains(id)));
    }
    Json(json!({
        "userGrantedPolicies": members,
        "groupGrantedPolicies": policies(groups, "groupId"),
        "accessVersion": access.version(),
        "object": "ProjectGrantedPoliciesPermissionDetails",
    }))
}

/// The project, if the user may manage who has access to it.
async fn managed_project(id: &SmProjectId, headers: &SmHeaders, conn: &DbConn) -> ApiResult<SmProject> {
    let Some(project) = SmProject::find_by_uuid(id, conn).await else {
        not_found!("Project doesn't exist")
    };
    check_admin(&headers.principal, &project.org_uuid, conn).await?;
    Ok(project)
}

/// Their web vault reads the profile again, which says whether they have the Secrets Manager. Comes after the change is
/// saved, so nothing here fails it: a revision date which can't be moved is only logged, and they are told anyway.
async fn sync_people(user_ids: HashSet<UserId>, conn: &DbConn, nt: &Notify<'_>) {
    for user_id in user_ids {
        User::update_uuid_revision(&user_id, conn).await;
        if let Some(user) = User::find_by_uuid(&user_id, conn).await {
            nt.send_user_update(UpdateType::SyncVault, &user, None, conn).await;
        }
    }
}

#[get("/projects/<project_id>/granted-policies")]
async fn get_project_policies(project_id: SmProjectId, headers: Headers, conn: DbConn) -> JsonResult {
    let headers = SmHeaders::from(headers);
    let project = managed_project(&project_id, &headers, &conn).await?;
    let access = SmProjectAccess::find(&project, &conn).await;
    Ok(project_policies_json(&access, &SmMemberAccess::checked_in(&project.org_uuid, &conn).await))
}

#[put("/projects/<project_id>/granted-policies", data = "<data>")]
async fn put_project_policies(
    project_id: SmProjectId,
    data: Json<ProjectPoliciesData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    let headers = SmHeaders::from(headers);
    let project = managed_project(&project_id, &headers, &conn).await?;
    let mut data = data.into_inner();
    let known = data.last_known_access_version.take();
    let (access, expected_names) = check_project_policies(data)?;
    // Saved with the entries: without its event no access changes
    let event_of = |subject: &SmSubject| {
        let target = SmEventTarget::ProjectAccess(&project.uuid, subject);
        sm_event(EventType::ProjectAccessChanged, target, &project.org_uuid, &headers)
    };
    let actor = SmActor::Of(&headers.principal);
    let replaced = access.replace(actor, &project, known, expected_names, event_of, &conn).await?;
    let people = match replaced {
        Ok((_, people)) => people,
        Err(SmUpdate::Conflict) => {
            err_code!("The access was changed in the meantime. Get it again and repeat the change.", 409)
        }
        Err(_) => not_found!("The project, a member or a group doesn't exist in this organization"),
    };

    sync_people(people, &conn, &nt).await;
    Ok(project_policies_json(&access, &SmMemberAccess::checked_in(&project.org_uuid, &conn).await))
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
    use crate::db::models::{SmEditor, secrets_manager_test_flag as sm_test_flag};
    #[cfg(sqlite)]
    use crate::{
        auth::ClientIp,
        db::{
            models::{Collection, CollectionCipher, CollectionId, CollectionUser, Device, Membership, MembershipType},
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
    fn code_of<T>(result: ApiResult<T>) -> u16 {
        result.map_or_else(|e| e.get_code(), |_| 200)
    }

    #[cfg(sqlite)]
    fn body<T: serde::de::DeserializeOwned>(value: Value) -> Json<T> {
        Json(serde_json::from_value(value).unwrap())
    }

    #[cfg(sqlite)]
    #[test]
    fn the_trash_tells_the_project_a_secret_returns_to() {
        test_db::run(async |db| {
            let conn = db.conn();
            let org = test_db::sm_organization(&conn).await.uuid;
            let owner = test_db::member(&conn, &org, MembershipType::Owner, &[]).await.1;
            let projects = ["used", "kept", "deleted"].map(|name| SmProject::new(org.clone(), encrypted(name)));
            let [used, kept, deleted] = &projects;
            let mut secrets = Vec::new();
            for project in [Some(used), Some(used), Some(kept), Some(deleted), None] {
                if let Some(project) = project
                    && SmProject::find_by_uuid(&project.uuid, &conn).await.is_none()
                {
                    project.insert(SmActor::Unchecked, &conn).await.unwrap();
                }
                let new = || encrypted("text");
                let secret = SmSecret::new(org.clone(), project.map(|p| p.uuid.clone()), new(), new(), new());
                secret.insert(SmActor::Unchecked, None, &conn).await.unwrap();
                secrets.push(secret);
            }
            let before =
                list_secrets(&SmPrincipal::User(owner.user_uuid.clone()), &org, SmListed::All, &conn).await.unwrap().0;

            // All but the one in the project `kept`
            let trashed: Vec<SmSecret> =
                secrets.iter().filter(|s| s.project_uuid.as_ref() != Some(&kept.uuid)).cloned().collect();
            assert_eq!(SmSecret::trash(SmActor::Unchecked, &trashed, &conn).await.unwrap().len(), 4);
            SmProject::delete(SmActor::Unchecked, std::slice::from_ref(deleted), &conn).await.unwrap();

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
            let org = test_db::sm_organization(&conn).await.uuid;
            let owner = test_db::member(&conn, &org, MembershipType::Owner, &[]).await.1;
            let secret = SmSecret::new(org.clone(), None, encrypted("key"), encrypted("first"), encrypted("note"));
            secret.insert(SmActor::Unchecked, None, &conn).await.unwrap();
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
            let org = test_db::sm_organization(&conn).await.uuid;
            let owner = test_db::member(&conn, &org, MembershipType::Owner, &[]).await.1;
            let project = SmProject::new(org.clone(), encrypted("project"));
            project.insert(SmActor::Unchecked, &conn).await.unwrap();
            let account = SmServiceAccount::new(org.clone(), encrypted("machine"));
            account.insert(SmActor::Unchecked, &[], &conn).await.unwrap();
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

    /// The default of `SM_MAX_VALUE_LENGTH`
    #[cfg(sqlite)]
    const MAX_VALUE_LEN: usize = 35_000;

    /// Every route, for a person and for a machine account with a token from before.
    #[cfg(sqlite)]
    #[test]
    fn every_route_of_an_organization_which_is_off_answers_404_and_writes_nothing() {
        test_db::run_with_env(&[("ORG_EVENTS_ENABLED", "true")], async |db| {
            let conn = db.conn();
            let rocket = rocket_with_notify();
            let nt = rocket::State::get(&rocket).unwrap();
            let org = test_db::sm_organization(&conn).await.uuid;
            let owner = test_db::member(&conn, &org, MembershipType::Owner, &[]).await.1;
            let member = test_db::member(&conn, &org, MembershipType::User, &[]).await.1;
            let project = SmProject::new(org.clone(), encrypted("project"));
            project.insert(SmActor::Unchecked, &conn).await.unwrap();
            let entries = SmProjectAccess {
                entries: HashMap::from([(SmSubject::Member(member.uuid.clone()), true)]),
            };
            let replaced =
                entries.replace(SmActor::Unchecked, &project, None, HashMap::new(), |_| None, &conn).await.unwrap();
            assert!(replaced.is_ok());
            let account = SmServiceAccount::new(org.clone(), encrypted("machine"));
            let policy = SmAccessPolicy {
                service_account_uuid: account.uuid.clone(),
                project_uuid: project.uuid.clone(),
                can_write: true,
            };
            account.insert(SmActor::Unchecked, &[policy], &conn).await.unwrap();
            let machine = SmPrincipal::test_machine(&account.uuid, &org, &conn).await;
            let token = SmAccessToken::find_by_service_account(&account.uuid, &conn).await[0].uuid.clone();
            let secret = |value: &str| {
                SmSecret::new(org.clone(), Some(project.uuid.clone()), encrypted("k"), encrypted(value), encrypted("n"))
            };
            let (mut live, trashed) = (secret("one"), secret("two"));
            live.insert(SmActor::Unchecked, None, &conn).await.unwrap();
            trashed.insert(SmActor::Unchecked, None, &conn).await.unwrap();
            let change = SmSecretChange {
                value: Some(encrypted("newer")),
                ..SmSecretChange::default()
            };
            live.update(SmActor::Unchecked, change, SmEditor::default(), &conn).await.unwrap();
            let version = SmSecretVersion::find_by_secret(&live.uuid, &conn).await[0].uuid.clone();
            SmSecret::trash(SmActor::Unchecked, std::slice::from_ref(&trashed), &conn).await.unwrap();

            let ip = || ClientIp {
                ip: "127.0.0.1".parse().unwrap(),
            };
            let person = async |member: &Membership| SmHeaders::from(headers(member, &conn).await);
            let as_machine = || SmHeaders {
                principal: machine.clone(),
                device_type: None,
                ip: ip(),
            };
            let new_secret = || {
                json!({"key": encrypted("k"), "value": encrypted("v"), "note": encrypted("n"),
                    "projectIds": [project.uuid]})
            };
            let named = || json!({"name": encrypted("x")});
            let stored = async || {
                (
                    SmProject::find_by_org(&org, &conn).await.into_iter().map(|p| p.name).collect::<Vec<_>>(),
                    SmSecret::find_by_uuid(&live.uuid, &conn).await.unwrap().value,
                    SmSecretInfo::find_trashed_by_org(&org, &conn).await.len(),
                    SmServiceAccount::find_by_org(&org, &conn).await.into_iter().map(|a| a.name).collect::<Vec<_>>(),
                    SmAccessToken::find_by_service_account(&account.uuid, &conn).await.len(),
                    SmProjectAccess::find(&project, &conn).await.version(),
                    SmGrantedAccess::find(&account.uuid, &conn).await.unwrap().version(),
                    Event::count_by_org(&org, &conn).await,
                )
            };

            SmSwitch::test_set(&org, false, &conn).await;
            let before = stored().await;
            let (project_id, secret_id, account_id, org_id) = (&project.uuid, &live.uuid, &account.uuid, &org);
            let mut codes = Vec::new();
            for who in [person(&owner).await, person(&member).await, as_machine()] {
                let again = || SmHeaders {
                    principal: who.principal.clone(),
                    device_type: who.device_type,
                    ip: ip(),
                };
                codes.extend([
                    ("projects", code_of(get_projects(org_id.clone(), again(), db.conn()).await)),
                    ("secrets", code_of(get_secrets(org_id.clone(), again(), db.conn()).await)),
                    ("project secrets", code_of(get_project_secrets(project_id.clone(), again(), db.conn()).await)),
                    ("secret", code_of(get_secret(secret_id.clone(), again(), db.conn()).await)),
                    ("versions", code_of(get_secret_versions(secret_id.clone(), again(), db.conn()).await)),
                    ("project", code_of(get_project(project_id.clone(), again(), db.conn()).await)),
                    (
                        "several secrets",
                        code_of(get_secrets_by_ids(body(json!({"ids": [secret_id]})), again(), db.conn()).await),
                    ),
                    // Nothing is on at all, so also no empty answer
                    ("no secrets", code_of(get_secrets_by_ids(body(json!({"ids": []})), again(), db.conn()).await)),
                    ("new secret", code_of(post_secret(org_id.clone(), body(new_secret()), again(), db.conn()).await)),
                    // Also before anything about the request itself is said
                    (
                        "bad new secret",
                        code_of(
                            post_secret(
                                org_id.clone(),
                                body(json!({"key": "", "value": "", "note": "",
                                "projectIds": [project_id, project_id]})),
                                again(),
                                db.conn(),
                            )
                            .await,
                        ),
                    ),
                    (
                        "change secret",
                        code_of(
                            put_secret(
                                secret_id.clone(),
                                body(json!({"value": encrypted("x")})),
                                again(),
                                db.conn(),
                                nt,
                            )
                            .await,
                        ),
                    ),
                    (
                        "restore version",
                        code_of(
                            restore_secret_version(
                                secret_id.clone(),
                                body(json!({"versionId": version})),
                                again(),
                                db.conn(),
                                nt,
                            )
                            .await,
                        ),
                    ),
                    (
                        "link",
                        code_of(
                            put_secret(secret_id.clone(), body(json!({"link": null})), again(), db.conn(), nt).await,
                        ),
                    ),
                    (
                        "link restore",
                        code_of(
                            restore_secret_version(
                                secret_id.clone(),
                                body(json!({"versionId": version, "link": null})),
                                again(),
                                db.conn(),
                                nt,
                            )
                            .await,
                        ),
                    ),
                    ("delete secrets", code_of(delete_secrets(body(json!([secret_id])), again(), db.conn()).await)),
                    ("delete trashed", code_of(delete_secrets(body(json!([trashed.uuid])), again(), db.conn()).await)),
                ]);
            }
            for who in [&owner, &member] {
                let current = async || headers(who, &conn).await;
                let trash = json!([{"id": trashed.uuid, "revisionDate": "2027-01-01T00:00:00Z"}]);
                let access = json!({"userGrantedPolicyRequests": [], "groupGrantedPolicyRequests": []});
                let granted = json!({"projectGrantedPolicyRequests": []});
                let new_token = json!({"name": encrypted("t"), "encryptedPayload": encrypted("p"),
                    "key": encrypted("k")});
                let range = SmEventRange {
                    start: None,
                    end: None,
                    continuation_token: None,
                };
                codes.extend([
                    (
                        "new project",
                        code_of(post_project(org_id.clone(), body(named()), current().await, db.conn()).await),
                    ),
                    (
                        "rename project",
                        code_of(put_project(project_id.clone(), body(named()), current().await, db.conn()).await),
                    ),
                    (
                        "delete projects",
                        code_of(delete_projects(body(json!([project_id])), current().await, db.conn(), nt).await),
                    ),
                    ("trash", code_of(get_trash(org_id.clone(), current().await, db.conn()).await)),
                    (
                        "restore",
                        code_of(
                            restore_secrets(org_id.clone(), body(json!([trashed.uuid])), current().await, db.conn())
                                .await,
                        ),
                    ),
                    (
                        "empty trash",
                        code_of(empty_trash(org_id.clone(), body(trash), current().await, db.conn()).await),
                    ),
                    ("accounts", code_of(get_service_accounts(org_id.clone(), current().await, db.conn()).await)),
                    (
                        "new account",
                        code_of(post_service_account(org_id.clone(), body(named()), current().await, db.conn()).await),
                    ),
                    (
                        "rename account",
                        code_of(
                            put_service_account(account_id.clone(), body(named()), current().await, db.conn()).await,
                        ),
                    ),
                    (
                        "delete accounts",
                        code_of(delete_service_accounts(body(json!([account_id])), current().await, db.conn()).await),
                    ),
                    ("granted", code_of(get_granted_policies(account_id.clone(), current().await, db.conn()).await)),
                    (
                        "set granted",
                        code_of(
                            put_granted_policies(account_id.clone(), body(granted), current().await, db.conn()).await,
                        ),
                    ),
                    ("tokens", code_of(get_access_tokens(account_id.clone(), current().await, db.conn()).await)),
                    (
                        "new token",
                        code_of(
                            post_access_token(account_id.clone(), body(new_token), current().await, db.conn()).await,
                        ),
                    ),
                    (
                        "revoke",
                        code_of(
                            revoke_access_tokens(
                                account_id.clone(),
                                body(json!({"ids": [token]})),
                                current().await,
                                db.conn(),
                            )
                            .await,
                        ),
                    ),
                    ("events", code_of(get_sm_events(org_id.clone(), range, current().await, db.conn()).await)),
                    ("access", code_of(get_project_policies(project_id.clone(), current().await, db.conn()).await)),
                    (
                        "set access",
                        code_of(
                            put_project_policies(project_id.clone(), body(access), current().await, db.conn(), nt)
                                .await,
                        ),
                    ),
                ]);
            }
            let wrong: Vec<_> = codes.iter().filter(|(_, code)| *code != 404).collect();
            assert!(wrong.is_empty(), "{wrong:?}");
            assert_eq!(stored().await, before);

            // A bulk request which is also about an organization which is on refuses the others like missing ones
            let other = test_db::sm_organization(&conn).await.uuid;
            let other_owner = {
                let mut other_owner = Membership::new(owner.user_uuid.clone(), other.clone(), None);
                other_owner.set_type(MembershipType::Owner);
                other_owner.status = 2;
                other_owner.save(&conn).await.unwrap();
                other_owner
            };
            let own = SmProject::new(other.clone(), encrypted("own"));
            own.insert(SmActor::Unchecked, &conn).await.unwrap();
            let ids = body(json!([project_id, own.uuid]));
            let deleted = delete_projects(ids, headers(&other_owner, &conn).await, db.conn(), nt).await.unwrap().0;
            let errors: HashMap<&str, &Value> =
                deleted["data"].as_array().unwrap().iter().map(|r| (r["id"].as_str().unwrap(), &r["error"])).collect();
            assert_eq!(errors[&**project_id], &json!("access denied"));
            assert_eq!(errors[&*own.uuid], &Value::Null);

            // For somebody else an entry of the organization which is off looks like one which doesn't exist
            let stranger = test_db::member(&conn, &other, MembershipType::Owner, &[]).await.1;
            let random = crate::util::get_uuid();
            for (off_id, kind) in [(&**project_id, 0), (&**secret_id, 1), (&**account_id, 2)] {
                let ask = async |member: &Membership, id: &str| {
                    let current = headers(member, &conn).await;
                    let ids = json!([id]);
                    match kind {
                        0 => delete_projects(body(ids), current, db.conn(), nt).await,
                        1 => delete_secrets(body(ids), current.into(), db.conn()).await,
                        _ => delete_service_accounts(body(ids), current, db.conn()).await,
                    }
                    .map(|json| json.0.to_string().replace(id, "id"))
                    .map_err(|e| e.get_code())
                };
                let unknown = ask(&stranger, &random).await;
                assert!(unknown.as_ref().is_ok_and(|answer| answer.contains("access denied")), "{kind}");
                assert_eq!(ask(&stranger, off_id).await, unknown, "{kind}");
                // Its own members get the answer of a path which doesn't exist
                assert_eq!(ask(&member, off_id).await, Err(404), "{kind}");
            }

            // The event of the entry is one of the password manager, written also when the switch is off by now
            let cipher = CipherId::from(crate::util::get_uuid());
            let count = Event::count_by_org(&org, &conn).await;
            log_entry_event(&cipher, secret_id, &org, &as_machine(), &conn).await;
            assert_eq!(Event::count_by_org(&org, &conn).await, count + 1);
            // Also those of a write which was allowed before the switch: the writer drops nothing
            log_secret_event(EventType::SecretEdited, secret_id, &org, &as_machine(), &conn).await;
            assert_eq!(Event::count_by_org(&org, &conn).await, count + 2);

            // And all is there again
            SmSwitch::test_set(&org, true, &conn).await;
            assert_eq!(stored().await.1, encrypted("newer"));
            assert_eq!(code_of(get_secret(secret_id.clone(), as_machine(), db.conn()).await), 200);
        });
    }

    #[cfg(sqlite)]
    #[test]
    fn only_an_owner_switches_and_every_change_has_its_event() {
        test_db::run_with_env(&[("ORG_EVENTS_ENABLED", "true")], async |db| {
            let conn = db.conn();
            let rocket = rocket_with_notify();
            let nt = rocket::State::get(&rocket).unwrap();
            // A new one is off
            let org = test_db::organization(&conn).await.uuid;
            let owner = test_db::member(&conn, &org, MembershipType::Owner, &[]).await.1;
            let admin = test_db::member(&conn, &org, MembershipType::Admin, &[]).await.1;
            let user = test_db::member(&conn, &org, MembershipType::User, &[]).await.1;
            let elsewhere = test_db::organization(&conn).await.uuid;
            let stranger = test_db::member(&conn, &elsewhere, MembershipType::Owner, &[]).await.1;

            let get = async |member: &Membership| {
                let headers = SmHeaders::from(headers(member, &conn).await);
                get_switch(org.clone(), headers, db.conn()).await
            };
            let put = async |member: &Membership, enabled: bool| {
                let headers = SmHeaders::from(headers(member, &conn).await);
                put_switch(org.clone(), body(json!({"enabled": enabled})), headers, db.conn(), nt).await
            };
            let events = async || {
                conn.run(|c| {
                    use crate::db::schema::event;
                    use diesel::prelude::*;
                    event::table
                        .filter(event::event_type.eq(EventType::SecretsManagerSwitched as i32))
                        .select((event::org_uuid, event::act_user_uuid))
                        .load::<(Option<OrganizationId>, Option<UserId>)>(c)
                        .unwrap()
                })
                .await
            };
            let revision =
                async |member: &Membership| User::find_by_uuid(&member.user_uuid, &conn).await.unwrap().updated_at;

            assert_eq!(get(&owner).await.unwrap().0, json!({"enabled": false}));
            assert_eq!(get(&admin).await.unwrap().0, json!({"enabled": false}));
            for member in [&user, &stranger] {
                assert_eq!(code_of(get(member).await), 404);
            }
            for member in [&admin, &user, &stranger] {
                assert_eq!(code_of(put(member, true).await), 404);
            }
            assert!(!SmSwitch::is_on(&org, &conn).await);
            assert_eq!(events().await.len(), 0);

            let before = revision(&user).await;
            assert_eq!(put(&owner, true).await.unwrap().0, json!({"enabled": true}));
            assert_eq!(get(&admin).await.unwrap().0, json!({"enabled": true}));
            assert!(revision(&user).await > before);
            assert_eq!(events().await, [(Some(org.clone()), Some(owner.user_uuid.clone()))]);

            // No change, no event
            let before = revision(&user).await;
            assert_eq!(put(&owner, true).await.unwrap().0, json!({"enabled": true}));
            assert_eq!(revision(&user).await, before);
            assert_eq!(events().await.len(), 1);
            assert_eq!(code_of(put(&admin, false).await), 404);

            // Without its event nothing changes
            conn.run(|c| {
                use diesel::connection::SimpleConnection;
                c.batch_execute("CREATE TRIGGER no_event BEFORE INSERT ON event BEGIN SELECT RAISE(ABORT, 'no'); END")
                    .unwrap();
            })
            .await;
            assert_eq!(code_of(put(&owner, false).await), 503);
            assert!(SmSwitch::is_on(&org, &conn).await);
            conn.run(|c| {
                use diesel::connection::SimpleConnection;
                c.batch_execute("DROP TRIGGER no_event").unwrap();
            })
            .await;
            assert_eq!(put(&owner, false).await.unwrap().0, json!({"enabled": false}));
            assert_eq!(events().await.len(), 2);
        });
    }

    /// What the request was allowed to do can be gone by the time of its write, so every write asks again.
    #[cfg(sqlite)]
    #[test]
    fn a_write_after_the_organization_was_switched_off_changes_nothing() {
        test_db::run(async |db| {
            let conn = db.conn();
            let org = test_db::sm_organization(&conn).await.uuid;
            let owner = test_db::member(&conn, &org, MembershipType::Owner, &[]).await.1;
            let owner = SmPrincipal::User(owner.user_uuid);
            let mut project = SmProject::new(org.clone(), encrypted("project"));
            assert!(project.insert(SmActor::Of(&owner), &conn).await.unwrap());
            SmSwitch::test_set(&org, false, &conn).await;

            let new = SmProject::new(org.clone(), encrypted("new"));
            assert!(!new.insert(SmActor::Of(&owner), &conn).await.unwrap());
            assert!(!project.rename(SmActor::Of(&owner), encrypted("other"), &conn).await.unwrap());
            let account = SmServiceAccount::new(org.clone(), encrypted("machine"));
            assert!(!account.insert(SmActor::Of(&owner), &[], &conn).await.unwrap());
            let secret = SmSecret::new(org.clone(), None, encrypted("k"), encrypted("v"), encrypted("n"));
            assert_eq!(secret.insert(SmActor::Of(&owner), None, &conn).await.unwrap(), SmUpdate::Gone);
            let (done, _) =
                SmProject::delete(SmActor::Of(&owner), std::slice::from_ref(&project), &conn).await.unwrap();
            assert!(done.is_empty());
            assert_eq!(SmProject::find_by_org(&org, &conn).await.len(), 1);
            assert!(SmServiceAccount::find_by_org(&org, &conn).await.is_empty());

            // The writes which change or remove something that is there
            SmSwitch::test_set(&org, true, &conn).await;
            let mut account = SmServiceAccount::new(org.clone(), encrypted("machine"));
            assert!(account.insert(SmActor::Of(&owner), &[], &conn).await.unwrap());
            let (token, _) = SmAccessToken::new(account.uuid.clone(), "n".into(), "p".into(), "k".into(), None);
            assert!(token.insert(SmActor::Of(&owner), &conn).await.unwrap());
            let new_secret = || SmSecret::new(org.clone(), None, encrypted("k"), encrypted("v"), encrypted("n"));
            let (mut live, trashed) = (new_secret(), new_secret());
            live.insert(SmActor::Unchecked, None, &conn).await.unwrap();
            trashed.insert(SmActor::Unchecked, None, &conn).await.unwrap();
            SmSecret::trash(SmActor::Unchecked, std::slice::from_ref(&trashed), &conn).await.unwrap();
            let trashed_at = SmSecretInfo::find_trashed_by_org(&org, &conn).await[0].updated_at;
            SmSwitch::test_set(&org, false, &conn).await;

            let change = SmSecretChange {
                value: Some(encrypted("newer")),
                ..SmSecretChange::default()
            };
            let (updated, _) = live.update(SmActor::Of(&owner), change, SmEditor::default(), &conn).await.unwrap();
            assert_eq!(updated, SmUpdate::Gone);
            let moved = SmSecret::trash(SmActor::Of(&owner), std::slice::from_ref(&live), &conn).await.unwrap();
            assert!(moved.is_empty());
            let ids = HashSet::from([&trashed.uuid]);
            assert!(!SmSecret::restore(SmActor::Of(&owner), &ids, &org, &conn).await.unwrap());
            let revisions = HashMap::from([(&trashed.uuid, trashed_at)]);
            let emptied = SmSecret::empty_trash(SmActor::Of(&owner), &revisions, &org, &conn).await.unwrap();
            assert_eq!(emptied, SmUpdate::Gone);
            assert!(!account.rename(SmActor::Of(&owner), encrypted("other"), &conn).await.unwrap());
            let removed =
                SmServiceAccount::delete(SmActor::Of(&owner), std::slice::from_ref(&account), &conn).await.unwrap();
            assert!(removed.is_empty());
            let (other, _) = SmAccessToken::new(account.uuid.clone(), "n".into(), "p".into(), "k".into(), None);
            assert!(!other.insert(SmActor::Of(&owner), &conn).await.unwrap());
            let ids = HashSet::from([&token.uuid]);
            assert!(!SmAccessToken::revoke(SmActor::Of(&owner), &ids, &account.uuid, &conn).await.unwrap());
            let granted =
                SmGrantedAccess::replace(SmActor::Of(&owner), &account.uuid, vec![], Some(true), None, &conn).await;
            assert!(matches!(granted.unwrap(), Err(SmUpdate::Gone)));
            let entries = SmProjectAccess {
                entries: HashMap::new(),
            };
            let replaced =
                entries.replace(SmActor::Of(&owner), &project, None, HashMap::new(), |_| None, &conn).await.unwrap();
            assert!(matches!(replaced, Err(SmUpdate::Gone)));

            assert_eq!(SmSecret::find_by_uuid(&live.uuid, &conn).await.unwrap().value, encrypted("v"));
            assert_eq!(SmSecretInfo::find_trashed_by_org(&org, &conn).await.len(), 1);
            assert_eq!(SmAccessToken::find_by_service_account(&account.uuid, &conn).await.len(), 1);
        });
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
            "cipherRevisionDate": format_date(&cipher.updated_at),
        })
    }

    #[cfg(sqlite)]
    #[test]
    fn the_expiry_date_is_only_set_with_a_value() {
        test_db::run(async |db| {
            let conn = db.conn();
            let rocket = rocket_with_notify();
            let nt = rocket::State::get(&rocket).unwrap();
            let org = test_db::sm_organization(&conn).await.uuid;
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
    fn a_machine_gets_no_custom_field_of_the_entry() {
        test_db::run(async |db| {
            let conn = db.conn();
            let org = test_db::sm_organization(&conn).await.uuid;
            let owner = test_db::member(&conn, &org, MembershipType::Owner, &[]).await.1;
            let project = SmProject::new(org.clone(), encrypted("project"));
            project.insert(SmActor::Unchecked, &conn).await.unwrap();
            let account = SmServiceAccount::new(org.clone(), encrypted("machine"));
            let policy = SmAccessPolicy {
                service_account_uuid: account.uuid.clone(),
                project_uuid: project.uuid.clone(),
                can_write: true,
            };
            account.insert(SmActor::Unchecked, &[policy], &conn).await.unwrap();
            let mut cipher = entry(Some(&org), None, &conn).await;
            let fields = |value: &str| {
                let field =
                    |name: &str, value: &str| json!({"type": 1, "name": encrypted(name), "value": encrypted(value)});
                Some(json!([field("first", "not connected"), field("second", value)]).to_string())
            };
            cipher.fields = fields("old");
            cipher.save(&conn).await.unwrap();

            let mut link = link_to(&cipher);
            // An old web vault still sends the position, which is ignored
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
            let machine = SmPrincipal::test_machine(&account.uuid, &org, &conn).await;
            let as_machine = || SmHeaders {
                principal: machine.clone(),
                device_type: None,
                ip: ClientIp {
                    ip: "127.0.0.1".parse().unwrap(),
                },
            };
            let json = get_secret(id.clone(), as_machine(), db.conn()).await.unwrap().0;
            assert_eq!((&json["vaultEntry"], &json["outdated"]), (&Value::Null, &json!(true)));
            assert_eq!(json["value"], encrypted("v"));
            // Nor anywhere else, also not in lists
            let list = get_secrets(org.clone(), as_machine(), db.conn()).await.unwrap().0;
            for of_entry in ["new", "not connected"] {
                assert!(!format!("{json}{list}").contains(&encrypted(of_entry)), "{of_entry}");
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
            let org = test_db::sm_organization(&conn).await.uuid;
            let owner = test_db::member(&conn, &org, MembershipType::Owner, &[]).await.1;
            let other_owner = test_db::member(&conn, &org, MembershipType::Owner, &[]).await.1;
            // In the other organization, the owner of the first one is only a user
            let other_org = test_db::sm_organization(&conn).await.uuid;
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
            secret.insert(SmActor::Unchecked, None, &conn).await.unwrap();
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
            // What was sent stays out of the error, which is logged
            let marker = "plaintext-marker-5a1d";
            let link = json!({"cipherId": own.uuid, "field": marker, "cipherRevisionDate": "now"});
            let refused = put(json!({"link": link})).await.unwrap_err();
            assert!(!format!("{refused:?}{refused}").contains(marker), "{refused:?}");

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
            let org = test_db::sm_organization(&conn).await.uuid;
            let owner = test_db::member(&conn, &org, MembershipType::Owner, &[]).await.1;
            let project = SmProject::new(org.clone(), encrypted("project"));
            project.insert(SmActor::Unchecked, &conn).await.unwrap();
            let (mut machines, mut account_ids) = (Vec::new(), Vec::new());
            for (can_write, may_change_vault) in [(true, true), (true, false), (false, true)] {
                let mut account = SmServiceAccount::new(org.clone(), encrypted("machine"));
                account.may_change_vault = may_change_vault;
                let policy = SmAccessPolicy {
                    service_account_uuid: account.uuid.clone(),
                    project_uuid: project.uuid.clone(),
                    can_write,
                };
                account.insert(SmActor::Unchecked, &[policy], &conn).await.unwrap();
                machines.push(SmPrincipal::test_machine(&account.uuid, &org, &conn).await);
                account_ids.push(account.uuid);
            }
            let as_machine = |i: usize| SmHeaders {
                principal: machines[i].clone(),
                device_type: None,
                ip: ClientIp {
                    ip: "127.0.0.1".parse().unwrap(),
                },
            };
            let as_owner = async || SmHeaders::from(headers(&owner, &conn).await);
            // The answers to changes, no event tells about a value which was read there. So they have none, besides what
            // a machine account sent itself.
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
                let is_machine = matches!(headers.principal, SmPrincipal::Machine { .. });
                let data = Json(serde_json::from_value(body.clone()).unwrap());
                put_secret(id.clone(), data, headers, db.conn(), nt).await.map(|json| {
                    if is_machine {
                        let json = json.0;
                        assert_eq!((json.get("value"), json.get("note")), (body.get("value"), body.get("note")));
                        json
                    } else {
                        without_value(json.0)
                    }
                })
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
            assert_eq!(link["secretChangedByServiceAccountId"], *account_ids[1]);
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

            // The same password again: encrypted it looks new, so the machine says that it isn't. Nothing is pushed out
            // of the versions or the password history.
            let version_count = async || SmSecretVersion::find_by_secret(&id, &conn).await.len();
            let count = version_count().await;
            let revision = get(&id, as_machine(0)).await["vaultEntry"]["revisionDate"].clone();
            let again = encrypted("newer, encrypted again");
            let body = json!({"value": again, "valueChanged": false, "vaultPassword": vault(&again, &revision)});
            assert_eq!(put(&id, body, as_machine(0)).await.unwrap()["vaultEntryChanged"], false);
            let after = Cipher::find_by_uuid(&cipher.uuid, &conn).await.unwrap();
            assert_eq!((&after.data, &after.password_history), (&changed.data, &changed.password_history));
            assert_eq!(version_count().await, count);
            assert_eq!(SmSecret::find_by_uuid(&id, &conn).await.unwrap().value, new_value);
            assert_eq!(get(&id, as_owner().await).await["link"]["state"], "synced");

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

    /// Members and groups with access to projects, through the routes.
    #[cfg(sqlite)]
    mod persons {
        use super::*;
        use crate::db::models::{Group, GroupUser, MembershipStatus, Organization};
        use diesel::{RunQueryDsl, connection::SimpleConnection};

        const NOT_FOUND: &str = "Resource not found.";
        const READ: SmAccess = SmAccess {
            read: true,
            write: false,
        };
        const CONNECT: &str = "Only an Owner or Admin can connect a secret to a vault entry";

        fn data<T: serde::de::DeserializeOwned>(value: Value) -> Json<T> {
            Json(serde_json::from_value(value).unwrap())
        }

        /// Without this the Secrets Manager isn't supported, and every assertion that somebody doesn't have it would
        /// pass whatever the code does. Each test has a process of its own.
        fn support_the_secrets_manager() {
            drop(crate::db::ACTIVE_DB_TYPE.set(crate::db::DbConnType::Sqlite));
        }

        async fn person(org: &OrganizationId, role: MembershipType, conn: &DbConn) -> Membership {
            support_the_secrets_manager();
            test_db::member(conn, org, role, &[]).await.1
        }

        async fn project(org: &OrganizationId, conn: &DbConn) -> SmProject {
            let project = SmProject::new(org.clone(), encrypted("project"));
            project.insert(SmActor::Unchecked, conn).await.unwrap();
            project
        }

        async fn secret(project: &SmProject, conn: &DbConn) -> SmSecret {
            let (key, value, note) = (encrypted("key"), encrypted("value"), encrypted("note"));
            let mut secret = SmSecret::new(project.org_uuid.clone(), Some(project.uuid.clone()), key, value, note);
            secret.insert(SmActor::Unchecked, None, conn).await.unwrap();
            // So that there is a version to restore
            let newer = SmSecretChange {
                value: Some(encrypted("newer")),
                ..SmSecretChange::default()
            };
            let changed = secret.update(SmActor::Unchecked, newer, SmEditor::default(), conn).await.unwrap().0;
            assert_eq!(changed, SmUpdate::Done);
            secret
        }

        async fn version_of(secret: &SmSecret, conn: &DbConn) -> SmSecretVersionId {
            SmSecretVersion::find_by_secret(&secret.uuid, conn).await.remove(0).uuid
        }

        async fn group(org: &OrganizationId, members: &[&Membership], conn: &DbConn) -> Group {
            let mut group = Group::new(org.clone(), "group".into(), false, None);
            group.save(conn).await.unwrap();
            for member in members {
                GroupUser::new(group.uuid.clone(), member.uuid.clone()).save(conn).await.unwrap();
            }
            group
        }

        /// Without an Admin in between.
        async fn give(project: &SmProject, entries: &[(SmSubject, bool)], conn: &DbConn) {
            let mut access = SmProjectAccess::find(project, conn).await;
            access.entries.extend(entries.iter().cloned());
            access.replace(SmActor::Unchecked, project, None, HashMap::new(), |_| None, conn).await.unwrap().unwrap();
        }

        fn of(member: &Membership) -> SmSubject {
            SmSubject::Member(member.uuid.clone())
        }

        fn principal(member: &Membership) -> SmPrincipal {
            SmPrincipal::User(member.user_uuid.clone())
        }

        async fn sm(member: &Membership, conn: &DbConn) -> SmHeaders {
            headers(member, conn).await.into()
        }

        fn refused<T>(result: ApiResult<T>, message: &str) {
            let code = match message {
                NOT_FOUND => 404,
                _ if message.starts_with("The access was changed") => 409,
                _ if message.starts_with("The event log can't") => 503,
                _ => 400,
            };
            match result {
                Ok(_) => panic!("Expected: {message}"),
                Err(error) => assert_eq!((error.message(), error.get_code()), (message, code)),
            }
        }

        fn errors(results: &Value) -> Vec<bool> {
            let results = results["data"].as_array().unwrap();
            results
                .iter()
                .map(|r| {
                    assert!(r["error"].is_null() || r["error"] == "access denied", "{r}");
                    !r["error"].is_null()
                })
                .collect()
        }

        fn ids(list: &Value) -> HashSet<String> {
            list.as_array().unwrap().iter().map(|e| e["id"].as_str().unwrap().to_owned()).collect()
        }

        /// Everything a member could have changed.
        async fn stored(secret: &SmSecret, conn: &DbConn) -> (Option<SmSecret>, usize, usize, usize) {
            let active = SmSecret::find_by_uuid(&secret.uuid, conn).await;
            let versions = SmSecretVersion::find_by_secret(&secret.uuid, conn).await.len();
            let trashed = SmSecretInfo::find_trashed_by_org(&secret.org_uuid, conn).await.len();
            let all = SmSecretInfo::find_by_org(&secret.org_uuid, None, conn).await.len();
            (active, versions, trashed, all)
        }

        /// All routes of one secret and its project answer as if there was nothing.
        async fn assert_nothing(
            member: &Membership,
            project: &SmProject,
            secret: &SmSecret,
            db: &test_db::TestDb,
            conn: &DbConn,
        ) {
            let rocket = rocket_with_notify();
            let nt = || rocket::State::get(&rocket).unwrap();
            let (org, id) = (&project.org_uuid, &secret.uuid);
            // Something which could be restored
            let in_trash = self::secret(project, conn).await;
            let trashed = SmSecret::trash(SmActor::Unchecked, std::slice::from_ref(&in_trash), conn).await.unwrap();
            assert_eq!(trashed.len(), 1);
            let before = stored(secret, conn).await;

            let listed = get_projects(org.clone(), sm(member, conn).await, db.conn()).await.unwrap().0;
            assert_eq!(listed["data"], json!([]));
            let listed = get_secrets(org.clone(), sm(member, conn).await, db.conn()).await.unwrap().0;
            assert_eq!((&listed["secrets"], &listed["projects"]), (&json!([]), &json!([])));
            let of_project = get_project_secrets(project.uuid.clone(), sm(member, conn).await, db.conn()).await;
            refused(of_project, NOT_FOUND);
            refused(get_secret(id.clone(), sm(member, conn).await, db.conn()).await, NOT_FOUND);
            refused(get_secret_versions(id.clone(), sm(member, conn).await, db.conn()).await, NOT_FOUND);
            let new = json!({"key": encrypted("k"), "value": encrypted("v"), "note": encrypted("n"),
                "projectIds": [project.uuid]});
            let posted = post_secret(org.clone(), data(new), sm(member, conn).await, db.conn()).await;
            refused(posted, NOT_FOUND);
            let change = data(json!({"value": encrypted("changed")}));
            let put = put_secret(id.clone(), change, sm(member, conn).await, db.conn(), nt()).await;
            refused(put, NOT_FOUND);
            let version = data(json!({"versionId": version_of(secret, conn).await}));
            let restored = restore_secret_version(id.clone(), version, sm(member, conn).await, db.conn(), nt()).await;
            refused(restored, NOT_FOUND);
            let deleted = delete_secrets(Json(vec![id.clone()]), sm(member, conn).await, db.conn()).await;
            assert_eq!(errors(&deleted.unwrap().0), [true]);
            refused(get_trash(org.clone(), headers(member, conn).await, db.conn()).await, NOT_FOUND);
            let which = Json(vec![in_trash.uuid.clone()]);
            let restored = restore_secrets(org.clone(), which, headers(member, conn).await, db.conn()).await;
            refused(restored, NOT_FOUND);
            assert!(stored(secret, conn).await == before);
            assert!(SmSecret::find_by_uuid(&in_trash.uuid, conn).await.is_none());
        }

        /// All routes which are only for Owners and Admins.
        async fn assert_no_admin(
            member: &Membership,
            project: &SmProject,
            account: &SmServiceAccount,
            db: &test_db::TestDb,
            conn: &DbConn,
        ) {
            let rocket = rocket_with_notify();
            let nt = || rocket::State::get(&rocket).unwrap();
            let (org, pid, aid) = (&project.org_uuid, &project.uuid, &account.uuid);
            let h = async || headers(member, conn).await;
            let name = || data(json!({"name": encrypted("new")}));

            refused(post_project(org.clone(), name(), h().await, db.conn()).await, NOT_FOUND);
            refused(put_project(pid.clone(), name(), h().await, db.conn()).await, NOT_FOUND);
            let deleted = delete_projects(Json(vec![pid.clone()]), h().await, db.conn(), nt()).await;
            assert_eq!(errors(&deleted.unwrap().0), [true]);
            refused(empty_trash(org.clone(), Json(Vec::new()), h().await, db.conn()).await, NOT_FOUND);
            refused(get_service_accounts(org.clone(), h().await, db.conn()).await, NOT_FOUND);
            let new = data(json!({"name": encrypted("new")}));
            refused(post_service_account(org.clone(), new, h().await, db.conn()).await, NOT_FOUND);
            refused(put_service_account(aid.clone(), name(), h().await, db.conn()).await, NOT_FOUND);
            let deleted = delete_service_accounts(Json(vec![aid.clone()]), h().await, db.conn()).await;
            assert_eq!(errors(&deleted.unwrap().0), [true]);
            refused(get_granted_policies(aid.clone(), h().await, db.conn()).await, NOT_FOUND);
            let none = data(json!({"projectGrantedPolicyRequests": []}));
            refused(put_granted_policies(aid.clone(), none, h().await, db.conn()).await, NOT_FOUND);
            refused(get_access_tokens(aid.clone(), h().await, db.conn()).await, NOT_FOUND);
            let token =
                data(json!({"name": encrypted("t"), "encryptedPayload": encrypted("p"), "key": encrypted("k")}));
            refused(post_access_token(aid.clone(), token, h().await, db.conn()).await, NOT_FOUND);
            let none = data(json!({"ids": []}));
            refused(revoke_access_tokens(aid.clone(), none, h().await, db.conn()).await, NOT_FOUND);
            let range = SmEventRange {
                start: None,
                end: None,
                continuation_token: None,
            };
            refused(get_sm_events(org.clone(), range, h().await, db.conn()).await, NOT_FOUND);
            refused(get_project_policies(pid.clone(), h().await, db.conn()).await, NOT_FOUND);
            let none = data(json!({"userGrantedPolicyRequests": [], "groupGrantedPolicyRequests": []}));
            refused(put_project_policies(pid.clone(), none, h().await, db.conn(), nt()).await, NOT_FOUND);
            assert_eq!(SmProject::find_by_uuid(pid, conn).await.unwrap().name, project.name);
            assert!(SmServiceAccount::find_by_uuid(aid, conn).await.is_some());
        }

        /// `None` without a row.
        async fn box_of(member: &Membership, conn: &DbConn) -> Option<bool> {
            let uuid = member.uuid.clone();
            conn.run(move |c| {
                use crate::db::schema::sm_member_access as a;
                use diesel::{OptionalExtension as _, QueryDsl as _};
                a::table.find(uuid).select(a::allowed).first(c).optional().unwrap()
            })
            .await
        }

        async fn check_box(member: &Membership, allowed: bool, conn: &DbConn) -> bool {
            SmMemberAccess::set(&member.uuid, &member.org_uuid, allowed, None, conn).await.unwrap().is_some()
        }

        /// What the member list and the profile say.
        async fn shown(member: &Membership, conn: &DbConn) -> (bool, bool) {
            let details = member.to_json_details_for_admin(false, false, conn).await;
            let profile = member.to_json(conn).await;
            (details["accessSecretsManager"].as_bool().unwrap(), profile["accessSecretsManager"].as_bool().unwrap())
        }

        #[test]
        fn a_member_who_is_not_allowed_has_nothing_of_their_entries() {
            test_db::run(async |db| {
                let conn = db.conn();
                sm_test_flag::GROUPS_ENABLED.set(Some(true));
                let org = test_db::sm_organization(&conn).await.uuid;
                let member = person(&org, MembershipType::User, &conn).await;
                let grouped = person(&org, MembershipType::Manager, &conn).await;
                let (project, other) = (project(&org, &conn).await, project(&org, &conn).await);
                let secret = secret(&project, &conn).await;
                let team = group(&org, &[&grouped], &conn).await;
                give(&project, &[(of(&member), true), (SmSubject::Group(team.uuid.clone()), true)], &conn).await;
                give(&other, &[(of(&member), false)], &conn).await;
                for person in [&member, &grouped] {
                    assert_eq!(shown(person, &conn).await, (true, true));
                    get_secret(secret.uuid.clone(), sm(person, &conn).await, db.conn()).await.unwrap();

                    assert!(check_box(person, false, &conn).await);
                    assert_eq!(shown(person, &conn).await, (false, false));
                    assert_nothing(person, &project, &secret, db, &conn).await;

                    assert!(check_box(person, true, &conn).await);
                    assert_eq!(shown(person, &conn).await, (true, true));
                    get_secret(secret.uuid.clone(), sm(person, &conn).await, db.conn()).await.unwrap();
                }
                // The entries stayed all along
                assert_eq!(SmProjectAccess::find(&project, &conn).await.entries.len(), 2);
            });
        }

        #[test]
        fn allowed_without_an_entry_is_shown_in_the_member_list_only() {
            test_db::run(async |db| {
                let conn = db.conn();
                let org = test_db::sm_organization(&conn).await.uuid;
                let member = person(&org, MembershipType::User, &conn).await;
                assert_eq!(shown(&member, &conn).await, (true, false));
                assert!(!principal(&member).belongs_to(&org, &conn).await);
                // Without a row they are not allowed
                let uuid = member.uuid.clone();
                conn.run(move |c| {
                    use crate::db::schema::sm_member_access as a;
                    use diesel::QueryDsl as _;
                    RunQueryDsl::execute(diesel::delete(a::table.find(uuid)), c).unwrap();
                })
                .await;
                assert_eq!(shown(&member, &conn).await, (false, false));
            });
        }

        #[test]
        fn owners_and_admins_are_always_allowed() {
            test_db::run(async |db| {
                let conn = db.conn();
                let org = test_db::sm_organization(&conn).await.uuid;
                for role in [MembershipType::Owner, MembershipType::Admin] {
                    let member = person(&org, role, &conn).await;
                    let before = box_of(&member, &conn).await;
                    assert!(!check_box(&member, false, &conn).await);
                    assert_eq!(box_of(&member, &conn).await, before);
                    assert_eq!(shown(&member, &conn).await, (true, true));
                }
            });
        }

        #[test]
        fn the_check_box_stays_while_the_organization_is_off() {
            test_db::run(async |db| {
                let conn = db.conn();
                let org = test_db::sm_organization(&conn).await.uuid;
                let member = person(&org, MembershipType::User, &conn).await;
                let admin = person(&org, MembershipType::Admin, &conn).await;
                SmSwitch::test_set(&org, false, &conn).await;
                for person in [&member, &admin] {
                    assert_eq!(shown(person, &conn).await, (false, false));
                }
                // The clients send back what they were shown
                assert!(!check_box(&member, false, &conn).await);
                assert_eq!(box_of(&member, &conn).await, Some(true));
                SmSwitch::test_set(&org, true, &conn).await;
                assert_eq!(shown(&member, &conn).await, (true, false));
            });
        }

        #[test]
        fn a_change_of_the_check_box_is_logged_and_synced() {
            test_db::run_with_env(&[("ORG_EVENTS_ENABLED", "true")], async |db| {
                let conn = db.conn();
                let org = test_db::sm_organization(&conn).await.uuid;
                let admin = person(&org, MembershipType::Admin, &conn).await;
                let member = person(&org, MembershipType::User, &conn).await;
                let rocket = rocket_with_notify();
                let nt = || -> Notify<'_> { rocket::State::get(&rocket).unwrap() };
                let mut to_member = nt().listen(&member.user_uuid);
                let set = async |allowed: bool| {
                    let headers = headers(&admin, &conn).await;
                    let headers = ManageUsersHeaders {
                        host: headers.host,
                        device: headers.device,
                        user: headers.user,
                        membership: Membership::find_by_uuid(&admin.uuid, &conn).await.unwrap(),
                        membership_type: MembershipType::Admin,
                        org_id: org.clone(),
                        ip: headers.ip,
                    };
                    set_member_access(&member.uuid, allowed, &headers, &conn, &nt()).await
                };
                let revision = async || User::find_by_uuid(&member.user_uuid, &conn).await.unwrap().updated_at;
                let events = async || events_of_type(&org, EventType::MemberAccessChanged, &conn).await;

                let before = revision().await;
                set(true).await.unwrap();
                assert_eq!((events().await.len(), revision().await), (0, before));
                assert_eq!(received(&mut to_member), Vec::<i64>::new());

                set(false).await.unwrap();
                assert!(revision().await > before);
                assert_eq!(received(&mut to_member), vec![UpdateType::SyncVault as i64]);
                let logged = events().await;
                assert_eq!(logged.len(), 1);
                assert_eq!(
                    (&logged[0]["organizationUserId"], &logged[0]["actingUserId"], &logged[0]["projectId"]),
                    (&json!(member.uuid), &json!(admin.user_uuid), &Value::Null)
                );

                // Without its event nothing changes
                execute(NO_EVENTS, &conn).await;
                refused(set(true).await, NO_LOG);
                assert_eq!(box_of(&member, &conn).await, Some(false));
                assert_eq!(received(&mut to_member), Vec::<i64>::new());
            });
        }

        #[test]
        fn the_entries_of_a_project_say_who_is_allowed() {
            test_db::run(async |db| {
                let conn = db.conn();
                sm_test_flag::GROUPS_ENABLED.set(Some(true));
                let org = test_db::sm_organization(&conn).await.uuid;
                let admin = person(&org, MembershipType::Admin, &conn).await;
                let member = person(&org, MembershipType::User, &conn).await;
                let project = project(&org, &conn).await;
                let team = group(&org, &[&member], &conn).await;
                let rocket = rocket_with_notify();
                let nt = || rocket::State::get(&rocket).unwrap();
                let allowed = |json: &Value, member: &Membership| {
                    let entries = json["userGrantedPolicies"].as_array().unwrap();
                    entries.iter().find(|e| e["organizationUserId"] == json!(member.uuid)).unwrap()["allowed"].clone()
                };
                // The admin has no row, and what is sent for `allowed` is ignored
                let uuid = admin.uuid.clone();
                conn.run(move |c| {
                    use crate::db::schema::sm_member_access as a;
                    use diesel::QueryDsl as _;
                    RunQueryDsl::execute(diesel::delete(a::table.find(uuid)), c).unwrap();
                })
                .await;
                assert!(check_box(&member, false, &conn).await);
                let body = data(json!({
                    "userGrantedPolicyRequests": [
                        {"grantedId": member.uuid, "read": true, "write": false, "allowed": true},
                        {"grantedId": admin.uuid, "read": true, "write": false, "allowed": false},
                    ],
                    "groupGrantedPolicyRequests": [{"grantedId": team.uuid, "read": true, "write": false}],
                }));
                let auth = headers(&admin, &conn).await;
                let saved = put_project_policies(project.uuid.clone(), body, auth, db.conn(), nt()).await.unwrap().0;
                let auth = headers(&admin, &conn).await;
                let read = get_project_policies(project.uuid.clone(), auth, db.conn()).await.unwrap().0;
                assert_eq!(saved, read);
                assert_eq!((allowed(&read, &member), allowed(&read, &admin)), (json!(false), json!(true)));
                assert!(read["groupGrantedPolicies"][0].get("allowed").is_none());
                assert_eq!(box_of(&member, &conn).await, Some(false));
                assert!(check_box(&member, true, &conn).await);
                let auth = headers(&admin, &conn).await;
                let read = get_project_policies(project.uuid.clone(), auth, db.conn()).await.unwrap().0;
                assert_eq!(allowed(&read, &member), json!(true));
            });
        }

        #[test]
        fn the_check_box_goes_with_its_membership() {
            test_db::run(async |db| {
                let conn = db.conn();
                // Also without the foreign keys
                execute("PRAGMA foreign_keys = OFF", &conn).await;
                let org = test_db::sm_organization(&conn).await;
                let member = person(&org.uuid, MembershipType::User, &conn).await;
                let gone = person(&org.uuid, MembershipType::User, &conn).await;
                let stays = person(&org.uuid, MembershipType::User, &conn).await;

                Membership::find_by_uuid(&member.uuid, &conn).await.unwrap().delete(&conn).await.unwrap();
                assert_eq!(box_of(&member, &conn).await, None);

                // As the official server removes a membership, which knows nothing of our tables
                let uuid = gone.uuid.clone();
                conn.run(move |c| {
                    use crate::db::schema::users_organizations as u;
                    use diesel::QueryDsl as _;
                    RunQueryDsl::execute(diesel::delete(u::table.find(uuid)), c).unwrap();
                })
                .await;
                assert_eq!(box_of(&gone, &conn).await, Some(true));
                crate::db::models::sm_repair_at_start(&conn).await;
                assert_eq!(box_of(&gone, &conn).await, None);
                assert_eq!(box_of(&stays, &conn).await, Some(true));

                org.delete(&conn).await.unwrap();
                assert_eq!(box_of(&stays, &conn).await, None);
            });
        }

        #[test]
        fn a_member_without_an_entry_has_nothing() {
            test_db::run(async |db| {
                let conn = db.conn();
                let org = test_db::sm_organization(&conn).await.uuid;
                let other = test_db::sm_organization(&conn).await.uuid;
                let (project, elsewhere) = (project(&org, &conn).await, project(&org, &conn).await);
                let secret = secret(&project, &conn).await;
                let account = SmServiceAccount::new(org.clone(), encrypted("machine"));
                account.insert(SmActor::Unchecked, &[], &conn).await.unwrap();

                for role in [MembershipType::User, MembershipType::Manager, MembershipType::Custom] {
                    let member = person(&org, role, &conn).await;
                    assert_nothing(&member, &project, &secret, db, &conn).await;
                    assert_no_admin(&member, &project, &account, db, &conn).await;
                    // An entry for another project gives nothing here, and nothing of the Admin's
                    give(&elsewhere, &[(of(&member), true)], &conn).await;
                    let of_project =
                        get_project_secrets(project.uuid.clone(), sm(&member, &conn).await, db.conn()).await;
                    refused(of_project, NOT_FOUND);
                    let got = get_secret(secret.uuid.clone(), sm(&member, &conn).await, db.conn()).await;
                    refused(got, NOT_FOUND);
                    assert_no_admin(&member, &elsewhere, &account, db, &conn).await;
                }

                // Members and Admins of another organization
                for role in [MembershipType::User, MembershipType::Admin, MembershipType::Owner] {
                    let stranger = person(&other, role, &conn).await;
                    // Neither does an entry which names them, such as one left behind
                    let uuid = stranger.uuid.clone();
                    let pid = project.uuid.clone();
                    conn.run(move |c| {
                        use crate::db::schema::sm_user_access_policies as p;
                        RunQueryDsl::execute(
                            diesel::insert_into(p::table).values((
                                diesel::ExpressionMethods::eq(p::member_uuid, uuid),
                                diesel::ExpressionMethods::eq(p::project_uuid, pid),
                                diesel::ExpressionMethods::eq(p::can_write, true),
                            )),
                            c,
                        )
                        .unwrap();
                    })
                    .await;
                    assert_nothing(&stranger, &project, &secret, db, &conn).await;
                    assert_no_admin(&stranger, &project, &account, db, &conn).await;
                }
                assert_eq!(SmProjectAccess::find(&project, &conn).await.entries.len(), 0);
            });
        }

        #[test]
        fn a_member_with_read_reads_and_changes_nothing() {
            test_db::run(async |db| {
                let conn = db.conn();
                let org = test_db::sm_organization(&conn).await.uuid;
                let member = person(&org, MembershipType::User, &conn).await;
                let (project, hidden) = (project(&org, &conn).await, project(&org, &conn).await);
                let (secret_, other) = (secret(&project, &conn).await, secret(&hidden, &conn).await);
                let trashed = secret(&project, &conn).await;
                SmSecret::trash(SmActor::Unchecked, std::slice::from_ref(&trashed), &conn).await.unwrap();
                give(&project, &[(of(&member), false)], &conn).await;
                let rocket = rocket_with_notify();
                let nt = || rocket::State::get(&rocket).unwrap();
                let id = &secret_.uuid;

                let listed = get_projects(org.clone(), sm(&member, &conn).await, db.conn()).await.unwrap().0;
                assert_eq!(ids(&listed["data"]), HashSet::from([project.uuid.to_string()]));
                assert_eq!((&listed["data"][0]["read"], &listed["data"][0]["write"]), (&json!(true), &json!(false)));
                let listed = get_secrets(org.clone(), sm(&member, &conn).await, db.conn()).await.unwrap().0;
                assert_eq!(ids(&listed["secrets"]), HashSet::from([id.to_string()]));
                assert_eq!(ids(&listed["projects"]), HashSet::from([project.uuid.to_string()]));
                let json = get_secret(id.clone(), sm(&member, &conn).await, db.conn()).await.unwrap().0;
                assert_eq!(json["value"], secret_.value);
                assert_eq!(
                    (&json["write"], &json["connected"], &json["link"]),
                    (&json!(false), &json!(false), &Value::Null)
                );
                assert!(json.get("valueFromVault").is_none() && json.get("vaultEntry").is_none());
                get_secret_versions(id.clone(), sm(&member, &conn).await, db.conn()).await.unwrap();
                let of_other = get_secret(other.uuid.clone(), sm(&member, &conn).await, db.conn()).await;
                refused(of_other, NOT_FOUND);
                let of_hidden = get_project_secrets(hidden.uuid.clone(), sm(&member, &conn).await, db.conn()).await;
                refused(of_hidden, NOT_FOUND);

                let before = stored(&secret_, &conn).await;
                let new = json!({"key": encrypted("k"), "value": encrypted("v"), "note": encrypted("n"),
                    "projectIds": [project.uuid]});
                refused(post_secret(org.clone(), data(new), sm(&member, &conn).await, db.conn()).await, NOT_FOUND);
                let change = data(json!({"value": encrypted("changed")}));
                refused(put_secret(id.clone(), change, sm(&member, &conn).await, db.conn(), nt()).await, NOT_FOUND);
                let version = data(json!({"versionId": version_of(&secret_, &conn).await}));
                let restored =
                    restore_secret_version(id.clone(), version, sm(&member, &conn).await, db.conn(), nt()).await;
                refused(restored, NOT_FOUND);
                let deleted = delete_secrets(Json(vec![id.clone()]), sm(&member, &conn).await, db.conn()).await;
                assert_eq!(errors(&deleted.unwrap().0), [true]);
                // The Secrets Manager with an empty trash
                let trash = get_trash(org.clone(), headers(&member, &conn).await, db.conn()).await.unwrap().0;
                assert_eq!(trash["secrets"], json!([]));
                let ids = Json(vec![trashed.uuid.clone()]);
                let restored = restore_secrets(org.clone(), ids, headers(&member, &conn).await, db.conn()).await;
                refused(restored, NOT_FOUND);
                assert!(stored(&secret_, &conn).await == before);
            });
        }

        #[test]
        fn a_member_with_write_changes_what_is_writable_only() {
            test_db::run(async |db| {
                let conn = db.conn();
                let org = test_db::sm_organization(&conn).await.uuid;
                let member = person(&org, MembershipType::User, &conn).await;
                let (first, second) = (project(&org, &conn).await, project(&org, &conn).await);
                let (read, hidden) = (project(&org, &conn).await, project(&org, &conn).await);
                give(&first, &[(of(&member), true)], &conn).await;
                give(&second, &[(of(&member), true)], &conn).await;
                give(&read, &[(of(&member), false)], &conn).await;
                let rocket = rocket_with_notify();
                let nt = || rocket::State::get(&rocket).unwrap();
                let body = |projects: Value| {
                    json!({"key": encrypted("k"), "value": encrypted("v"), "note": encrypted("n"),
                        "projectIds": projects})
                };
                let post =
                    async |body: Value| post_secret(org.clone(), data(body), sm(&member, &conn).await, db.conn()).await;
                let created = post(body(json!([first.uuid]))).await.unwrap().0;
                assert_eq!((&created["write"], &created["connected"]), (&json!(true), &json!(false)));
                assert!(created.get("valueFromVault").is_none());
                let id = SmSecretId::from(created["id"].as_str().unwrap().to_owned());
                let put = async |body: Value| {
                    put_secret(id.clone(), data(body), sm(&member, &conn).await, db.conn(), nt()).await
                };
                let created_secret = SmSecret::find_by_uuid(&id, &conn).await.unwrap();
                assert_eq!(created_secret.org_uuid, org);

                for projects in [json!([]), json!([read.uuid]), json!([hidden.uuid])] {
                    refused(post(body(projects.clone())).await, NOT_FOUND);
                    let before = stored(&created_secret, &conn).await;
                    refused(put(json!({"projectIds": projects, "value": encrypted("moved")})).await, NOT_FOUND);
                    assert!(stored(&created_secret, &conn).await == before);
                }
                let mut without_project = body(json!(null));
                without_project.as_object_mut().unwrap().remove("projectIds");
                refused(post(without_project).await, NOT_FOUND);
                let link = json!({"cipherId": "c", "field": "password", "cipherRevisionDate": "2027-01-01T00:00:00Z"});
                for link in [link, Value::Null] {
                    let mut with_link = body(json!([first.uuid]));
                    with_link["link"] = link.clone();
                    refused(post(with_link).await, CONNECT);
                    refused(put(json!({"link": link})).await, CONNECT);
                }
                let password = json!({"password": encrypted("p"), "lastKnownRevisionDate": "2027-01-01T00:00:00Z"});
                let with_password = put(json!({"value": encrypted("v"), "vaultPassword": password})).await;
                refused(with_password, "Only a machine account can change a vault entry together with a secret");

                let moved = put(json!({"projectIds": [second.uuid], "value": encrypted("new")})).await.unwrap().0;
                assert_eq!((&moved["write"], &moved["link"]), (&json!(true), &Value::Null));
                let now = SmSecret::find_by_uuid(&id, &conn).await.unwrap();
                assert_eq!(now.project_uuid.as_ref(), Some(&second.uuid));
                let versions = get_secret_versions(id.clone(), sm(&member, &conn).await, db.conn()).await.unwrap().0;
                assert!(versions["data"][0].get("fromVault").is_none());
                // Only Owners and Admins get to know who made a change
                assert_eq!(versions["data"][0]["editorOrganizationUserId"], Value::Null);
                let version = data(json!({"versionId": versions["data"][0]["id"]}));
                restore_secret_version(id.clone(), version, sm(&member, &conn).await, db.conn(), nt()).await.unwrap();
                assert_eq!(SmSecret::find_by_uuid(&id, &conn).await.unwrap().value, encrypted("v"));

                let deleted = delete_secrets(Json(vec![id.clone()]), sm(&member, &conn).await, db.conn()).await;
                assert_eq!(errors(&deleted.unwrap().0), [false]);
                // One which a member can't write, and one without a project
                let foreign = secret(&read, &conn).await;
                let orphan = secret(&first, &conn).await;
                SmSecret::trash(SmActor::Unchecked, &[foreign.clone(), orphan.clone()], &conn).await.unwrap();
                let orphan_uuid = orphan.uuid.clone();
                conn.run(move |c| {
                    use crate::db::schema::sm_secrets as s;
                    use diesel::{ExpressionMethods as _, QueryDsl as _, RunQueryDsl as _};
                    diesel::update(s::table.filter(s::uuid.eq(orphan_uuid)))
                        .set(s::project_uuid.eq(None::<SmProjectId>))
                        .execute(c)
                        .unwrap();
                })
                .await;
                let trash = get_trash(org.clone(), headers(&member, &conn).await, db.conn()).await.unwrap().0;
                assert_eq!(ids(&trash["secrets"]), HashSet::from([id.to_string()]));
                let restore = async |which: Vec<SmSecretId>| {
                    restore_secrets(org.clone(), Json(which), headers(&member, &conn).await, db.conn()).await
                };
                for other in [&foreign.uuid, &orphan.uuid] {
                    refused(restore(vec![id.clone(), other.clone()]).await, NOT_FOUND);
                    assert_eq!(SmSecretInfo::find_trashed_by_org(&org, &conn).await.len(), 3);
                }
                let emptied = empty_trash(org.clone(), Json(Vec::new()), headers(&member, &conn).await, db.conn());
                refused(emptied.await, NOT_FOUND);
                restore(vec![id.clone()]).await.unwrap();
                assert!(SmSecret::find_by_uuid(&id, &conn).await.is_some());
            });
        }
        #[test]
        fn a_connected_secret_is_read_only_for_a_member() {
            test_db::run(async |db| {
                let conn = db.conn();
                let org = test_db::sm_organization(&conn).await.uuid;
                let other = test_db::sm_organization(&conn).await.uuid;
                let member = person(&org, MembershipType::User, &conn).await;
                let owner = person(&org, MembershipType::Owner, &conn).await;
                let project = project(&org, &conn).await;
                // A second project the member can write, as the target of a move
                let elsewhere = self::project(&org, &conn).await;
                give(&project, &[(of(&member), true)], &conn).await;
                give(&elsewhere, &[(of(&member), true)], &conn).await;
                let rocket = rocket_with_notify();
                let nt = || rocket::State::get(&rocket).unwrap();

                // A connection which counts, and one which doesn't
                for (cipher_org, counts) in [(&org, true), (&other, false)] {
                    let cipher = entry(Some(&org), None, &conn).await;
                    let mut by_member = secret(&project, &conn).await;
                    let id = by_member.uuid.clone();
                    let mut by_admin = by_member.clone();
                    let connect = SmSecretChange {
                        value: Some(encrypted("connected")),
                        link: SmLinkChange::Sync(SmLinkRequest {
                            cipher_uuid: cipher.uuid.clone(),
                            field: SmLinkField::Password,
                            field_name: None,
                            cipher_revision: cipher.updated_at,
                            kept_different: false,
                        }),
                        ..SmSecretChange::default()
                    };
                    let connected =
                        by_admin.update(SmActor::Unchecked, connect, SmEditor::default(), &conn).await.unwrap().0;
                    assert_eq!(connected, SmUpdate::Done);
                    if !counts {
                        let mut moved = Cipher::find_by_uuid(&cipher.uuid, &conn).await.unwrap();
                        moved.organization_uuid = Some(cipher_org.clone());
                        moved.save(&conn).await.unwrap();
                    }

                    // The check came before the Admin connected it
                    let late = SmSecretChange {
                        key: Some(encrypted("late")),
                        ..SmSecretChange::default()
                    };
                    let writer = principal(&member);
                    let actor = SmActor::Of(&writer);
                    let refused_late = by_member.update(actor, late, SmEditor::default(), &conn).await.unwrap().0;
                    assert_eq!(refused_late, SmUpdate::Gone);
                    let trashed = SmSecret::trash(actor, std::slice::from_ref(&by_member), &conn).await.unwrap();
                    assert!(trashed.is_empty());

                    let before = stored(&by_member, &conn).await;
                    let json = get_secret(id.clone(), sm(&member, &conn).await, db.conn()).await.unwrap().0;
                    assert_eq!((&json["write"], &json["connected"]), (&json!(false), &json!(true)));
                    assert_eq!((&json["link"], &json["outdated"]), (&Value::Null, &json!(false)));
                    assert!(json.get("valueFromVault").is_none() && json.get("vaultEntry").is_none());
                    let listed = get_secrets(org.clone(), sm(&member, &conn).await, db.conn()).await.unwrap().0;
                    let in_list = listed["secrets"].as_array().unwrap().iter().find(|s| s["id"] == *id).unwrap();
                    assert_eq!((&in_list["write"], &in_list["connected"]), (&json!(false), &json!(true)));
                    assert_eq!(in_list["link"], Value::Null);
                    let versions =
                        get_secret_versions(id.clone(), sm(&member, &conn).await, db.conn()).await.unwrap().0;
                    assert!(versions["data"][0].get("fromVault").is_none());

                    for change in [
                        json!({"value": encrypted("x")}),
                        json!({"key": encrypted("x")}),
                        json!({"note": encrypted("x")}),
                        json!({"projectIds": [elsewhere.uuid]}),
                    ] {
                        let put = put_secret(id.clone(), data(change), sm(&member, &conn).await, db.conn(), nt()).await;
                        refused(put, NOT_FOUND);
                    }
                    // Any link gets the same answer as on a secret which isn't connected
                    for link in [Value::Null, json!({}), json!("text")] {
                        let change = data(json!({"link": link}));
                        let put = put_secret(id.clone(), change, sm(&member, &conn).await, db.conn(), nt()).await;
                        refused(put, CONNECT);
                        let version = data(json!({"versionId": versions["data"][0]["id"], "link": link}));
                        let restored =
                            restore_secret_version(id.clone(), version, sm(&member, &conn).await, db.conn(), nt());
                        refused(restored.await, CONNECT);
                    }
                    let version = data(json!({"versionId": versions["data"][0]["id"]}));
                    let restored =
                        restore_secret_version(id.clone(), version, sm(&member, &conn).await, db.conn(), nt()).await;
                    refused(restored, NOT_FOUND);
                    let deleted = delete_secrets(Json(vec![id.clone()]), sm(&member, &conn).await, db.conn()).await;
                    assert_eq!(errors(&deleted.unwrap().0), [true]);
                    assert!(stored(&by_member, &conn).await == before);

                    // In the trash
                    let current = SmSecret::find_by_uuid(&id, &conn).await.unwrap();
                    SmSecret::trash(SmActor::Unchecked, &[current], &conn).await.unwrap();
                    let trash = get_trash(org.clone(), headers(&member, &conn).await, db.conn()).await.unwrap().0;
                    let connected_id = id.to_string();
                    assert!(!ids(&trash["secrets"]).contains(&connected_id));
                    let which = Json(vec![id.clone()]);
                    let restored = restore_secrets(org.clone(), which, headers(&member, &conn).await, db.conn()).await;
                    refused(restored, NOT_FOUND);
                    let expected = HashSet::from([&id]);
                    assert!(!SmSecret::restore(actor, &expected, &org, &conn).await.unwrap());
                    assert!(SmSecret::find_by_uuid(&id, &conn).await.is_none());

                    // The Admin gets what they got before
                    let which = Json(vec![id.clone()]);
                    restore_secrets(org.clone(), which, headers(&owner, &conn).await, db.conn()).await.unwrap();
                    let json = get_secret(id.clone(), sm(&owner, &conn).await, db.conn()).await.unwrap().0;
                    assert_eq!(json["write"], json!(true));
                    assert_eq!(json["link"].is_object(), counts);
                    assert!(json.get("connected").is_none() && json.get("valueFromVault").is_some());
                }
            });
        }

        #[test]
        fn only_a_confirmed_membership_counts_and_groups_only_while_they_exist() {
            test_db::run(async |db| {
                let conn = db.conn();
                let org = test_db::sm_organization(&conn).await.uuid;
                let project = project(&org, &conn).await;
                let secret = secret(&project, &conn).await;
                sm_test_flag::GROUPS_ENABLED.set(Some(true));
                let level =
                    async |member: &Membership| principal(member).access_to(&org, Some(&project.uuid), &conn).await;

                // The highest of the own entry and those of several groups
                let mut member = person(&org, MembershipType::User, &conn).await;
                let readers = group(&org, &[&member], &conn).await;
                let writers = group(&org, &[&member], &conn).await;
                let subjects = [SmSubject::Group(readers.uuid.clone()), SmSubject::Group(writers.uuid.clone())];
                give(&project, &[(of(&member), false), (subjects[0].clone(), false)], &conn).await;
                assert_eq!(level(&member).await, READ);
                give(&project, &[(subjects[1].clone(), true)], &conn).await;
                assert_eq!(level(&member).await, SmAccess::FULL);
                assert_eq!(principal(&member).access_to(&org, None, &conn).await, SmAccess::NONE);
                assert!(!principal(&member).is_admin_of(&org, &conn).await);

                // Not confirmed, directly and through a group
                let confirmed = member.status;
                for status in [MembershipStatus::Invited as i32, MembershipStatus::Accepted as i32, confirmed - 128] {
                    member.status = status;
                    member.save(&conn).await.unwrap();
                    assert_eq!(level(&member).await, SmAccess::NONE, "{status}");
                    assert!(!member.can_access_secrets_manager(&conn).await);
                    assert_nothing(&member, &project, &secret, db, &conn).await;
                }
                member.status = confirmed;
                member.save(&conn).await.unwrap();
                // The edit kept the entries
                assert_eq!(SmProjectAccess::find(&project, &conn).await.entries.len(), 3);
                assert_eq!(level(&member).await, SmAccess::FULL);

                // Only through a group
                let only_group = person(&org, MembershipType::User, &conn).await;
                GroupUser::new(writers.uuid.clone(), only_group.uuid.clone()).save(&conn).await.unwrap();
                assert_eq!(level(&only_group).await, SmAccess::FULL);
                sm_test_flag::GROUPS_ENABLED.set(Some(false));
                assert_eq!(level(&only_group).await, SmAccess::NONE);
                assert_nothing(&only_group, &project, &secret, db, &conn).await;
                sm_test_flag::GROUPS_ENABLED.set(Some(true));
                GroupUser::delete_all_by_member(&only_group.uuid, &conn).await.unwrap();
                assert_nothing(&only_group, &project, &secret, db, &conn).await;
                GroupUser::new(writers.uuid.clone(), only_group.uuid.clone()).save(&conn).await.unwrap();
                writers.delete(&org, &conn).await.unwrap();
                assert_nothing(&only_group, &project, &secret, db, &conn).await;
                assert_eq!(SmProjectAccess::find(&project, &conn).await.entries.len(), 2);

                // A removed member
                let removed = Membership::find_by_uuid(&member.uuid, &conn).await.unwrap();
                removed.delete(&conn).await.unwrap();
                assert_nothing(&member, &project, &secret, db, &conn).await;
                assert_eq!(SmProjectAccess::find(&project, &conn).await.entries.len(), 1);
            });
        }

        /// Without foreign keys and without the cleanup, as another server could leave them.
        #[test]
        fn rows_which_stayed_give_nothing() {
            test_db::run(async |db| {
                use diesel::connection::SimpleConnection as _;

                let conn = db.conn();
                sm_test_flag::GROUPS_ENABLED.set(Some(true));
                let org = test_db::sm_organization(&conn).await.uuid;
                let member = person(&org, MembershipType::User, &conn).await;
                let grouped = person(&org, MembershipType::User, &conn).await;
                let project = project(&org, &conn).await;
                let group = group(&org, &[&grouped], &conn).await;
                let entries = [(of(&member), true), (SmSubject::Group(group.uuid.clone()), true)];
                give(&project, &entries, &conn).await;

                for table in ["groups", "users_organizations", "sm_projects"] {
                    conn.run(move |c| {
                        c.batch_execute(&format!(
                            "PRAGMA foreign_keys = OFF; CREATE TABLE kept AS SELECT * FROM {table}; DELETE FROM {table};"
                        ))
                    })
                    .await
                    .unwrap();
                    for (person, gone) in [(&member, table != "groups"), (&grouped, true)] {
                        let access = principal(person).access_to(&org, Some(&project.uuid), &conn).await;
                        assert_eq!(access == SmAccess::NONE, gone, "{table}");
                    }
                    conn.run(move |c| {
                        c.batch_execute(&format!("INSERT INTO {table} SELECT * FROM kept; DROP TABLE kept;"))
                    })
                    .await
                    .unwrap();
                }
            });
        }

        #[test]
        fn an_admin_manages_the_entries_of_a_project() {
            test_db::run_with_env(&[("ORG_EVENTS_ENABLED", "true")], async |db| {
                let conn = db.conn();
                sm_test_flag::GROUPS_ENABLED.set(Some(true));
                let org = test_db::sm_organization(&conn).await.uuid;
                let other = test_db::sm_organization(&conn).await.uuid;
                let admin = person(&org, MembershipType::Admin, &conn).await;
                let member = person(&org, MembershipType::User, &conn).await;
                let grouped = person(&org, MembershipType::User, &conn).await;
                let foreign = person(&other, MembershipType::User, &conn).await;
                let project = project(&org, &conn).await;
                let team = group(&org, &[&grouped], &conn).await;
                let foreign_group = group(&other, &[&foreign], &conn).await;
                let rocket = rocket_with_notify();
                let nt = || rocket::State::get(&rocket).unwrap();
                let pid = &project.uuid;
                let get = async || {
                    get_project_policies(pid.clone(), headers(&admin, &conn).await, db.conn()).await.unwrap().0
                };
                let entry = |id: &str, read: bool, write: bool| json!({"grantedId": id, "read": read, "write": write});
                let put = async |users: Vec<Value>, groups: Vec<Value>, known: Option<&Value>| {
                    let body = json!({"userGrantedPolicyRequests": users, "groupGrantedPolicyRequests": groups,
                        "lastKnownAccessVersion": known});
                    let headers = headers(&admin, &conn).await;
                    put_project_policies(pid.clone(), data(body), headers, db.conn(), nt()).await
                };
                let revision =
                    async |member: &Membership| User::find_by_uuid(&member.user_uuid, &conn).await.unwrap().updated_at;
                let events = async || {
                    let (start, end) = (Utc::now() - TimeDelta::hours(1), Utc::now() + TimeDelta::hours(1));
                    let (events, _) = Event::find_secrets_manager_by_org(
                        &org,
                        &start.naive_utc(),
                        &end.naive_utc(),
                        None,
                        200,
                        &conn,
                    )
                    .await;
                    events.iter().map(Event::to_json).filter(|e| e["type"] == 2290).collect::<Vec<_>>()
                };
                let none = get().await;
                assert_eq!((&none["userGrantedPolicies"], &none["groupGrantedPolicies"]), (&json!([]), &json!([])));
                assert_eq!(none["object"], "ProjectGrantedPoliciesPermissionDetails");
                assert_eq!(none["accessVersion"], crate::crypto::sha256_hex(b""));

                let (member_id, team_id) = (member.uuid.to_string(), team.uuid.to_string());
                let good = entry(&member_id, true, false);
                refused(
                    put(vec![entry(&member_id, false, true)], vec![], None).await,
                    "Resources must be granted read access",
                );
                refused(put(vec![good.clone(), good.clone()], vec![], None).await, "Resources must be unique");
                let many = vec![good.clone(); MAX_IDS + 1];
                refused(put(many, vec![], None).await, "Only 500 entries are allowed at once");
                for (users, groups) in [
                    (vec![entry(&foreign.uuid.to_string(), true, true)], vec![]),
                    (vec![entry("nobody", true, true)], vec![]),
                    (vec![good.clone()], vec![entry(&foreign_group.uuid.to_string(), true, true)]),
                    (vec![], vec![entry(&member_id, true, true)]),
                ] {
                    refused(put(users, groups, None).await, NOT_FOUND);
                }
                assert_eq!(get().await, none);
                assert_eq!(events().await, Vec::<Value>::new());
                assert!(!member.can_access_secrets_manager(&conn).await);

                let before = (revision(&member).await, revision(&grouped).await, revision(&admin).await);
                let saved = put(vec![good.clone()], vec![entry(&team_id, true, true)], Some(&none["accessVersion"]))
                    .await
                    .unwrap()
                    .0;
                assert_eq!(saved, get().await);
                assert_eq!(
                    saved["userGrantedPolicies"],
                    json!([{"organizationUserId": member_id, "read": true, "write": false, "allowed": true}])
                );
                assert_eq!(saved["groupGrantedPolicies"], json!([{"groupId": team_id, "read": true, "write": true}]));
                let lines = format!("group {team_id} 1\nuser {member_id} 0\n");
                assert_eq!(saved["accessVersion"], crate::crypto::sha256_hex(lines.as_bytes()));
                assert!(revision(&member).await > before.0 && revision(&grouped).await > before.1);
                assert_eq!(revision(&admin).await, before.2);
                assert_eq!(events().await.len(), 2);
                let of_group = events().await.into_iter().find(|e| !e["groupId"].is_null()).unwrap();
                assert_eq!((&of_group["groupId"], &of_group["projectId"]), (&json!(team_id), &json!(pid)));
                assert_eq!(of_group["actingUserId"], json!(admin.user_uuid));

                // An outdated dialog
                let conflict = put(vec![], vec![], Some(&none["accessVersion"])).await;
                refused(conflict, "The access was changed in the meantime. Get it again and repeat the change.");
                assert_eq!(get().await, saved);
                // Nothing changed, nothing logged
                let unchanged = revision(&member).await;
                put(vec![good.clone()], vec![entry(&team_id, true, true)], None).await.unwrap();
                assert_eq!((events().await.len(), revision(&member).await), (2, unchanged));

                // While groups are off their entries stay as they are
                sm_test_flag::GROUPS_ENABLED.set(Some(false));
                assert_eq!(get().await["groupGrantedPolicies"], json!([]));
                refused(put(vec![], vec![entry(&team_id, true, true)], None).await, "Groups are not enabled");
                put(vec![], vec![], None).await.unwrap();
                assert!(!member.can_access_secrets_manager(&conn).await);
                assert_eq!(events().await.len(), 3);
                sm_test_flag::GROUPS_ENABLED.set(Some(true));
                assert_eq!(get().await["groupGrantedPolicies"], saved["groupGrantedPolicies"]);

                // Deleting the project syncs who had an entry, and removes the rows
                let before = revision(&grouped).await;
                let headers = headers(&admin, &conn).await;
                delete_projects(Json(vec![pid.clone()]), headers, db.conn(), nt()).await.unwrap();
                assert!(revision(&grouped).await > before);
                assert_eq!(entry_rows(&conn).await, 0);
                assert_eq!(events().await.len(), 3);
                refused(put(vec![], vec![], None).await, NOT_FOUND);
            });
        }

        async fn entry_rows(conn: &DbConn) -> i64 {
            conn.run(|c| {
                use crate::db::schema::{sm_group_access_policies, sm_user_access_policies};
                use diesel::{QueryDsl as _, RunQueryDsl as _};
                let members: i64 = sm_user_access_policies::table.count().get_result(c).unwrap();
                let groups: i64 = sm_group_access_policies::table.count().get_result(c).unwrap();
                members + groups
            })
            .await
        }

        #[test]
        fn deleting_a_member_group_or_organization_removes_the_entries() {
            test_db::run(async |db| {
                use diesel::connection::SimpleConnection as _;

                let conn = db.conn();
                sm_test_flag::GROUPS_ENABLED.set(Some(true));
                // Also without the foreign keys
                conn.run(|c| c.batch_execute("PRAGMA foreign_keys = OFF")).await.unwrap();
                let org = test_db::sm_organization(&conn).await;
                let member = person(&org.uuid, MembershipType::User, &conn).await;
                let stays = person(&org.uuid, MembershipType::User, &conn).await;
                let project = project(&org.uuid, &conn).await;
                let mut team = group(&org.uuid, &[&stays], &conn).await;
                let doomed = group(&org.uuid, &[&member], &conn).await;
                let entries = [
                    (of(&member), true),
                    (of(&stays), false),
                    (SmSubject::Group(team.uuid.clone()), true),
                    (SmSubject::Group(doomed.uuid.clone()), true),
                ];
                give(&project, &entries, &conn).await;
                team.name = "renamed".into();
                team.save(&conn).await.unwrap();
                assert_eq!(entry_rows(&conn).await, 4);
                // The cleanup doesn't care about the switch
                SmSwitch::test_set(&org.uuid, false, &conn).await;

                Membership::find_by_uuid(&member.uuid, &conn).await.unwrap().delete(&conn).await.unwrap();
                assert_eq!(entry_rows(&conn).await, 3);
                doomed.delete(&org.uuid, &conn).await.unwrap();
                assert_eq!(entry_rows(&conn).await, 2);
                org.delete(&conn).await.unwrap();
                assert_eq!(entry_rows(&conn).await, 0);
            });
        }

        #[test]
        fn the_profile_offers_the_secrets_manager_with_the_first_entry() {
            test_db::run(async |db| {
                let conn = db.conn();
                let org = test_db::sm_organization(&conn).await.uuid;
                let member = person(&org, MembershipType::User, &conn).await;
                let project = project(&org, &conn).await;
                // Through a group only, then directly only, and gone again
                sm_test_flag::GROUPS_ENABLED.set(Some(true));
                let team = group(&org, &[&member], &conn).await;
                let admin = person(&org, MembershipType::Admin, &conn).await;
                let rocket = rocket_with_notify();
                let nt = || rocket::State::get(&rocket).unwrap();
                let mut revision = User::find_by_uuid(&member.user_uuid, &conn).await.unwrap().updated_at;
                for (entries, user_entry, group_entry) in [
                    (vec![], false, false),
                    (vec![(SmSubject::Group(team.uuid.clone()), false)], false, true),
                    (vec![], false, false),
                    (vec![(of(&member), false)], true, false),
                    (vec![], false, false),
                ] {
                    let requests = |on: bool, id: &str| {
                        if on {
                            json!([{"grantedId": id, "read": true, "write": false}])
                        } else {
                            json!([])
                        }
                    };
                    let body = data(json!({
                        "userGrantedPolicyRequests": requests(user_entry, &member.uuid.to_string()),
                        "groupGrantedPolicyRequests": requests(group_entry, &team.uuid.to_string()),
                    }));
                    let had = SmProjectAccess::find(&project, &conn).await.entries;
                    let headers = headers(&admin, &conn).await;
                    put_project_policies(project.uuid.clone(), body, headers, db.conn(), nt()).await.unwrap();
                    let after = User::find_by_uuid(&member.user_uuid, &conn).await.unwrap().updated_at;
                    assert_eq!(after > revision, had != entries.iter().cloned().collect(), "{entries:?}");
                    revision = after;
                    let expected = !entries.is_empty();
                    assert_eq!(member.to_json(&conn).await["accessSecretsManager"], expected);
                    // The member list says whether they are allowed, not whether they have an entry
                    let details = member.to_json_details_for_admin(false, false, &conn).await;
                    assert_eq!(details["accessSecretsManager"], true);
                    assert_eq!(principal(&member).belongs_to(&org, &conn).await, expected);
                }
            });
        }

        async fn events_of_type(org: &OrganizationId, event_type: EventType, conn: &DbConn) -> Vec<Value> {
            let (start, end) = (Utc::now() - TimeDelta::hours(1), Utc::now() + TimeDelta::hours(1));
            let (start, end) = (start.naive_utc(), end.naive_utc());
            let (events, _) = Event::find_secrets_manager_by_org(org, &start, &end, None, 200, conn).await;
            events.iter().map(Event::to_json).filter(|e| e["type"] == event_type as i32).collect()
        }

        async fn execute(sql: &'static str, conn: &DbConn) {
            use diesel::connection::SimpleConnection as _;

            conn.run(move |c| c.batch_execute(sql)).await.unwrap();
        }

        const NO_EVENTS: &str = "CREATE TRIGGER no_events BEFORE INSERT ON event BEGIN SELECT RAISE(ABORT, 'no'); END";
        const NO_LOG: &str = "The event log can't be written right now. Try again.";

        #[test]
        fn reads_of_a_member_are_logged_and_refused_writes_are_not() {
            test_db::run_with_env(&[("ORG_EVENTS_ENABLED", "true")], async |db| {
                let conn = db.conn();
                let org = test_db::sm_organization(&conn).await.uuid;
                let member = person(&org, MembershipType::User, &conn).await;
                let (project, hidden) = (project(&org, &conn).await, project(&org, &conn).await);
                let (secret_, other) = (secret(&project, &conn).await, secret(&hidden, &conn).await);
                give(&project, &[(of(&member), false)], &conn).await;
                let rocket = rocket_with_notify();
                let nt = || rocket::State::get(&rocket).unwrap();
                let id = &secret_.uuid;

                for project in [&project, &hidden] {
                    let new = data(json!({"key": encrypted("k"), "value": encrypted("v"), "note": encrypted("n"),
                        "projectIds": [project.uuid]}));
                    refused(post_secret(org.clone(), new, sm(&member, &conn).await, db.conn()).await, NOT_FOUND);
                }
                for secret in [&secret_, &other] {
                    let change = data(json!({"value": encrypted("changed")}));
                    let put = put_secret(secret.uuid.clone(), change, sm(&member, &conn).await, db.conn(), nt());
                    refused(put.await, NOT_FOUND);
                }
                let deleted = delete_secrets(Json(vec![id.clone()]), sm(&member, &conn).await, db.conn()).await;
                assert_eq!(errors(&deleted.unwrap().0), [true]);
                for event_type in [EventType::SecretCreated, EventType::SecretEdited, EventType::SecretDeleted] {
                    assert_eq!(events_of_type(&org, event_type, &conn).await, Vec::<Value>::new());
                }

                get_secret(id.clone(), sm(&member, &conn).await, db.conn()).await.unwrap();
                get_secret_versions(id.clone(), sm(&member, &conn).await, db.conn()).await.unwrap();
                let read = events_of_type(&org, EventType::SecretRetrieved, &conn).await;
                assert_eq!(read.len(), 2);
                for event in read {
                    assert_eq!((&event["secretId"], &event["actingUserId"]), (&json!(id), &json!(member.user_uuid)));
                }

                execute(NO_EVENTS, &conn).await;
                refused(get_secret(id.clone(), sm(&member, &conn).await, db.conn()).await, NO_LOG);
                refused(get_secret_versions(id.clone(), sm(&member, &conn).await, db.conn()).await, NO_LOG);
            });
        }

        #[test]
        fn a_change_of_access_needs_its_event() {
            test_db::run_with_env(&[("ORG_EVENTS_ENABLED", "true")], async |db| {
                let conn = db.conn();
                let org = test_db::sm_organization(&conn).await.uuid;
                let admin = person(&org, MembershipType::Admin, &conn).await;
                let member = person(&org, MembershipType::User, &conn).await;
                let project = project(&org, &conn).await;
                let rocket = rocket_with_notify();
                let nt = || rocket::State::get(&rocket).unwrap();
                let put = async |write: bool| {
                    let body = data(json!({"groupGrantedPolicyRequests": [], "userGrantedPolicyRequests":
                        [{"grantedId": member.uuid, "read": true, "write": write}]}));
                    let headers = headers(&admin, &conn).await;
                    put_project_policies(project.uuid.clone(), body, headers, db.conn(), nt()).await
                };
                put(false).await.unwrap();
                let before = SmProjectAccess::find(&project, &conn).await;
                let revision = User::find_by_uuid(&member.user_uuid, &conn).await.unwrap().updated_at;

                execute(NO_EVENTS, &conn).await;
                refused(put(true).await, NO_LOG);
                assert_eq!(SmProjectAccess::find(&project, &conn).await, before);
                assert_eq!(User::find_by_uuid(&member.user_uuid, &conn).await.unwrap().updated_at, revision);

                execute("DROP TRIGGER no_events", &conn).await;
                put(true).await.unwrap();
                // Changing the level of an entry is a change too
                let events = events_of_type(&org, EventType::ProjectAccessChanged, &conn).await;
                assert_eq!(events.len(), 2);
                for event in events {
                    assert_eq!(event["organizationUserId"], json!(member.uuid));
                    assert_eq!(event["actingUserId"], json!(admin.user_uuid));
                }
            });
        }

        /// What was true when a request was checked, isn't anymore when it writes.
        #[test]
        fn a_write_checks_again_what_the_person_may_do() {
            test_db::run(async |db| {
                let conn = db.conn();
                let org = test_db::sm_organization(&conn).await.uuid;
                let member = person(&org, MembershipType::User, &conn).await;
                let (a, b) = (project(&org, &conn).await, project(&org, &conn).await);
                let writer = principal(&member);
                let actor = SmActor::Of(&writer);
                let mut secret_ = secret(&a, &conn).await;
                let trashed = secret(&a, &conn).await;
                SmSecret::trash(SmActor::Unchecked, std::slice::from_ref(&trashed), &conn).await.unwrap();
                let entries = async |levels: &[(&SmProject, Option<bool>)]| {
                    for (project, level) in levels {
                        let access = SmProjectAccess {
                            entries: level.iter().map(|write| (of(&member), *write)).collect(),
                        };
                        access
                            .replace(SmActor::Unchecked, project, None, HashMap::new(), |_| None, &conn)
                            .await
                            .unwrap()
                            .unwrap();
                    }
                };
                let move_to_b = || SmSecretChange {
                    project: SmProjectChange::MoveTo(Some(b.uuid.clone())),
                    ..SmSecretChange::default()
                };
                let rename = || SmSecretChange {
                    key: Some(encrypted("late")),
                    ..SmSecretChange::default()
                };
                let before = stored(&secret_, &conn).await;

                // Never both at once: the source is gone when the destination is there
                entries(&[(&a, None), (&b, Some(true))]).await;
                let moved = secret_.update(actor, move_to_b(), SmEditor::default(), &conn).await.unwrap().0;
                assert_eq!(moved, SmUpdate::Gone);
                // And the destination is read only by now
                entries(&[(&a, Some(true)), (&b, Some(false))]).await;
                let moved = secret_.update(actor, move_to_b(), SmEditor::default(), &conn).await.unwrap().0;
                assert_eq!(moved, SmUpdate::Gone);

                // No write access to the project anymore
                entries(&[(&a, Some(false))]).await;
                let renamed = secret_.update(actor, rename(), SmEditor::default(), &conn).await.unwrap().0;
                assert_eq!(renamed, SmUpdate::Gone);
                let deleted = SmSecret::trash(actor, std::slice::from_ref(&secret_), &conn).await.unwrap();
                assert!(deleted.is_empty());
                let ids = HashSet::from([&trashed.uuid]);
                assert!(!SmSecret::restore(actor, &ids, &org, &conn).await.unwrap());
                let new = SmSecret::new(org.clone(), Some(a.uuid.clone()), "k".into(), "v".into(), "n".into());
                assert_eq!(new.insert(actor, None, &conn).await.unwrap(), SmUpdate::Gone);
                assert!(stored(&secret_, &conn).await == before);

                // Revoked
                entries(&[(&a, Some(true))]).await;
                let mut revoked = Membership::find_by_uuid(&member.uuid, &conn).await.unwrap();
                revoked.status -= 128;
                revoked.save(&conn).await.unwrap();
                assert!(SmSecret::trash(actor, std::slice::from_ref(&secret_), &conn).await.unwrap().is_empty());
                assert!(stored(&secret_, &conn).await == before);
            });
        }

        #[test]
        fn a_write_into_a_deleted_project_is_refused() {
            test_db::run(async |db| {
                let conn = db.conn();
                let org = test_db::sm_organization(&conn).await.uuid;
                let admin = person(&org, MembershipType::Admin, &conn).await;
                let admin = principal(&admin);
                let (a, b) = (project(&org, &conn).await, project(&org, &conn).await);
                let mut secret_ = secret(&a, &conn).await;
                execute("PRAGMA foreign_keys = OFF", &conn).await;
                SmProject::delete(SmActor::Unchecked, std::slice::from_ref(&b), &conn).await.unwrap();

                let new = SmSecret::new(org.clone(), Some(b.uuid.clone()), "k".into(), "v".into(), "n".into());
                for actor in [SmActor::Of(&admin), SmActor::Unchecked] {
                    assert_eq!(new.insert(actor, None, &conn).await.unwrap(), SmUpdate::Gone);
                    let change = SmSecretChange {
                        project: SmProjectChange::MoveTo(Some(b.uuid.clone())),
                        ..SmSecretChange::default()
                    };
                    let moved = secret_.update(actor, change, SmEditor::default(), &conn).await.unwrap().0;
                    assert_eq!(moved, SmUpdate::Gone);
                }
            });
        }

        /// Everything only Owners and Admins do, by one who isn't one anymore.
        #[test]
        fn a_demoted_admin_writes_nothing() {
            test_db::run(async |db| {
                let conn = db.conn();
                let org = test_db::sm_organization(&conn).await.uuid;
                let mut admin = person(&org, MembershipType::Admin, &conn).await;
                let mut project = project(&org, &conn).await;
                let mut account = SmServiceAccount::new(org.clone(), encrypted("account"));
                assert!(account.insert(SmActor::Unchecked, &[], &conn).await.unwrap());
                let new_token = || SmAccessToken::new(account.uuid.clone(), "n".into(), "p".into(), "k".into(), None).0;
                let token = new_token();
                assert!(token.insert(SmActor::Unchecked, &conn).await.unwrap());
                let secret_ = secret(&project, &conn).await;
                SmSecret::trash(SmActor::Unchecked, std::slice::from_ref(&secret_), &conn).await.unwrap();
                let was_admin = principal(&admin);
                let actor = SmActor::Of(&was_admin);
                admin.atype = MembershipType::User as i32;
                admin.save(&conn).await.unwrap();

                let new_project = SmProject::new(org.clone(), encrypted("new"));
                assert!(!new_project.insert(actor, &conn).await.unwrap());
                assert!(!project.rename(actor, encrypted("new"), &conn).await.unwrap());
                let deleted = SmProject::delete(actor, std::slice::from_ref(&project), &conn).await.unwrap();
                assert!(deleted.0.is_empty());
                let access = SmProjectAccess {
                    entries: std::iter::once((of(&admin), true)).collect(),
                };
                let replaced = access.replace(actor, &project, None, HashMap::new(), |_| None, &conn).await.unwrap();
                assert_eq!(replaced, Err(SmUpdate::Gone));

                // Names and revisions of what there is
                let unchanged = async || {
                    let projects = SmProject::find_by_org(&org, &conn).await;
                    let projects: Vec<Value> = projects.iter().map(|p| p.to_json(SmAccess::FULL)).collect();
                    let accounts = SmServiceAccount::find_by_org(&org, &conn).await;
                    (projects, accounts.iter().map(SmServiceAccount::to_json).collect::<Vec<_>>())
                };
                let before = unchanged().await;
                let other = SmServiceAccount::new(org.clone(), encrypted("other"));
                assert!(!other.insert(actor, &[], &conn).await.unwrap());
                let replaced = SmGrantedAccess::replace(actor, &account.uuid, Vec::new(), Some(true), None, &conn);
                assert!(matches!(replaced.await.unwrap(), Err(SmUpdate::Gone)));
                assert!(!new_token().insert(actor, &conn).await.unwrap());
                let ids = HashSet::from([&token.uuid]);
                assert!(!SmAccessToken::revoke(actor, &ids, &account.uuid, &conn).await.unwrap());
                assert!(!account.rename(actor, encrypted("new"), &conn).await.unwrap());
                let deleted = SmServiceAccount::delete(actor, std::slice::from_ref(&account), &conn).await.unwrap();
                assert!(deleted.is_empty());

                let trashed = SmSecretInfo::find_trashed_by_org(&org, &conn).await;
                let revisions = trashed.iter().map(|s| (&s.uuid, s.updated_at)).collect();
                let emptied = SmSecret::empty_trash(actor, &revisions, &org, &conn).await.unwrap();
                assert_eq!(emptied, SmUpdate::Gone);
                assert_eq!(unchanged().await, before);

                assert_eq!(SmProject::find_by_org(&org, &conn).await.len(), 1);
                assert_eq!(SmProjectAccess::find(&project, &conn).await.entries.len(), 0);
                assert_eq!(SmServiceAccount::find_by_org(&org, &conn).await.len(), 1);
                assert_eq!(SmAccessToken::find_by_service_account(&account.uuid, &conn).await.len(), 1);
                assert!(!SmGrantedAccess::find(&account.uuid, &conn).await.unwrap().may_change_vault);
                assert_eq!(SmSecretInfo::find_trashed_by_org(&org, &conn).await.len(), 1);
            });
        }

        #[test]
        fn a_bulk_delete_takes_only_what_the_member_may_write() {
            test_db::run(async |db| {
                let conn = db.conn();
                let org = test_db::sm_organization(&conn).await.uuid;
                let other = test_db::sm_organization(&conn).await.uuid;
                let member = person(&org, MembershipType::User, &conn).await;
                let [write, read, hidden] =
                    [project(&org, &conn).await, project(&org, &conn).await, project(&org, &conn).await];
                let foreign = project(&other, &conn).await;
                give(&write, &[(of(&member), true)], &conn).await;
                give(&read, &[(of(&member), false)], &conn).await;
                let mut secrets = Vec::new();
                for project in [&write, &read, &write, &hidden, &foreign] {
                    secrets.push(secret(project, &conn).await);
                }
                let cipher = entry(Some(&org), None, &conn).await;
                let connect = SmSecretChange {
                    value: Some(encrypted("connected")),
                    link: SmLinkChange::Sync(SmLinkRequest {
                        cipher_uuid: cipher.uuid.clone(),
                        field: SmLinkField::Password,
                        field_name: None,
                        cipher_revision: cipher.updated_at,
                        kept_different: false,
                    }),
                    ..SmSecretChange::default()
                };
                let connected = secrets[2].update(SmActor::Unchecked, connect, SmEditor::default(), &conn).await;
                assert_eq!(connected.unwrap().0, SmUpdate::Done);

                let ids = secrets.iter().map(|s| s.uuid.clone()).collect();
                let deleted = delete_secrets(Json(ids), sm(&member, &conn).await, db.conn()).await.unwrap().0;
                assert_eq!(errors(&deleted), [false, true, true, true, true]);
                for (secret, stays) in secrets.iter().zip([false, true, true, true, true]) {
                    assert_eq!(SmSecret::find_by_uuid(&secret.uuid, &conn).await.is_some(), stays);
                }
            });
        }

        #[test]
        fn a_read_of_a_group_does_not_lower_an_own_write() {
            test_db::run(async |db| {
                let conn = db.conn();
                sm_test_flag::GROUPS_ENABLED.set(Some(true));
                let org = test_db::sm_organization(&conn).await.uuid;
                let other = test_db::sm_organization(&conn).await.uuid;
                let member = person(&org, MembershipType::User, &conn).await;
                let project = project(&org, &conn).await;
                let team = group(&org, &[&member], &conn).await;
                give(&project, &[(of(&member), true), (SmSubject::Group(team.uuid.clone()), false)], &conn).await;
                let level = async || principal(&member).access_to(&org, Some(&project.uuid), &conn).await;
                assert_eq!(level().await, SmAccess::FULL);

                // A group of another organization with this member in it, and an entry for this project
                let outsider = person(&org, MembershipType::User, &conn).await;
                let foreign = group(&other, &[&outsider], &conn).await;
                let (group_uuid, project_uuid) = (foreign.uuid.clone(), project.uuid.clone());
                conn.run(move |c| {
                    use crate::db::schema::sm_group_access_policies as p;
                    use diesel::{ExpressionMethods as _, RunQueryDsl as _};
                    diesel::insert_into(p::table)
                        .values((p::group_uuid.eq(group_uuid), p::project_uuid.eq(project_uuid), p::can_write.eq(true)))
                        .execute(c)
                        .unwrap();
                })
                .await;
                let access = principal(&outsider).access_to(&org, Some(&project.uuid), &conn).await;
                assert_eq!(access, SmAccess::NONE);
            });
        }

        #[test]
        fn the_entries_of_a_request_are_checked() {
            test_db::run(async |db| {
                let conn = db.conn();
                sm_test_flag::GROUPS_ENABLED.set(Some(true));
                let org = test_db::sm_organization(&conn).await.uuid;
                for body in [json!({"userGrantedPolicyRequests": []}), json!({"groupGrantedPolicyRequests": []})] {
                    assert!(serde_json::from_value::<ProjectPoliciesData>(body).is_err());
                }
                let check = |users: Vec<&str>, groups: Vec<&str>| {
                    let entries = |ids: Vec<&str>| -> Vec<Value> {
                        ids.iter().map(|id| json!({"grantedId": id, "read": true, "write": true})).collect()
                    };
                    let body = json!({"userGrantedPolicyRequests": entries(users),
                        "groupGrantedPolicyRequests": entries(groups)});
                    check_project_policies(serde_json::from_value(body).unwrap())
                };
                refused(check(vec![], vec!["g", "g"]), "Resources must be unique");
                let names: Vec<String> = (0..=MAX_IDS).map(|i| i.to_string()).collect();
                let names: Vec<&str> = names.iter().map(String::as_str).collect();
                let (users, groups) = names.split_at(300);
                refused(check(users.to_vec(), groups.to_vec()), "Only 500 entries are allowed at once");
                assert!(check(users.to_vec(), groups[1..].to_vec()).is_ok());

                // Also for those to whom an entry makes no difference, or not yet
                let mut entries = Vec::new();
                for (role, status) in [
                    (MembershipType::Owner, MembershipStatus::Confirmed as i32),
                    (MembershipType::Admin, MembershipStatus::Confirmed as i32),
                    (MembershipType::User, MembershipStatus::Invited as i32),
                    (MembershipType::User, MembershipStatus::Confirmed as i32 - 128),
                ] {
                    let mut member = person(&org, role, &conn).await;
                    member.status = status;
                    member.save(&conn).await.unwrap();
                    entries.push((of(&member), true));
                }
                let project = project(&org, &conn).await;
                give(&project, &entries, &conn).await;
                assert_eq!(SmProjectAccess::find(&project, &conn).await.entries.len(), 4);
            });
        }

        /// A row which points into another organization doesn't touch anybody there.
        #[test]
        fn deleting_a_project_leaves_people_of_other_organizations_alone() {
            test_db::run(async |db| {
                let conn = db.conn();
                let org = test_db::sm_organization(&conn).await.uuid;
                let other = test_db::sm_organization(&conn).await.uuid;
                let member = person(&org, MembershipType::User, &conn).await;
                let stranger = person(&other, MembershipType::User, &conn).await;
                let project = project(&org, &conn).await;
                give(&project, &[(of(&member), true)], &conn).await;
                let (member_uuid, project_uuid) = (stranger.uuid.clone(), project.uuid.clone());
                conn.run(move |c| {
                    use crate::db::schema::sm_user_access_policies as p;
                    use diesel::{ExpressionMethods as _, RunQueryDsl as _};
                    diesel::insert_into(p::table)
                        .values((
                            p::member_uuid.eq(member_uuid),
                            p::project_uuid.eq(project_uuid),
                            p::can_write.eq(true),
                        ))
                        .execute(c)
                        .unwrap();
                })
                .await;
                let deleted = SmProject::delete(SmActor::Unchecked, &[project], &conn).await.unwrap();
                assert_eq!(deleted.1, HashSet::from([member.user_uuid.clone()]));
            });
        }

        const CHANGED: &str = "The access was changed in the meantime. Get it again and repeat the change.";

        #[test]
        fn the_names_the_client_showed_are_checked() {
            test_db::run(async |db| {
                let conn = db.conn();
                sm_test_flag::GROUPS_ENABLED.set(Some(true));
                let org = test_db::sm_organization(&conn).await.uuid;
                let admin = person(&org, MembershipType::Admin, &conn).await;
                let member = person(&org, MembershipType::User, &conn).await;
                let mut invited = person(&org, MembershipType::User, &conn).await;
                invited.status = MembershipStatus::Invited as i32;
                invited.save(&conn).await.unwrap();
                let team = group(&org, &[], &conn).await;
                let project = project(&org, &conn).await;
                let email = async |m: &Membership| User::find_by_uuid(&m.user_uuid, &conn).await.unwrap().email;
                let (member_email, invited_email) = (email(&member).await, email(&invited).await);
                let rocket = rocket_with_notify();
                let nt = || rocket::State::get(&rocket).unwrap();
                let put = async |name: &Value, invited_name: &Value, group_name: &Value| {
                    let body = data(json!({
                        "userGrantedPolicyRequests": [
                            {"grantedId": member.uuid, "read": true, "write": true, "expectedName": name},
                            {"grantedId": invited.uuid, "read": true, "write": false, "expectedName": invited_name},
                        ],
                        "groupGrantedPolicyRequests": [
                            {"grantedId": team.uuid, "read": true, "write": false, "expectedName": group_name},
                        ],
                    }));
                    let headers = headers(&admin, &conn).await;
                    put_project_policies(project.uuid.clone(), body, headers, db.conn(), nt()).await
                };
                let good = (json!(member_email), json!(invited_email), json!("group"));
                let none = Value::Null;
                let other = json!("somebody@example.com");
                for (a, b, c) in [
                    (&other, &good.1, &good.2),
                    (&good.0, &other, &good.2),
                    (&good.0, &good.1, &json!("Group")),
                    (&good.0, &good.1, &json!("group ")),
                    (&good.0, &good.1, &json!("")),
                    // The email of the other one
                    (&good.1, &good.0, &good.2),
                ] {
                    refused(put(a, b, c).await, CHANGED);
                }
                assert_eq!(SmProjectAccess::find(&project, &conn).await, SmProjectAccess::default());

                let saved = put(&json!(member_email.to_uppercase()), &good.1, &good.2).await.unwrap().0;
                // Not stored and no part of the version
                let mut without = put(&none, &none, &none).await.unwrap().0;
                assert_eq!(without, saved);
                without["accessVersion"].take();
                assert!(!without.to_string().contains("expectedName"));
                // The email was sent in capitals, as it is stored nowhere else
                assert_eq!(cells_with(&member_email.to_uppercase(), &conn).await, 0);
                assert!(cells_with(&member_email, &conn).await > 0);

                // A rename which changes no access is noticed too
                let mut renamed = Group::find_by_uuid_and_org(&team.uuid, &org, &conn).await.unwrap();
                renamed.name = "renamed".into();
                renamed.save(&conn).await.unwrap();
                refused(put(&good.0, &good.1, &good.2).await, CHANGED);
                put(&good.0, &good.1, &json!("renamed")).await.unwrap();
            });
        }

        #[test]
        fn a_machine_whose_token_stopped_working_writes_nothing() {
            test_db::run(async |db| {
                support_the_secrets_manager();
                let conn = db.conn();
                let org = test_db::sm_organization(&conn).await.uuid;
                let project = project(&org, &conn).await;
                let account = SmServiceAccount::new(org.clone(), encrypted("machine"));
                let policy = SmAccessPolicy {
                    service_account_uuid: account.uuid.clone(),
                    project_uuid: project.uuid.clone(),
                    can_write: true,
                };
                assert!(account.insert(SmActor::Unchecked, &[policy], &conn).await.unwrap());
                let secret = secret(&project, &conn).await;
                let id = &secret.uuid;
                let rocket = rocket_with_notify();
                let nt = || rocket::State::get(&rocket).unwrap();

                for (way, sql) in [
                    ("revoked", "DELETE FROM sm_access_tokens"),
                    ("expired", "UPDATE sm_access_tokens SET expires_at = '2000-01-01 00:00:00'"),
                    ("other account", "UPDATE sm_access_tokens SET service_account_uuid = 'other'"),
                ] {
                    execute("PRAGMA foreign_keys = OFF", &conn).await;
                    // The request has passed the guard, then the token stops working
                    let machine = SmPrincipal::test_machine(&account.uuid, &org, &conn).await;
                    let as_machine = || SmHeaders {
                        principal: machine.clone(),
                        device_type: None,
                        ip: ClientIp {
                            ip: "127.0.0.1".parse().unwrap(),
                        },
                    };
                    execute(sql, &conn).await;
                    let before = stored(&secret, &conn).await;

                    let gone = |result: ApiResult<()>| {
                        let error = result.expect_err(way);
                        assert_eq!((error.get_code(), error.message()), (401, SM_TOKEN_GONE), "{way}");
                    };
                    let new = json!({"key": encrypted("k"), "value": encrypted("v"), "note": encrypted("n"),
                        "projectIds": [project.uuid]});
                    gone(post_secret(org.clone(), data(new), as_machine(), db.conn()).await.map(drop));
                    let change = data(json!({"value": encrypted("changed")}));
                    gone(put_secret(id.clone(), change, as_machine(), db.conn(), nt()).await.map(drop));
                    let version = data(json!({"versionId": version_of(&secret, &conn).await}));
                    let restored = restore_secret_version(id.clone(), version, as_machine(), db.conn(), nt()).await;
                    gone(restored.map(drop));
                    gone(delete_secrets(Json(vec![id.clone()]), as_machine(), db.conn()).await.map(drop));
                    gone(delete_secrets(Json(Vec::new()), as_machine(), db.conn()).await.map(drop));
                    assert!(stored(&secret, &conn).await == before, "{way}");
                }

                // The account is gone, its rows are not
                let machine = SmPrincipal::test_machine(&account.uuid, &org, &conn).await;
                execute("DELETE FROM sm_service_accounts", &conn).await;
                let new = SmSecret::new(org, Some(project.uuid), "k".into(), "v".into(), "n".into());
                let inserted = new.insert(SmActor::Of(&machine), None, &conn).await.unwrap();
                assert_eq!(inserted, SmUpdate::Unauthorized);
            });
        }

        #[test]
        fn restoring_nothing_needs_write_access_too() {
            test_db::run(async |db| {
                let conn = db.conn();
                let org = test_db::sm_organization(&conn).await.uuid;
                let admin = person(&org, MembershipType::Admin, &conn).await;
                let reader = person(&org, MembershipType::User, &conn).await;
                let writer = person(&org, MembershipType::User, &conn).await;
                let outsider = person(&org, MembershipType::User, &conn).await;
                let project = project(&org, &conn).await;
                give(&project, &[(of(&reader), false), (of(&writer), true)], &conn).await;
                let restore = async |member: &Membership| {
                    let headers = headers(member, &conn).await;
                    restore_secrets(org.clone(), Json(Vec::new()), headers, db.conn()).await
                };
                for member in [&reader, &outsider] {
                    assert_eq!(restore(member).await.expect_err("refused").get_code(), 404);
                }
                restore(&writer).await.unwrap();
                restore(&admin).await.unwrap();
            });
        }

        /// The own entry of a person counts only for the membership which connected it.
        #[test]
        fn a_connection_to_an_own_entry_ends_with_the_membership() {
            test_db::run(async |db| {
                let conn = db.conn();
                let org = test_db::sm_organization(&conn).await.uuid;
                let admin = person(&org, MembershipType::Admin, &conn).await;
                let project = project(&org, &conn).await;
                let mut cipher = entry(None, None, &conn).await;
                cipher.user_uuid = Some(admin.user_uuid.clone());
                cipher.save(&conn).await.unwrap();
                let post = async |member: &Membership| {
                    let body = json!({"key": encrypted("k"), "value": encrypted("v"), "note": encrypted("n"),
                        "projectIds": [project.uuid], "link": link_to(&cipher)});
                    post_secret(org.clone(), data(body), sm(member, &conn).await, db.conn()).await.unwrap().0
                };
                let created = post(&admin).await;
                let id: SmSecretId = serde_json::from_value(created["id"].clone()).unwrap();
                let link = async |member: &Membership| {
                    get_secret(id.clone(), sm(member, &conn).await, db.conn()).await.unwrap().0["link"].clone()
                };
                assert_eq!(link(&admin).await["cipherId"], json!(cipher.uuid));

                // The removal of the connection fails, the removal of the member doesn't
                execute(
                    "CREATE TRIGGER keep_links BEFORE DELETE ON sm_secret_links
                     BEGIN SELECT RAISE(ABORT, 'no'); END",
                    &conn,
                )
                .await;
                Membership::find_by_uuid(&admin.uuid, &conn).await.unwrap().delete(&conn).await.unwrap();
                execute("DROP TRIGGER keep_links", &conn).await;
                assert!(SmConnection::find_by_secret(&id, &conn).await.is_some());

                // The same user joins again
                let mut again = Membership::new(admin.user_uuid.clone(), org.clone(), None);
                again.atype = MembershipType::Owner as i32;
                again.status = MembershipStatus::Confirmed as i32;
                again.save(&conn).await.unwrap();
                assert_eq!(link(&again).await, Value::Null);
                let listed = get_secrets(org.clone(), sm(&again, &conn).await, db.conn()).await.unwrap().0;
                assert_eq!(
                    (&listed["secrets"][0]["link"], &listed["secrets"][0]["outdated"]),
                    (&Value::Null, &json!(false))
                );
                // Nor after a change of the secret, which keeps the connection stored
                let rocket = rocket_with_notify();
                let nt = rocket::State::get(&rocket).unwrap();
                let change = data(json!({"value": encrypted("changed")}));
                put_secret(id.clone(), change, sm(&again, &conn).await, db.conn(), nt).await.unwrap();
                assert_eq!(link(&again).await, Value::Null);

                // Connecting it again is a new connection
                let change = data(json!({"link": link_to(&cipher)}));
                put_secret(id.clone(), change, sm(&again, &conn).await, db.conn(), nt).await.unwrap();
                assert_eq!(link(&again).await["cipherId"], json!(cipher.uuid));
            });
        }

        /// Our removal is no part of the official one, so not even an error which ends the transaction stops it.
        #[test]
        fn removing_a_member_survives_an_error_which_ends_the_transaction() {
            test_db::run(async |db| {
                let conn = db.conn();
                let org = test_db::sm_organization(&conn).await.uuid;
                let admin = person(&org, MembershipType::Admin, &conn).await;
                let project = project(&org, &conn).await;
                let mut cipher = entry(None, None, &conn).await;
                cipher.user_uuid = Some(admin.user_uuid.clone());
                cipher.save(&conn).await.unwrap();
                let body = json!({"key": encrypted("k"), "value": encrypted("v"), "note": encrypted("n"),
                    "projectIds": [project.uuid], "link": link_to(&cipher)});
                post_secret(org.clone(), data(body), sm(&admin, &conn).await, db.conn()).await.unwrap();
                execute(
                    "CREATE TRIGGER keep_links BEFORE DELETE ON sm_secret_links
                     BEGIN SELECT RAISE(ROLLBACK, 'no'); END",
                    &conn,
                )
                .await;
                Membership::find_by_uuid(&admin.uuid, &conn).await.unwrap().delete(&conn).await.unwrap();
                assert!(Membership::find_by_uuid(&admin.uuid, &conn).await.is_none());
            });
        }

        #[test]
        fn the_password_manager_deletes_without_any_table_of_ours() {
            test_db::run(async |db| {
                let conn = db.conn();
                sm_test_flag::GROUPS_ENABLED.set(Some(true));
                let org = test_db::sm_organization(&conn).await;
                let member = person(&org.uuid, MembershipType::User, &conn).await;
                let stays = person(&org.uuid, MembershipType::User, &conn).await;
                let team = group(&org.uuid, &[&member], &conn).await;
                let cipher = entry(Some(&org.uuid), None, &conn).await;
                let other = entry(Some(&org.uuid), None, &conn).await;
                execute(
                    "PRAGMA foreign_keys = ON;
                    DROP TABLE sm_secret_versions; DROP TABLE sm_secret_links; DROP TABLE sm_access_tokens;
                    DROP TABLE sm_access_policies; DROP TABLE sm_user_access_policies;
                    DROP TABLE sm_group_access_policies; DROP TABLE sm_secrets; DROP TABLE sm_projects;
                    DROP TABLE sm_service_accounts; DROP TABLE sm_member_access;",
                    &conn,
                )
                .await;

                cipher.delete(&conn).await.unwrap();
                Cipher::purge_organization(&org.uuid, &conn).await.unwrap();
                assert!(Cipher::find_by_uuid(&other.uuid, &conn).await.is_none());
                team.delete(&org.uuid, &conn).await.unwrap();
                Membership::find_by_uuid(&member.uuid, &conn).await.unwrap().delete(&conn).await.unwrap();
                User::find_by_uuid(&stays.user_uuid, &conn).await.unwrap().delete(&conn).await.unwrap();
                let uuid = org.uuid.clone();
                org.delete(&conn).await.unwrap();
                assert!(Organization::find_by_uuid(&uuid, &conn).await.is_none());
            });
        }

        /// What the update type of each message which arrived is.
        fn received(messages: &mut tokio::sync::mpsc::Receiver<rocket_ws::Message>) -> Vec<i64> {
            std::iter::from_fn(|| messages.try_recv().ok())
                .map(|message| {
                    let data = message.into_data();
                    // The length comes first, its last byte is the one without the high bit
                    let start = data.iter().position(|byte| byte & 0x80 == 0).unwrap() + 1;
                    let value = rmpv::decode::read_value(&mut &data[start..]).unwrap();
                    let argument = value[4][0].as_map().unwrap();
                    argument.iter().find(|(key, _)| key.as_str() == Some("Type")).unwrap().1.as_i64().unwrap()
                })
                .collect()
        }

        #[test]
        fn a_change_of_access_tells_the_member_to_sync() {
            test_db::run(async |db| {
                let conn = db.conn();
                let org = test_db::sm_organization(&conn).await.uuid;
                let admin = person(&org, MembershipType::Admin, &conn).await;
                let member = person(&org, MembershipType::User, &conn).await;
                let bystander = person(&org, MembershipType::User, &conn).await;
                let project = project(&org, &conn).await;
                let rocket = rocket_with_notify();
                let nt = || -> Notify<'_> { rocket::State::get(&rocket).unwrap() };
                let mut to_member = nt().listen(&member.user_uuid);
                let mut to_bystander = nt().listen(&bystander.user_uuid);
                let put = async |write: Option<bool>| {
                    let entries: Vec<Value> =
                        write.iter().map(|w| json!({"grantedId": member.uuid, "read": true, "write": w})).collect();
                    let body = data(json!({"userGrantedPolicyRequests": entries, "groupGrantedPolicyRequests": []}));
                    let headers = headers(&admin, &conn).await;
                    put_project_policies(project.uuid.clone(), body, headers, db.conn(), nt()).await.unwrap();
                };
                let sync = vec![UpdateType::SyncVault as i64];
                for (write, expected) in [
                    (Some(false), sync.clone()),
                    (Some(false), vec![]),
                    (Some(true), sync.clone()),
                    (None, sync.clone()),
                    (Some(false), sync.clone()),
                ] {
                    put(write).await;
                    assert_eq!(received(&mut to_member), expected, "{write:?}");
                }
                let headers = headers(&admin, &conn).await;
                delete_projects(Json(vec![project.uuid.clone()]), headers, db.conn(), nt()).await.unwrap();
                assert_eq!(received(&mut to_member), sync);
                assert_eq!(received(&mut to_bystander), Vec::<i64>::new());
            });
        }

        /// Nothing of the password manager may depend on the Secrets Manager.
        #[test]
        fn the_password_manager_works_while_the_tables_are_broken() {
            test_db::run(async |db| {
                let conn = db.conn();
                sm_test_flag::GROUPS_ENABLED.set(Some(true));
                let org = test_db::sm_organization(&conn).await;
                let member = person(&org.uuid, MembershipType::User, &conn).await;
                let stays = person(&org.uuid, MembershipType::User, &conn).await;
                let project = project(&org.uuid, &conn).await;
                let team = group(&org.uuid, &[&member], &conn).await;
                give(&project, &[(of(&member), true), (SmSubject::Group(team.uuid.clone()), true)], &conn).await;
                let cipher = entry(Some(&org.uuid), None, &conn).await;
                assert!(member.can_access_secrets_manager(&conn).await);

                execute(
                    "PRAGMA foreign_keys = ON; DROP TABLE sm_user_access_policies; DROP TABLE sm_group_access_policies;
                    DROP TABLE sm_secret_links; DROP TABLE sm_member_access;",
                    &conn,
                )
                .await;
                // What a sync builds
                let user = User::find_by_uuid(&member.user_uuid, &conn).await.unwrap();
                let profile = user.to_json(&conn).await;
                assert_eq!(profile["organizations"][0]["accessSecretsManager"], false);
                assert!(!member.can_access_secrets_manager(&conn).await);
                let details = stays.to_json_details_for_admin(false, false, &conn).await;
                assert_eq!(details["accessSecretsManager"], false);
                assert_eq!(principal(&member).access_to(&org.uuid, Some(&project.uuid), &conn).await, SmAccess::NONE);

                // The official operations
                cipher.delete(&conn).await.unwrap();
                team.delete(&org.uuid, &conn).await.unwrap();
                Membership::find_by_uuid(&member.uuid, &conn).await.unwrap().delete(&conn).await.unwrap();
                assert!(Membership::find_by_uuid(&member.uuid, &conn).await.is_none());
                User::find_by_uuid(&stays.user_uuid, &conn).await.unwrap().delete(&conn).await.unwrap();
                let uuid = org.uuid.clone();
                org.delete(&conn).await.unwrap();
                assert!(Organization::find_by_uuid(&uuid, &conn).await.is_none());
            });
        }

        /// They only take the login of a person. The same token gets an answer where machine accounts are allowed, so the
        /// refusal is about the kind of login and not about anything else.
        #[test]
        fn a_machine_account_can_not_call_the_routes_for_entries() {
            let folder = std::env::temp_dir().join(format!("vaultwarden-test-{}", crate::util::get_uuid()));
            std::fs::create_dir(&folder).unwrap();
            let env = [("DATA_FOLDER", folder.to_str().unwrap())];
            test_db::run_with_env(&env, async |db| {
                use crate::auth::{SmLoginJwtClaims, encode_jwt, initialize_keys};

                initialize_keys().await.unwrap();
                support_the_secrets_manager();
                let conn = db.conn();
                let org = test_db::sm_organization(&conn).await.uuid;
                let project = project(&org, &conn).await;
                let account = SmServiceAccount::new(org.clone(), encrypted("name"));
                let policy = SmAccessPolicy {
                    service_account_uuid: account.uuid.clone(),
                    project_uuid: project.uuid.clone(),
                    can_write: true,
                };
                assert!(account.insert(SmActor::Unchecked, &[policy], &conn).await.unwrap());
                let (token, _) = SmAccessToken::new(account.uuid.clone(), "n".into(), "p".into(), "k".into(), None);
                assert!(token.insert(SmActor::Unchecked, &conn).await.unwrap());
                let jwt = encode_jwt(&SmLoginJwtClaims::new(&token, org));
                drop(conn);

                let routes = routes![get_project_secrets, get_project_policies, put_project_policies];
                let rocket = rocket_with_notify().manage(db.db_pool()).mount("/", routes);
                let client = rocket::local::asynchronous::Client::untracked(rocket).await.unwrap();
                let bearer = rocket::http::Header::new("Authorization", format!("Bearer {jwt}"));
                let body = r#"{"userGrantedPolicyRequests":[],"groupGrantedPolicyRequests":[]}"#;
                let (secrets, policies) = (
                    format!("/projects/{}/secrets", project.uuid),
                    format!("/projects/{}/granted-policies", project.uuid),
                );
                for (request, status) in [
                    (client.get(secrets), 200),
                    (client.get(policies.clone()), 401),
                    (client.put(policies).body(body), 401),
                ] {
                    let response = request.header(bearer.clone()).remote("127.0.0.1:1".parse().unwrap());
                    assert_eq!(response.dispatch().await.status().code, status);
                }
            });
            std::fs::remove_dir_all(folder).unwrap();
        }

        #[derive(diesel::QueryableByName)]
        struct Count {
            #[diesel(sql_type = diesel::sql_types::BigInt)]
            n: i64,
        }

        #[derive(diesel::QueryableByName)]
        struct Column {
            #[diesel(sql_type = diesel::sql_types::Text)]
            table_name: String,
            #[diesel(sql_type = diesel::sql_types::Text)]
            column_name: String,
        }

        async fn count(sql: String, conn: &DbConn) -> i64 {
            conn.run(move |c| diesel::sql_query(sql).get_result::<Count>(c).unwrap().n).await
        }

        async fn execute_owned(sql: String, conn: &DbConn) {
            conn.run(move |c| c.batch_execute(&sql)).await.unwrap();
        }

        /// In how many cells of the whole database the text is, as it is written.
        async fn cells_with(text: &str, conn: &DbConn) -> i64 {
            let columns = conn
                .run(|c| {
                    diesel::sql_query(
                        "SELECT m.name AS table_name, p.name AS column_name
                         FROM sqlite_master m, pragma_table_info(m.name) p WHERE m.type = 'table'",
                    )
                    .load::<Column>(c)
                    .unwrap()
                })
                .await;
            assert!(columns.iter().any(|c| c.table_name == "sm_user_access_policies"));
            let mut found = 0;
            for Column {
                table_name,
                column_name,
            } in columns
            {
                let sql = format!(
                    "SELECT COUNT(*) AS n FROM \"{table_name}\" WHERE instr(CAST(\"{column_name}\" AS TEXT), '{text}') > 0"
                );
                found += count(sql, conn).await;
            }
            found
        }

        /// Runs `request` while somebody else is in the middle of writing `sql`. What the request reads before its own
        /// write is from before that, and its write has to wait until `sql` is committed.
        fn while_writing<T: Send + 'static>(
            db: &test_db::TestDb,
            sql: &str,
            request: impl Future<Output = T> + Send + 'static,
        ) -> T {
            let mut other = db.raw();
            other.batch_execute("PRAGMA foreign_keys = OFF; BEGIN IMMEDIATE").unwrap();
            other.batch_execute(sql).unwrap();
            let runtime = tokio::runtime::Handle::current();
            let running = std::thread::spawn(move || runtime.block_on(request));
            std::thread::sleep(std::time::Duration::from_millis(500));
            assert!(!running.is_finished(), "The request didn't wait for the write");
            other.batch_execute("COMMIT").unwrap();
            running.join().unwrap()
        }

        fn connecting(secret: &SmSecret, cipher: &Cipher) -> String {
            format!(
                "INSERT INTO sm_secret_links (secret_uuid, cipher_uuid, field, kept_different, known_updated_at)
                 VALUES ('{}', '{}', 'password', 0, '2027-01-01 00:00:00')",
                secret.uuid, cipher.uuid
            )
        }

        #[test]
        fn a_secret_connected_while_a_request_runs_is_read_only_for_a_member() {
            test_db::run(async |_| {
                let db = test_db::TestDb::on_disk();
                let conn = db.conn();
                let org = test_db::sm_organization(&conn).await.uuid;
                let member = person(&org, MembershipType::User, &conn).await;
                let project = project(&org, &conn).await;
                give(&project, &[(of(&member), true)], &conn).await;
                let cipher = entry(Some(&org), None, &conn).await;
                let rocket: &'static _ = Box::leak(Box::new(rocket_with_notify()));
                let nt = || -> Notify<'static> { rocket::State::get(rocket).unwrap() };

                let changed = secret(&project, &conn).await;
                let change = data(json!({"value": encrypted("changed")}));
                let request = put_secret(changed.uuid.clone(), change, sm(&member, &conn).await, db.conn(), nt());
                refused(while_writing(&db, &connecting(&changed, &cipher), request), NOT_FOUND);
                assert!(SmSecret::find_by_uuid(&changed.uuid, &conn).await.unwrap() == changed);

                let restored = secret(&project, &conn).await;
                let version = data(json!({"versionId": version_of(&restored, &conn).await}));
                let headers_ = sm(&member, &conn).await;
                let request = restore_secret_version(restored.uuid.clone(), version, headers_, db.conn(), nt());
                refused(while_writing(&db, &connecting(&restored, &cipher), request), NOT_FOUND);
                assert!(SmSecret::find_by_uuid(&restored.uuid, &conn).await.unwrap() == restored);

                let [trashed, free] = [secret(&project, &conn).await, secret(&project, &conn).await];
                let which = Json(vec![trashed.uuid.clone(), free.uuid.clone()]);
                let request = delete_secrets(which, sm(&member, &conn).await, db.conn());
                let answer = while_writing(&db, &connecting(&trashed, &cipher), request).unwrap().0;
                assert_eq!(errors(&answer), [true, false]);
                assert!(SmSecret::find_by_uuid(&trashed.uuid, &conn).await.is_some());

                // Together with one which could be restored
                let other = secret(&project, &conn).await;
                let both = [other.clone(), free.clone()];
                SmSecret::trash(SmActor::Unchecked, &both[..1], &conn).await.unwrap();
                let which = Json(vec![free.uuid.clone(), other.uuid.clone()]);
                let request = restore_secrets(org.clone(), which, headers(&member, &conn).await, db.conn());
                refused(while_writing(&db, &connecting(&other, &cipher), request), NOT_FOUND);
                assert_eq!(SmSecretInfo::find_trashed_by_org(&org, &conn).await.len(), 2);
            });
        }

        #[test]
        fn a_version_which_is_gone_by_the_time_of_the_write_is_not_restored() {
            test_db::run(async |_| {
                let db = test_db::TestDb::on_disk();
                let conn = db.conn();
                let org = test_db::sm_organization(&conn).await.uuid;
                let admin = person(&org, MembershipType::Admin, &conn).await;
                let project = project(&org, &conn).await;
                let secret = secret(&project, &conn).await;
                let id = version_of(&secret, &conn).await;
                let rocket: &'static _ = Box::leak(Box::new(rocket_with_notify()));
                let nt: Notify<'static> = rocket::State::get(rocket).unwrap();

                let version = data(json!({"versionId": id}));
                let headers_ = sm(&admin, &conn).await;
                let request = restore_secret_version(secret.uuid.clone(), version, headers_, db.conn(), nt);
                let gone = format!("DELETE FROM sm_secret_versions WHERE uuid = '{id}'");
                refused(while_writing(&db, &gone, request), NOT_FOUND);
                assert!(SmSecret::find_by_uuid(&secret.uuid, &conn).await.unwrap() == secret);
                assert!(SmSecretVersion::find_by_secret(&secret.uuid, &conn).await.is_empty());
            });
        }

        #[test]
        fn the_answer_of_a_write_needs_nothing_after_it() {
            test_db::run_with_env(&[("ORG_EVENTS_ENABLED", "true")], async |db| {
                let conn = db.conn();
                let org = test_db::sm_organization(&conn).await.uuid;
                let admin = person(&org, MembershipType::Admin, &conn).await;
                let project = project(&org, &conn).await;
                let secret = secret(&project, &conn).await;
                let rocket = rocket_with_notify();
                let nt = || rocket::State::get(&rocket).unwrap();
                // The event is saved after the change, from then on the project of the secret can't be read
                execute(
                    "CREATE TRIGGER spoil AFTER INSERT ON event
                     BEGIN UPDATE sm_projects SET created_at = 'spoiled'; END",
                    &conn,
                )
                .await;
                let repair = async || {
                    let spoiled = "SELECT COUNT(*) AS n FROM sm_projects WHERE created_at = 'spoiled'";
                    assert_eq!(count(spoiled.to_owned(), &conn).await, 1);
                    execute("UPDATE sm_projects SET created_at = '2027-01-01 00:00:00'", &conn).await;
                };

                let new = json!({"key": encrypted("k"), "value": encrypted("v"), "note": encrypted("n"),
                    "projectIds": [project.uuid]});
                let created = post_secret(org.clone(), data(new), sm(&admin, &conn).await, db.conn()).await;
                assert_eq!(created.unwrap().0["projects"][0]["id"], json!(project.uuid));
                repair().await;

                let change = data(json!({"value": encrypted("changed")}));
                let headers_ = sm(&admin, &conn).await;
                let changed = put_secret(secret.uuid.clone(), change, headers_, db.conn(), nt()).await;
                assert_eq!(changed.unwrap().0["projects"][0]["id"], json!(project.uuid));
                repair().await;

                let version = data(json!({"versionId": version_of(&secret, &conn).await}));
                let headers_ = sm(&admin, &conn).await;
                let restored = restore_secret_version(secret.uuid.clone(), version, headers_, db.conn(), nt()).await;
                assert_eq!(restored.unwrap().0["projects"][0]["id"], json!(project.uuid));
                repair().await;
            });
        }

        #[test]
        fn a_revision_date_which_cant_be_moved_fails_no_change_of_access() {
            test_db::run(async |db| {
                let conn = db.conn();
                let org = test_db::sm_organization(&conn).await.uuid;
                let admin = person(&org, MembershipType::Admin, &conn).await;
                let member = person(&org, MembershipType::User, &conn).await;
                let project = project(&org, &conn).await;
                let rocket = rocket_with_notify();
                let nt = || -> Notify<'_> { rocket::State::get(&rocket).unwrap() };
                let mut to_member = nt().listen(&member.user_uuid);
                execute("CREATE TRIGGER stuck BEFORE UPDATE ON users BEGIN SELECT RAISE(ABORT, 'no'); END", &conn)
                    .await;

                let entries = json!([{"grantedId": member.uuid, "read": true, "write": true}]);
                let body = data(json!({"userGrantedPolicyRequests": entries, "groupGrantedPolicyRequests": []}));
                let headers_ = headers(&admin, &conn).await;
                put_project_policies(project.uuid.clone(), body, headers_, db.conn(), nt()).await.unwrap();
                assert_eq!(SmProjectAccess::find(&project, &conn).await.entries.len(), 1);
                assert_eq!(received(&mut to_member), [UpdateType::SyncVault as i64]);

                let which = Json(vec![project.uuid.clone()]);
                delete_projects(which, headers(&admin, &conn).await, db.conn(), nt()).await.unwrap();
                assert_eq!(received(&mut to_member), [UpdateType::SyncVault as i64]);
            });
        }

        /// What is left of the rows of ours which refer to something of the password manager which is gone.
        async fn assert_no_leftovers(conn: &DbConn) {
            for sql in [
                "SELECT COUNT(*) AS n FROM pragma_foreign_key_check WHERE \"table\" LIKE 'sm\\_%' ESCAPE '\\'",
                "SELECT COUNT(*) AS n FROM sm_user_access_policies
                 WHERE member_uuid NOT IN (SELECT uuid FROM users_organizations)",
                "SELECT COUNT(*) AS n FROM sm_group_access_policies WHERE group_uuid NOT IN (SELECT uuid FROM groups)",
                "SELECT COUNT(*) AS n FROM sm_secret_links WHERE cipher_uuid NOT IN (SELECT uuid FROM ciphers)
                 OR owner_member_uuid NOT IN (SELECT uuid FROM users_organizations)",
                "SELECT COUNT(*) AS n FROM sm_projects WHERE org_uuid NOT IN (SELECT uuid FROM organizations)",
                "SELECT COUNT(*) AS n FROM sm_service_accounts WHERE org_uuid NOT IN (SELECT uuid FROM organizations)",
            ] {
                assert_eq!(count(sql.to_owned(), conn).await, 0, "{sql}");
            }
        }

        #[test]
        fn the_official_deletes_leave_no_row_of_ours() {
            test_db::run(async |db| {
                let conn = db.conn();
                sm_test_flag::GROUPS_ENABLED.set(Some(true));
                execute("PRAGMA foreign_keys = ON", &conn).await;
                assert_eq!(count("SELECT foreign_keys AS n FROM pragma_foreign_keys".to_owned(), &conn).await, 1);
                let org = test_db::sm_organization(&conn).await;
                let admin = person(&org.uuid, MembershipType::Admin, &conn).await;
                let leaving = person(&org.uuid, MembershipType::Admin, &conn).await;
                let gone = person(&org.uuid, MembershipType::User, &conn).await;
                let project = project(&org.uuid, &conn).await;
                let team = group(&org.uuid, &[&leaving, &gone], &conn).await;
                let entries = [(of(&leaving), true), (of(&gone), true), (SmSubject::Group(team.uuid.clone()), true)];
                give(&project, &entries, &conn).await;
                let shared = entry(Some(&org.uuid), None, &conn).await;
                let mut personal = entry(None, None, &conn).await;
                personal.user_uuid = Some(leaving.user_uuid.clone());
                personal.save(&conn).await.unwrap();
                for (cipher, member) in [(&shared, &admin), (&personal, &leaving)] {
                    let body = json!({"key": encrypted("k"), "value": encrypted("v"), "note": encrypted("n"),
                        "projectIds": [project.uuid], "link": link_to(cipher)});
                    post_secret(org.uuid.clone(), data(body), sm(member, &conn).await, db.conn()).await.unwrap();
                }
                secret(&project, &conn).await;
                let account = SmServiceAccount::new(org.uuid.clone(), encrypted("machine"));
                let policy = SmAccessPolicy {
                    service_account_uuid: account.uuid.clone(),
                    project_uuid: project.uuid.clone(),
                    can_write: true,
                };
                assert!(account.insert(SmActor::Unchecked, &[policy], &conn).await.unwrap());
                let (token, _) = SmAccessToken::new(account.uuid.clone(), "n".into(), "p".into(), "k".into(), None);
                assert!(token.insert(SmActor::Unchecked, &conn).await.unwrap());
                let links = "SELECT COUNT(*) AS n FROM sm_secret_links".to_owned();
                assert_eq!(count(links.clone(), &conn).await, 2);

                shared.delete(&conn).await.unwrap();
                assert_eq!(count(links.clone(), &conn).await, 1);
                assert_no_leftovers(&conn).await;
                team.delete(&org.uuid, &conn).await.unwrap();
                assert_no_leftovers(&conn).await;
                Membership::find_by_uuid(&leaving.uuid, &conn).await.unwrap().delete(&conn).await.unwrap();
                assert_eq!(count(links, &conn).await, 0);
                assert_no_leftovers(&conn).await;
                User::find_by_uuid(&gone.user_uuid, &conn).await.unwrap().delete(&conn).await.unwrap();
                assert!(Membership::find_by_uuid(&gone.uuid, &conn).await.is_none());
                assert_no_leftovers(&conn).await;
                let uuid = org.uuid.clone();
                org.delete(&conn).await.unwrap();
                assert!(Organization::find_by_uuid(&uuid, &conn).await.is_none());
                assert_no_leftovers(&conn).await;
                for table in [
                    "sm_access_policies",
                    "sm_access_tokens",
                    "sm_group_access_policies",
                    "sm_projects",
                    "sm_secret_links",
                    "sm_secret_versions",
                    "sm_secrets",
                    "sm_service_accounts",
                    "sm_user_access_policies",
                ] {
                    assert_eq!(count(format!("SELECT COUNT(*) AS n FROM {table}"), &conn).await, 0, "{table}");
                }
            });
        }

        #[test]
        fn a_purge_is_complete_when_our_cleanup_fails_for_one_entry() {
            test_db::run(async |db| {
                let conn = db.conn();
                let org = test_db::sm_organization(&conn).await.uuid;
                let admin = person(&org, MembershipType::Admin, &conn).await;
                let project = project(&org, &conn).await;
                let mut ciphers = Vec::new();
                for _ in 0..3 {
                    let cipher = entry(Some(&org), None, &conn).await;
                    let body = json!({"key": encrypted("k"), "value": encrypted("v"), "note": encrypted("n"),
                        "projectIds": [project.uuid], "link": link_to(&cipher)});
                    post_secret(org.clone(), data(body), sm(&admin, &conn).await, db.conn()).await.unwrap();
                    ciphers.push(cipher);
                }
                // Without the foreign keys our own statement is the only one which touches the connection
                let fail = format!(
                    "PRAGMA foreign_keys = OFF;
                     CREATE TRIGGER keep_one BEFORE DELETE ON sm_secret_links WHEN OLD.cipher_uuid = '{}'
                     BEGIN SELECT RAISE(ROLLBACK, 'no'); END",
                    ciphers[1].uuid
                );
                execute_owned(fail, &conn).await;

                Cipher::purge_organization(&org, &conn).await.unwrap();
                for cipher in &ciphers {
                    assert!(Cipher::find_by_uuid(&cipher.uuid, &conn).await.is_none());
                }
                let left =
                    format!("SELECT COUNT(*) AS n FROM sm_secret_links WHERE cipher_uuid = '{}'", ciphers[1].uuid);
                assert_eq!(count(left, &conn).await, 1);
                assert_eq!(count("SELECT COUNT(*) AS n FROM sm_secret_links".to_owned(), &conn).await, 1);
            });
        }

        #[test]
        fn removing_a_member_with_entries_and_a_database_which_fails() {
            test_db::run(async |db| {
                let conn = db.conn();
                let org = test_db::sm_organization(&conn).await.uuid;
                let project = project(&org, &conn).await;
                let stuck = person(&org, MembershipType::User, &conn).await;
                let removed = person(&org, MembershipType::User, &conn).await;
                give(&project, &[(of(&stuck), true), (of(&removed), true)], &conn).await;
                execute(
                    "CREATE TRIGGER keep_entries BEFORE DELETE ON sm_user_access_policies
                     BEGIN SELECT RAISE(ABORT, 'no'); END",
                    &conn,
                )
                .await;
                // No foreign key makes our rows a part of the official delete, so only our own removal fails
                execute("PRAGMA foreign_keys = ON", &conn).await;
                for member in [&stuck, &removed] {
                    Membership::find_by_uuid(&member.uuid, &conn).await.unwrap().delete(&conn).await.unwrap();
                    assert!(Membership::find_by_uuid(&member.uuid, &conn).await.is_none());
                }
                // What is left counts for nobody
                assert_eq!(SmProjectAccess::find(&project, &conn).await.entries.len(), 0);
            });
        }

        #[test]
        fn an_invited_member_is_expected_with_the_email_of_the_member_list() {
            test_db::run(async |db| {
                let conn = db.conn();
                let org = test_db::sm_organization(&conn).await.uuid;
                let admin = person(&org, MembershipType::Admin, &conn).await;
                let mut invited = person(&org, MembershipType::User, &conn).await;
                invited.status = MembershipStatus::Invited as i32;
                invited.save(&conn).await.unwrap();
                let project = project(&org, &conn).await;
                let mut user = User::find_by_uuid(&invited.user_uuid, &conn).await.unwrap();
                let invited_as = user.email.clone();
                user.email = "changed@example.org".into();
                user.save(&conn).await.unwrap();
                let listed = invited.to_json_details_for_admin(false, false, &conn).await["email"].clone();
                assert_eq!(listed, "changed@example.org");

                let rocket = rocket_with_notify();
                let put = async |name: &Value| {
                    let entries = json!([{"grantedId": invited.uuid, "read": true, "write": false,
                        "expectedName": name}]);
                    let body = data(json!({"userGrantedPolicyRequests": entries, "groupGrantedPolicyRequests": []}));
                    let headers_ = headers(&admin, &conn).await;
                    let nt = rocket::State::get(&rocket).unwrap();
                    put_project_policies(project.uuid.clone(), body, headers_, db.conn(), nt).await
                };
                refused(put(&json!(invited_as)).await, CHANGED);
                put(&listed).await.unwrap();
            });
        }

        #[test]
        fn what_is_taken_away_is_named_too() {
            test_db::run(async |db| {
                let conn = db.conn();
                sm_test_flag::GROUPS_ENABLED.set(Some(true));
                let org = test_db::sm_organization(&conn).await.uuid;
                let admin = person(&org, MembershipType::Admin, &conn).await;
                let member = person(&org, MembershipType::User, &conn).await;
                let gone = person(&org, MembershipType::User, &conn).await;
                let project = project(&org, &conn).await;
                let mut team = group(&org, &[], &conn).await;
                let deleted = group(&org, &[], &conn).await;
                let team_id = team.uuid.clone();
                let email =
                    async |member: &Membership| User::find_by_uuid(&member.user_uuid, &conn).await.unwrap().email;
                let (member_email, gone_email) = (email(&member).await, email(&gone).await);
                give(&project, &[(of(&member), true), (SmSubject::Group(team_id.clone()), true)], &conn).await;
                let rocket = rocket_with_notify();
                let send = async |body: Value| {
                    let headers_ = headers(&admin, &conn).await;
                    let nt = rocket::State::get(&rocket).unwrap();
                    put_project_policies(project.uuid.clone(), data(body), headers_, db.conn(), nt).await
                };
                let keep_member = json!({"grantedId": member.uuid, "read": true, "write": true});
                let keep_team = json!({"grantedId": team_id, "read": true, "write": true});
                let put = async |users: Value, groups: Value, removed_users: Value, removed_groups: Value| {
                    send(json!({"userGrantedPolicyRequests": users, "groupGrantedPolicyRequests": groups,
                        "userRemovedPolicyRequests": removed_users, "groupRemovedPolicyRequests": removed_groups}))
                    .await
                };
                let named = |id: &str, name: &str| json!({"grantedId": id, "expectedName": name});
                let stored = async || SmProjectAccess::find(&project, &conn).await;
                let before = stored().await;

                // Renamed, and another group has the old name now
                team.name = "renamed".into();
                team.save(&conn).await.unwrap();
                group(&org, &[], &conn).await;
                let removal = json!([named(&team_id, "group")]);
                refused(put(json!([keep_member]), json!([]), json!([]), removal).await, CHANGED);
                assert_eq!(stored().await, before);

                // Deleted meanwhile
                let (gone_id, deleted_id) = (gone.uuid.clone(), deleted.uuid.clone());
                Membership::find_by_uuid(&gone.uuid, &conn).await.unwrap().delete(&conn).await.unwrap();
                deleted.delete(&org, &conn).await.unwrap();
                for (users, groups) in [
                    (json!([named(&gone_id, &gone_email)]), json!([])),
                    (json!([]), json!([named(&deleted_id, "group")])),
                ] {
                    refused(put(json!([keep_member]), json!([keep_team]), users, groups).await, CHANGED);
                }
                assert_eq!(stored().await, before);

                // Neither stored nor part of the version, and an entry which isn't there is no error
                let removal = json!([named(&team_id, "renamed")]);
                let saved = put(json!([keep_member]), json!([]), json!([]), removal.clone()).await.unwrap().0;
                assert_eq!(stored().await.entries, HashMap::from([(of(&member), true)]));
                let again = put(json!([keep_member]), json!([]), json!([]), removal).await.unwrap().0;
                let without = json!({"userGrantedPolicyRequests": [keep_member], "groupGrantedPolicyRequests": []});
                assert_eq!((&again, &send(without).await.unwrap().0), (&saved, &saved));
                // Emails without regard to case
                let removal = json!([named(&member.uuid, &member_email.to_uppercase())]);
                put(json!([]), json!([]), removal, json!([])).await.unwrap();
                assert_eq!(stored().await, SmProjectAccess::default());

                let one = named(&member.uuid, &member_email);
                for (users, groups, removed_users, removed_groups, message) in [
                    (
                        json!([keep_member]),
                        json!([]),
                        json!([one]),
                        json!([]),
                        "An entry can't be granted and removed at once",
                    ),
                    (
                        json!([]),
                        json!([keep_team]),
                        json!([]),
                        json!([named(&team_id, "renamed")]),
                        "An entry can't be granted and removed at once",
                    ),
                    (json!([]), json!([]), json!([one, one]), json!([]), "Resources must be unique"),
                ] {
                    refused(put(users, groups, removed_users, removed_groups).await, message);
                }
                let many =
                    |from: usize, to: usize| -> Vec<Value> { (from..to).map(|i| named(&i.to_string(), "n")).collect() };
                let granted: Vec<Value> =
                    (0..250).map(|i| json!({"grantedId": i.to_string(), "read": true, "write": true})).collect();
                let error = put(json!(granted), json!([]), json!(many(250, 400)), json!(many(0, 101))).await;
                assert_eq!(error.unwrap_err().get_code(), 400);
                sm_test_flag::GROUPS_ENABLED.set(Some(false));
                let removal = json!([named(&team_id, "renamed")]);
                refused(put(json!([]), json!([]), json!([]), removal).await, "Groups are not enabled");
                put(json!([]), json!([]), json!([]), json!([])).await.unwrap();
                assert_eq!(stored().await, SmProjectAccess::default());
            });
        }

        #[test]
        fn a_secret_listed_with_two_revisions_empties_nothing() {
            test_db::run(async |db| {
                let conn = db.conn();
                let org = test_db::sm_organization(&conn).await.uuid;
                let admin = person(&org, MembershipType::Admin, &conn).await;
                let project = project(&org, &conn).await;
                let secret = secret(&project, &conn).await;
                SmSecret::trash(SmActor::Unchecked, std::slice::from_ref(&secret), &conn).await.unwrap();
                let revision = SmSecretInfo::find_trashed_by_org(&org, &conn).await[0].updated_at;
                let listed = |date: &str| json!({"id": secret.uuid, "revisionDate": date});
                let (current, old) = (listed(&format_date(&revision)), listed("2000-01-01T00:00:00.000000Z"));
                let empty = async |secrets: Value| {
                    empty_trash(org.clone(), data(secrets), headers(&admin, &conn).await, db.conn()).await
                };
                for secrets in [json!([old, current]), json!([current, old])] {
                    refused(empty(secrets).await, "A secret is listed twice with different revisions");
                    assert_eq!(SmSecretInfo::find_trashed_by_org(&org, &conn).await.len(), 1);
                }
                // Twice the same says the same
                empty(json!([current, current])).await.unwrap();
                assert!(SmSecretInfo::find_trashed_by_org(&org, &conn).await.is_empty());
            });
        }

        /// A member can't tell what doesn't exist from what they may not see or change, and who changed a value of a
        /// secret they see is not for them.
        #[test]
        fn every_404_says_the_same_and_versions_name_no_editor_to_members() {
            test_db::run(async |db| {
                let conn = db.conn();
                let rocket = rocket_with_notify();
                let nt = rocket::State::get(&rocket).unwrap();
                let org = test_db::sm_organization(&conn).await.uuid;
                let member = person(&org, MembershipType::User, &conn).await;
                let admin = person(&org, MembershipType::Admin, &conn).await;
                let (read, hidden) = (project(&org, &conn).await, project(&org, &conn).await);
                give(&read, &[(of(&member), false)], &conn).await;
                let mut seen = secret(&read, &conn).await;
                let unseen = secret(&hidden, &conn).await;
                let change = SmSecretChange {
                    value: Some(encrypted("newest")),
                    ..SmSecretChange::default()
                };
                let editor = SmEditor {
                    service_account_uuid: Some("account".to_owned().into()),
                    member_uuid: Some(admin.uuid.clone()),
                };
                let updated = seen.update(SmActor::Unchecked, change, editor, &conn).await.unwrap();
                assert_eq!(updated.0, SmUpdate::Done);

                let missing_project = SmProjectId::from(crate::util::get_uuid());
                let missing_secret = SmSecretId::from(crate::util::get_uuid());
                let said = |result: JsonResult| {
                    result.map_or_else(|e| (e.get_code(), e.to_string()), |_| (200, String::new()))
                };
                let value = || body(json!({"value": encrypted("x")}));
                let mut answers = Vec::new();
                for project_id in [&missing_project, &hidden.uuid] {
                    let of_project = get_project_secrets(project_id.clone(), sm(&member, &conn).await, db.conn()).await;
                    answers.push(said(of_project));
                }
                for secret_id in [&missing_secret, &unseen.uuid] {
                    let one = get_secret(secret_id.clone(), sm(&member, &conn).await, db.conn()).await;
                    answers.push(said(one));
                    let of_versions = get_secret_versions(secret_id.clone(), sm(&member, &conn).await, db.conn()).await;
                    answers.push(said(of_versions));
                }
                // Also what they may read, but not change
                for secret_id in [&missing_secret, &unseen.uuid, &seen.uuid] {
                    let put = put_secret(secret_id.clone(), value(), sm(&member, &conn).await, db.conn(), nt).await;
                    answers.push(said(put));
                }
                assert_eq!(answers[0].0, 404);
                assert!(answers[0].1.contains("\"message\":\"Resource not found.\""), "{}", answers[0].1);
                for answer in &answers {
                    assert_eq!(answer, &answers[0]);
                }

                for (who, is_admin) in [(&member, false), (&admin, true)] {
                    let versions = get_secret_versions(seen.uuid.clone(), sm(who, &conn).await, db.conn()).await;
                    let version = versions.unwrap().0["data"][0].clone();
                    for name in ["editorServiceAccountId", "editorOrganizationUserId"] {
                        assert_eq!(version[name].is_null(), !is_admin, "{name} {is_admin}");
                    }
                }
            });
        }

        #[test]
        fn a_list_and_a_move_load_the_levels_of_the_person_once() {
            test_db::run(async |db| {
                let conn = db.conn();
                let org = test_db::sm_organization(&conn).await.uuid;
                let member = person(&org, MembershipType::User, &conn).await;
                let mut projects = Vec::new();
                let mut secrets = Vec::new();
                for _ in 0..3 {
                    let project = project(&org, &conn).await;
                    give(&project, &[(of(&member), true)], &conn).await;
                    secrets.push(secret(&project, &conn).await);
                    projects.push(project);
                }
                let loaded = || sm_test_flag::LEVELS_LOADED.replace(0);
                let reader = principal(&member);
                loaded();
                let listing = SmListing::load(&reader, &org, SmListed::All, &conn).await.unwrap();
                assert_eq!((listing.secrets.len(), loaded()), (3, 1));
                let read = SmSecretRead::load(&reader, &secrets[0].uuid, true, |_| None, &conn).await.unwrap();
                assert_eq!((read.is_some(), loaded()), (true, 1));
                let change = SmSecretChange {
                    project: SmProjectChange::MoveTo(Some(projects[1].uuid.clone())),
                    ..SmSecretChange::default()
                };
                let editor = SmEditor::default();
                let moved = secrets[0].update_with_view(&reader, change, editor, &conn).await.unwrap();
                assert_eq!((moved.is_ok(), loaded()), (true, 1));
            });
        }

        #[test]
        fn a_bulk_write_loads_the_levels_of_the_person_once() {
            test_db::run(async |db| {
                let conn = db.conn();
                let org = test_db::sm_organization(&conn).await.uuid;
                let member = person(&org, MembershipType::User, &conn).await;
                let project = project(&org, &conn).await;
                give(&project, &[(of(&member), true)], &conn).await;
                let mut secrets = Vec::new();
                for _ in 0..5 {
                    secrets.push(secret(&project, &conn).await);
                }
                let writer = principal(&member);
                let actor = SmActor::Of(&writer);
                let loaded = || sm_test_flag::LEVELS_LOADED.replace(0);
                loaded();
                assert_eq!(SmSecret::trash(actor, &secrets, &conn).await.unwrap().len(), 5);
                assert_eq!(loaded(), 1);
                let ids = secrets.iter().map(|s| &s.uuid).collect();
                assert!(SmSecret::restore(actor, &ids, &org, &conn).await.unwrap());
                assert_eq!(loaded(), 1);
            });
        }

        // Addition 18i: what Bitwarden's `bws` needs

        async fn machine_on(project: &SmProject, can_write: bool, conn: &DbConn) -> SmHeaders {
            support_the_secrets_manager();
            let mut account = SmServiceAccount::new(project.org_uuid.clone(), encrypted("machine"));
            // Then it gets the most about a vault entry
            account.may_change_vault = can_write;
            let policy = SmAccessPolicy {
                service_account_uuid: account.uuid.clone(),
                project_uuid: project.uuid.clone(),
                can_write,
            };
            account.insert(SmActor::Unchecked, &[policy], conn).await.unwrap();
            SmHeaders {
                principal: SmPrincipal::test_machine(&account.uuid, &project.org_uuid, conn).await,
                device_type: None,
                ip: ClientIp {
                    ip: "127.0.0.1".parse().unwrap(),
                },
            }
        }

        fn again(headers: &SmHeaders) -> SmHeaders {
            SmHeaders {
                principal: headers.principal.clone(),
                device_type: headers.device_type,
                ip: ClientIp {
                    ip: headers.ip.ip,
                },
            }
        }

        async fn by_ids(ids: &[&SmSecretId], headers: SmHeaders, db: &test_db::TestDb) -> ApiResult<Value> {
            get_secrets_by_ids(data(json!({"ids": ids})), headers, db.conn()).await.map(|answer| answer.0)
        }

        /// How often each secret was read, as the event log of the organization tells.
        async fn reads(org: &OrganizationId, conn: &DbConn) -> Vec<String> {
            let events = events_of_type(org, EventType::SecretRetrieved, conn).await;
            let mut ids: Vec<String> = events.iter().map(|e| e["secretId"].as_str().unwrap().to_owned()).collect();
            ids.sort();
            ids
        }

        fn sorted(ids: &[&SmSecretId]) -> Vec<String> {
            let mut ids: Vec<String> = ids.iter().map(ToString::to_string).collect();
            ids.sort();
            ids
        }

        #[test]
        fn several_secrets_are_given_only_if_all_of_them_may_be_read() {
            test_db::run_with_env(&[("ORG_EVENTS_ENABLED", "true")], async |db| {
                let conn = db.conn();
                let org = test_db::sm_organization(&conn).await.uuid;
                let other = test_db::sm_organization(&conn).await.uuid;
                let owner = person(&org, MembershipType::Owner, &conn).await;
                let stranger = person(&other, MembershipType::Owner, &conn).await;
                let member = person(&org, MembershipType::User, &conn).await;
                let mut revoked = person(&org, MembershipType::User, &conn).await;
                let (a, b, c) = (project(&org, &conn).await, project(&org, &conn).await, project(&other, &conn).await);
                let (sa, sb, sc) = (secret(&a, &conn).await, secret(&b, &conn).await, secret(&c, &conn).await);
                let trashed = secret(&a, &conn).await;
                let deleted = SmSecret::trash(SmActor::Unchecked, std::slice::from_ref(&trashed), &conn).await;
                assert_eq!(deleted.unwrap().len(), 1);
                let loose = SmSecret::new(org.clone(), None, encrypted("k"), encrypted("v"), encrypted("n"));
                loose.insert(SmActor::Unchecked, None, &conn).await.unwrap();
                let unknown = SmSecret::new(org.clone(), None, encrypted("k"), encrypted("v"), encrypted("n"));
                give(&a, &[(of(&member), false), (of(&revoked), true)], &conn).await;
                revoked.status -= 128;
                revoked.save(&conn).await.unwrap();
                let machine = machine_on(&a, true, &conn).await;

                let (sa, sb, sc, trashed, loose, unknown) =
                    (&sa.uuid, &sb.uuid, &sc.uuid, &trashed.uuid, &loose.uuid, &unknown.uuid);
                // Each with one id which is allowed, before and after the other one
                for forbidden in [sb, sc, trashed, loose, unknown] {
                    for ids in [[sa, forbidden], [forbidden, sa]] {
                        refused(by_ids(&ids, again(&machine), db).await, NOT_FOUND);
                        refused(by_ids(&ids, sm(&member, &conn).await, db).await, NOT_FOUND);
                    }
                }
                // An Admin reads all of their own organization, but nothing of another one and nothing in the trash
                for forbidden in [sc, trashed, unknown] {
                    refused(by_ids(&[sa, forbidden], sm(&owner, &conn).await, db).await, NOT_FOUND);
                }
                for nobody in [&revoked, &stranger] {
                    refused(by_ids(&[sa], sm(nobody, &conn).await, db).await, NOT_FOUND);
                }
                refused(by_ids(&[sc, sa], sm(&stranger, &conn).await, db).await, NOT_FOUND);

                assert_eq!(reads(&org, &conn).await, Vec::<String>::new());
                assert_eq!(reads(&other, &conn).await, Vec::<String>::new());
            });
        }

        #[test]
        fn several_secrets_are_given_like_one_and_each_read_is_logged() {
            test_db::run_with_env(&[("ORG_EVENTS_ENABLED", "true")], async |db| {
                let conn = db.conn();
                let org = test_db::sm_organization(&conn).await.uuid;
                let other = test_db::sm_organization(&conn).await.uuid;
                let owner = person(&org, MembershipType::Owner, &conn).await;
                let member = person(&org, MembershipType::User, &conn).await;
                let (a, c) = (project(&org, &conn).await, project(&other, &conn).await);
                let (first, second) = (secret(&a, &conn).await, secret(&a, &conn).await);
                let foreign = secret(&c, &conn).await;
                let (first, second, foreign) = (&first.uuid, &second.uuid, &foreign.uuid);
                give(&a, &[(of(&member), false)], &conn).await;
                let machine = machine_on(&a, false, &conn).await;
                let mut count = 0;

                for who in [again(&machine), sm(&member, &conn).await, sm(&owner, &conn).await] {
                    let mut single = Vec::new();
                    for id in [second, first] {
                        single.push(get_secret(id.clone(), again(&who), db.conn()).await.unwrap().0);
                    }
                    sm_test_flag::LEVELS_LOADED.set(0);
                    let several = by_ids(&[second, first], again(&who), db).await.unwrap();
                    assert!(sm_test_flag::LEVELS_LOADED.get() <= 1);
                    assert_eq!(several["data"], Value::Array(single));
                    assert_eq!(several["object"], "list");
                    count += 4;
                    assert_eq!(reads(&org, &conn).await.len(), count);
                }

                // Listed twice: given once, and read once
                let twice = by_ids(&[first, first], again(&machine), db).await.unwrap();
                assert_eq!(twice["data"].as_array().unwrap().len(), 1);
                assert_eq!(reads(&org, &conn).await.len(), count + 1);
                let none = by_ids(&[], again(&machine), db).await.unwrap();
                assert_eq!(none["data"], json!([]));
                assert_eq!(reads(&org, &conn).await.len(), count + 1);

                let many = vec![first; MAX_IDS + 1];
                let too_many = by_ids(&many, again(&machine), db).await.unwrap_err();
                assert!(too_many.message().contains("Only 500 entries"));
                assert!(by_ids(&many[1..], again(&machine), db).await.is_ok());
                assert_eq!(reads(&org, &conn).await.len(), count + 2);

                // Somebody who is in both organizations
                let mut second_membership = Membership::new(owner.user_uuid.clone(), other.clone(), None);
                second_membership.set_type(MembershipType::Owner);
                second_membership.status = MembershipStatus::Confirmed as i32;
                second_membership.save(&conn).await.unwrap();
                let before = reads(&org, &conn).await.len();
                let both = by_ids(&[first, foreign], sm(&owner, &conn).await, db).await.unwrap();
                assert_eq!(ids(&both["data"]), sorted(&[first, foreign]).into_iter().collect());
                assert_eq!(reads(&org, &conn).await.len(), before + 1);
                assert_eq!(reads(&other, &conn).await, sorted(&[foreign]));

                execute(NO_EVENTS, &conn).await;
                refused(by_ids(&[first, second], again(&machine), db).await, NO_LOG);
            });
        }

        #[test]
        fn several_connected_secrets_are_given_like_one() {
            test_db::run(async |db| {
                let conn = db.conn();
                let org = test_db::sm_organization(&conn).await.uuid;
                let owner = person(&org, MembershipType::Owner, &conn).await;
                let member = person(&org, MembershipType::User, &conn).await;
                let project = project(&org, &conn).await;
                give(&project, &[(of(&member), true)], &conn).await;
                let cipher = entry(Some(&org), None, &conn).await;
                let new = data(json!({"key": encrypted("k"), "value": encrypted("v"), "note": encrypted("n"),
                    "projectIds": [project.uuid], "link": link_to(&cipher)}));
                let created = post_secret(org.clone(), new, sm(&owner, &conn).await, db.conn()).await.unwrap().0;
                let id: SmSecretId = serde_json::from_value(created["id"].clone()).unwrap();
                let machine = machine_on(&project, true, &conn).await;

                for who in [again(&machine), sm(&member, &conn).await, sm(&owner, &conn).await] {
                    let single = get_secret(id.clone(), again(&who), db.conn()).await.unwrap().0;
                    let several = by_ids(&[&id], who, db).await.unwrap();
                    assert_eq!(several["data"][0], single);
                }
                let of_machine = by_ids(&[&id], again(&machine), db).await.unwrap();
                assert_eq!(of_machine["data"][0]["connected"], true);
                assert!(of_machine["data"][0]["vaultEntry"].is_object(), "{of_machine}");
                let of_member = by_ids(&[&id], sm(&member, &conn).await, db).await.unwrap();
                assert_eq!(
                    (&of_member["data"][0]["write"], &of_member["data"][0]["link"]),
                    (&json!(false), &Value::Null)
                );
            });
        }

        #[test]
        fn one_project_is_given_to_whoever_has_it_in_the_list() {
            test_db::run(async |db| {
                let conn = db.conn();
                let org = test_db::sm_organization(&conn).await.uuid;
                let other = test_db::sm_organization(&conn).await.uuid;
                let owner = person(&org, MembershipType::Owner, &conn).await;
                let stranger = person(&other, MembershipType::Owner, &conn).await;
                let member = person(&org, MembershipType::User, &conn).await;
                let mut revoked = person(&org, MembershipType::User, &conn).await;
                let (a, b, c) = (project(&org, &conn).await, project(&org, &conn).await, project(&other, &conn).await);
                give(&a, &[(of(&member), false), (of(&revoked), true)], &conn).await;
                revoked.status -= 128;
                revoked.save(&conn).await.unwrap();
                let machine = machine_on(&a, true, &conn).await;
                let unknown = SmProject::new(org.clone(), encrypted("unknown"));
                let get = async |project: &SmProject, who: SmHeaders| {
                    get_project(project.uuid.clone(), who, db.conn()).await.map(|answer| answer.0)
                };

                for hidden in [&b, &c, &unknown] {
                    refused(get(hidden, again(&machine)).await, NOT_FOUND);
                    refused(get(hidden, sm(&member, &conn).await).await, NOT_FOUND);
                }
                refused(get(&c, sm(&owner, &conn).await).await, NOT_FOUND);
                for nobody in [&revoked, &stranger] {
                    refused(get(&a, sm(nobody, &conn).await).await, NOT_FOUND);
                }

                for who in [again(&machine), sm(&member, &conn).await, sm(&owner, &conn).await] {
                    let listed = get_projects(org.clone(), again(&who), db.conn()).await.unwrap().0;
                    let listed = listed["data"].as_array().unwrap();
                    let item = listed.iter().find(|item| item["id"] == *a.uuid).unwrap();
                    assert_eq!(&get(&a, who).await.unwrap(), item);
                }
                assert_eq!(get(&a, sm(&member, &conn).await).await.unwrap()["write"], false);
            });
        }

        #[test]
        fn nothing_of_an_organization_which_is_off_comes_with_several_secrets_or_one_project() {
            test_db::run_with_env(&[("ORG_EVENTS_ENABLED", "true")], async |db| {
                let conn = db.conn();
                let org = test_db::sm_organization(&conn).await.uuid;
                let off = test_db::sm_organization(&conn).await.uuid;
                let owner = person(&org, MembershipType::Owner, &conn).await;
                // An Owner of both
                let mut in_off = Membership::new(owner.user_uuid.clone(), off.clone(), None);
                in_off.set_type(MembershipType::Owner);
                in_off.status = MembershipStatus::Confirmed as i32;
                in_off.save(&conn).await.unwrap();
                let (a, c) = (project(&org, &conn).await, project(&off, &conn).await);
                let (first, second) = (secret(&a, &conn).await, secret(&a, &conn).await);
                let foreign = secret(&c, &conn).await;
                let (first, second, foreign) = (&first.uuid, &second.uuid, &foreign.uuid);
                let of_off = machine_on(&c, true, &conn).await;
                let get = async |project: &SmProject, who: SmHeaders| {
                    get_project(project.uuid.clone(), who, db.conn()).await.map(|answer| answer.0)
                };
                SmSwitch::test_set(&off, false, &conn).await;
                let before = Event::count_by_org(&off, &conn).await;

                // The same answer as for the one alone, and no event for the others of the request
                for ids in [vec![foreign], vec![first, foreign], vec![foreign, first, second]] {
                    refused(by_ids(&ids, sm(&owner, &conn).await, db).await, NOT_FOUND);
                }
                for ids in [vec![foreign], vec![first, foreign]] {
                    refused(by_ids(&ids, again(&of_off), db).await, NOT_FOUND);
                }
                refused(get(&c, sm(&owner, &conn).await).await, NOT_FOUND);
                refused(get(&c, again(&of_off)).await, NOT_FOUND);
                assert_eq!(reads(&org, &conn).await, Vec::<String>::new());
                assert_eq!(Event::count_by_org(&off, &conn).await, before);

                // One event for each secret which is given
                let given = by_ids(&[first, second], sm(&owner, &conn).await, db).await.unwrap();
                assert_eq!(given["data"].as_array().unwrap().len(), 2);
                assert_eq!(reads(&org, &conn).await, sorted(&[first, second]));
                assert!(get(&a, sm(&owner, &conn).await).await.is_ok());
                assert_eq!(Event::count_by_org(&off, &conn).await, before);
            });
        }

        #[test]
        fn a_write_gives_a_machine_back_only_what_it_sent() {
            test_db::run_with_env(&[("ORG_EVENTS_ENABLED", "true")], async |db| {
                let conn = db.conn();
                let org = test_db::sm_organization(&conn).await.uuid;
                let owner = person(&org, MembershipType::Owner, &conn).await;
                let (a, b) = (project(&org, &conn).await, project(&org, &conn).await);
                let (own, hidden) = (secret(&a, &conn).await, secret(&b, &conn).await);
                let writer = machine_on(&a, true, &conn).await;
                let reader = machine_on(&a, false, &conn).await;
                let rocket = rocket_with_notify();
                let nt = || rocket::State::get(&rocket).unwrap();
                let post = async |project: &SmProject, who: SmHeaders| {
                    let new =
                        data(json!({"key": encrypted("k"), "value": encrypted("sent"), "note": encrypted("told"),
                        "projectIds": [project.uuid]}));
                    post_secret(org.clone(), new, who, db.conn()).await.map(|answer| answer.0)
                };
                let put = async |secret: &SmSecret, body: Value, who: SmHeaders| {
                    put_secret(secret.uuid.clone(), data(body), who, db.conn(), nt()).await.map(|answer| answer.0)
                };
                let both = |answer: &Value| (answer.get("value").cloned(), answer.get("note").cloned());
                let sent = |text: &str| Some(json!(encrypted(text)));

                // Refused writes give nothing
                let change = json!({"value": encrypted("sent")});
                refused(post(&a, again(&reader)).await, NOT_FOUND);
                refused(post(&b, again(&writer)).await, NOT_FOUND);
                refused(put(&own, change.clone(), again(&reader)).await, NOT_FOUND);
                refused(put(&hidden, change, again(&writer)).await, NOT_FOUND);

                let created = post(&a, again(&writer)).await.unwrap();
                assert_eq!(both(&created), (sent("sent"), sent("told")));
                let all = json!({"key": encrypted("k"), "value": encrypted("other"), "note": encrypted("new")});
                let changed = put(&own, all.clone(), again(&writer)).await.unwrap();
                assert_eq!(both(&changed), (sent("other"), sent("new")));
                // Nothing which was not sent, so nothing stored leaves the server without its event
                let renamed = put(&own, json!({"key": encrypted("k2")}), again(&writer)).await.unwrap();
                assert_eq!(both(&renamed), (None, None));
                let noted = put(&own, json!({"note": encrypted("n2")}), again(&writer)).await.unwrap();
                assert_eq!(both(&noted), (None, sent("n2")));
                let version = data(json!({"versionId": version_of(&own, &conn).await}));
                let restored = restore_secret_version(own.uuid.clone(), version, again(&writer), db.conn(), nt()).await;
                assert_eq!(both(&restored.unwrap().0), (None, None));
                assert_eq!(reads(&org, &conn).await, Vec::<String>::new());

                // Persons get neither, as before
                let created = post(&a, sm(&owner, &conn).await).await.unwrap();
                assert_eq!(both(&created), (None, None));
                let changed = put(&own, all, sm(&owner, &conn).await).await.unwrap();
                assert_eq!(both(&changed), (None, None));
            });
        }
    }
}
