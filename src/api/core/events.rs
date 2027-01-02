use std::net::IpAddr;

use chrono::NaiveDateTime;
use rocket::{Route, form::FromForm, serde::json::Json};
use serde_json::Value;

use crate::{
    CONFIG,
    api::{ApiResult, EmptyResult, JsonResult},
    auth::{AccessEventLogsHeaders, Headers, SmHeaders},
    db::{
        DbConn, DbPool,
        models::{
            Cipher, CipherAccessScope, CipherId, CustomPermission, Event, EventType, Membership, MembershipId,
            MembershipType, OrganizationId, Send, SendId, SmPrincipal, SmProjectId, SmSecretId, SmServiceAccountId,
            SmSubject, UserId,
        },
    },
    error::MapResult,
    util::{format_date, parse_date},
};

/// ###############################################################################################################
/// /api routes
pub fn routes() -> Vec<Route> {
    routes![get_org_events, get_cipher_events, get_send_events, get_user_events,]
}

#[derive(FromForm)]
struct EventRange {
    start: String,
    end: String,
    #[field(name = "continuationToken")]
    continuation_token: Option<String>,
}

impl EventRange {
    fn date_range(&self) -> ApiResult<(NaiveDateTime, NaiveDateTime)> {
        let start_date = parse_date(&self.start).map_res("Invalid start date")?;
        let end_date = parse_date(self.continuation_token.as_ref().unwrap_or(&self.end)).map_res("Invalid end date")?;
        Ok((start_date, end_date))
    }
}

// Upstream: https://github.com/bitwarden/server/blob/9ebe16587175b1c0e9208f84397bb75d0d595510/src/Api/AdminConsole/Controllers/EventsController.cs#L87
#[get("/organizations/<org_id>/events?<data..>")]
async fn get_org_events(
    org_id: OrganizationId,
    data: EventRange,
    headers: AccessEventLogsHeaders,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }

    // Return an empty vec when we org events are disabled.
    // This prevents client errors
    let events_json: Vec<Value> = if CONFIG.org_events_enabled() {
        let (start_date, end_date) = data.date_range()?;
        let before = data.continuation_token.as_deref().and_then(parse_date);
        let admin = headers.membership.is_secrets_manager_admin();

        events_for(Event::find_by_organization_uuid(&org_id, &start_date, &end_date, before, admin, &conn).await, admin)
    } else {
        Vec::new()
    };

    Ok(Json(json!({
        "data": events_json,
        "object": "list",
        "continuationToken": get_continuation_token(&events_json),
    })))
}

#[get("/ciphers/<cipher_id>/events?<data..>")]
async fn get_cipher_events(cipher_id: CipherId, data: EventRange, headers: Headers, conn: DbConn) -> JsonResult {
    // Return an empty vec when org events are disabled.
    // This prevents client errors
    // Only an Owner or Admin of the organization of the cipher, or a Custom member there with Access event logs, gets
    // its events, and only the ones of that organization
    let events_json: Vec<Value> = if CONFIG.org_events_enabled()
        && let Some(cipher) = Cipher::find_by_uuid(&cipher_id, &conn).await
        && let Some(org_id) = cipher.organization_uuid
        && let Some(member) = Membership::find_confirmed_by_user_and_org(&headers.user.uuid, &org_id, &conn).await
        && (member.atype >= MembershipType::Admin || member.has_custom_permission(CustomPermission::AccessEventLogs))
    {
        let (start_date, end_date) = data.date_range()?;
        let before = data.continuation_token.as_deref().and_then(parse_date);
        let admin = member.atype >= MembershipType::Admin;

        events_for(
            Event::find_by_cipher_uuid(&cipher_id, &org_id, &start_date, &end_date, before, admin, &conn).await,
            admin,
        )
    } else {
        Vec::new()
    };

    Ok(Json(json!({
        "data": events_json,
        "object": "list",
        "continuationToken": get_continuation_token(&events_json),
    })))
}

// Upstream: https://github.com/bitwarden/server/blob/9c109b6b4/src/Api/Dirt/Controllers/EventsController.cs#L130
#[get("/organizations/<org_id>/sends/<send_id>/events?<data..>")]
async fn get_send_events(
    org_id: OrganizationId,
    send_id: SendId,
    data: EventRange,
    headers: AccessEventLogsHeaders,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    // Return an empty vec when org events are disabled.
    // This prevents client errors
    let events_json: Vec<Value> = if CONFIG.org_events_enabled() {
        let (start_date, end_date) = data.date_range()?;
        let before = data.continuation_token.as_deref().and_then(parse_date);

        Event::find_by_org_and_send(&org_id, &send_id, &start_date, &end_date, before, &conn)
            .await
            .iter()
            .map(Event::to_json)
            .collect()
    } else {
        Vec::new()
    };

    Ok(Json(json!({
        "data": events_json,
        "object": "list",
        "continuationToken": get_continuation_token(&events_json),
    })))
}

#[get("/organizations/<org_id>/users/<member_id>/events?<data..>")]
async fn get_user_events(
    org_id: OrganizationId,
    member_id: MembershipId,
    data: EventRange,
    headers: AccessEventLogsHeaders,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    // Return an empty vec when we org events are disabled.
    // This prevents client errors
    let events_json: Vec<Value> = if CONFIG.org_events_enabled() {
        let (start_date, end_date) = data.date_range()?;
        let before = data.continuation_token.as_deref().and_then(parse_date);
        let admin = headers.membership.is_secrets_manager_admin();

        events_for(
            Event::find_by_org_and_member(&org_id, &member_id, &start_date, &end_date, before, admin, &conn).await,
            admin,
        )
    } else {
        Vec::new()
    };

    Ok(Json(json!({
        "data": events_json,
        "object": "list",
        "continuationToken": get_continuation_token(&events_json),
    })))
}

/// The events of the Secrets Manager are only for Owners and Admins, see [`Event::without_secrets_manager`].
fn events_for(events: Vec<Event>, admin: bool) -> Vec<Value> {
    events
        .into_iter()
        .map(|event| {
            if admin {
                event
            } else {
                event.without_secrets_manager()
            }
        })
        .map(|event| event.to_json())
        .collect()
}

fn get_continuation_token(events_json: &[Value]) -> Option<&str> {
    // When the length of the vec equals the max page_size there probably is more data
    // When it is less, then all events are loaded.
    #[expect(clippy::cast_possible_truncation, reason = "PAGE_SIZE fits within usize")]
    if events_json.len() == Event::PAGE_SIZE as usize
        && let Some(last_event) = events_json.last()
    {
        last_event["date"].as_str()
    } else {
        None
    }
}

/// ###############################################################################################################
/// /events routes
pub fn main_routes() -> Vec<Route> {
    routes![post_events_collect,]
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EventCollection {
    // Mandatory
    r#type: i32,
    date: String,

    // Optional
    cipher_id: Option<CipherId>,
    organization_id: Option<OrganizationId>,
}

// Upstream:
// https://github.com/bitwarden/server/blob/9ebe16587175b1c0e9208f84397bb75d0d595510/src/Events/Controllers/CollectController.cs
// https://github.com/bitwarden/server/blob/9ebe16587175b1c0e9208f84397bb75d0d595510/src/Core/AdminConsole/Services/Implementations/EventService.cs
#[post("/collect", format = "application/json", data = "<data>")]
async fn post_events_collect(data: Json<Vec<EventCollection>>, headers: Headers, conn: DbConn) -> EmptyResult {
    if !CONFIG.org_events_enabled() {
        return Ok(());
    }

    for event in data.iter() {
        let event_date = parse_date(&event.date).map_res("Invalid event date")?;
        // Only the event types upstream accepts from clients, the rest are written server-side.
        match event.r#type {
            t if t == EventType::UserClientExportedVault as i32 => {
                log_user_event_impl(
                    event.r#type,
                    &headers.user.uuid,
                    headers.device.atype,
                    Some(event_date),
                    &headers.ip.ip,
                    &conn,
                )
                .await;
            }
            t if t == EventType::OrganizationClientExportedVault as i32 => {
                // Only allow logging events for an organization the user is actually a member of.
                if let Some(org_id) = &event.organization_id
                    && Membership::find_confirmed_by_user_and_org(&headers.user.uuid, org_id, &conn).await.is_some()
                {
                    log_event_impl(
                        event.r#type,
                        org_id,
                        org_id,
                        &headers.user.uuid,
                        headers.device.atype,
                        Some(event_date),
                        &headers.ip.ip,
                        &conn,
                    )
                    .await;
                }
            }
            // Only the vault notification banner click is accepted from clients. The rest of
            // the 1500..=1599 range is written server-side and must not be forgeable by a client.
            t if t == EventType::OrganizationUserNotificationBannerActionClicked as i32 => {
                if let Some(org_id) = &event.organization_id
                    && let Some(membership) =
                        Membership::find_confirmed_by_user_and_org(&headers.user.uuid, org_id, &conn).await
                {
                    log_event_impl(
                        event.r#type,
                        &membership.uuid,
                        org_id,
                        &headers.user.uuid,
                        headers.device.atype,
                        Some(event_date),
                        &headers.ip.ip,
                        &conn,
                    )
                    .await;
                }
            }
            // Client-side cipher events (viewed, copied, toggled, autofilled, HTTP auth).
            1107..=1114 | 1117 | 1119..=1133 => {
                // The cipher determines the organization the event is logged to, so make sure the
                // user can actually access it instead of trusting the provided cipher uuid.
                if let Some(cipher_uuid) = &event.cipher_id
                    && let Some(cipher) = Cipher::find_by_uuid(cipher_uuid, &conn).await
                    // Events may originate from either the user's vault or an authorized admin report.
                    && (cipher.is_accessible_to_user(&headers.user.uuid, CipherAccessScope::User, &conn).await
                        || cipher.is_accessible_to_user(&headers.user.uuid, CipherAccessScope::OrganizationAdmin, &conn).await)
                    && let Some(org_id) = cipher.organization_uuid
                {
                    log_event_impl(
                        event.r#type,
                        cipher_uuid,
                        &org_id,
                        &headers.user.uuid,
                        headers.device.atype,
                        Some(event_date),
                        &headers.ip.ip,
                        &conn,
                    )
                    .await;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

pub async fn log_user_event(event_type: EventType, user_id: &UserId, device_type: i32, ip: &IpAddr, conn: &DbConn) {
    if !CONFIG.org_events_enabled() {
        return;
    }
    log_user_event_impl(event_type as i32, user_id, device_type, None, ip, conn).await;
}

async fn log_user_event_impl(
    event_type: i32,
    user_id: &UserId,
    device_type: i32,
    event_date: Option<NaiveDateTime>,
    ip: &IpAddr,
    conn: &DbConn,
) {
    let memberships = Membership::find_confirmed_by_user(user_id, conn).await;
    let mut events: Vec<Event> = Vec::with_capacity(memberships.len() + 1); // We need an event per org and one without an org

    // Upstream saves the event also without any org_id.
    let mut event = Event::new(event_type, event_date);
    event.user_uuid = Some(user_id.clone());
    event.act_user_uuid = Some(user_id.clone());
    event.device_type = Some(device_type);
    event.ip_address = Some(ip.to_string());
    events.push(event);

    // For each org a user is a member of store these events per org
    for membership in memberships {
        let mut event = Event::new(event_type, event_date);
        event.user_uuid = Some(user_id.clone());
        event.org_uuid = Some(membership.org_uuid);
        event.org_user_uuid = Some(membership.uuid);
        event.act_user_uuid = Some(user_id.clone());
        event.device_type = Some(device_type);
        event.ip_address = Some(ip.to_string());
        events.push(event);
    }

    Event::save_user_event(events, conn).await.unwrap_or(());
}

pub async fn log_event(
    event_type: EventType,
    source_uuid: &str,
    org_id: &OrganizationId,
    act_user_id: &UserId,
    device_type: i32,
    ip: &IpAddr,
    conn: &DbConn,
) {
    if !CONFIG.org_events_enabled() {
        return;
    }
    log_event_impl(event_type as i32, source_uuid, org_id, act_user_id, device_type, None, ip, conn).await;
}

#[expect(clippy::too_many_arguments)]
async fn log_event_impl(
    event_type: i32,
    source_uuid: &str,
    org_id: &OrganizationId,
    act_user_id: &UserId,
    device_type: i32,
    event_date: Option<NaiveDateTime>,
    ip: &IpAddr,
    conn: &DbConn,
) {
    // Create a new empty event
    let mut event = Event::new(event_type, event_date);
    match event_type {
        // 1000..=1099 Are user events, they need to be logged via log_user_event()
        // Cipher Events
        1100..=1199 => {
            event.cipher_uuid = Some(source_uuid.to_owned().into());
        }
        // Collection Events
        1300..=1399 => {
            event.collection_uuid = Some(source_uuid.to_owned().into());
        }
        // Group Events
        1400..=1499 => {
            event.group_uuid = Some(source_uuid.to_owned().into());
        }
        // Org User Events
        1500..=1599 => {
            event.org_user_uuid = Some(source_uuid.to_owned().into());
        }
        // 1600..=1699 Are organizational events, and they do not need the source_uuid
        // Policy Events
        1700..=1799 => {
            event.policy_uuid = Some(source_uuid.to_owned().into());
        }
        // Ignore others
        _ => {}
    }

    event.org_uuid = Some(org_id.clone());
    event.act_user_uuid = Some(act_user_id.clone());
    event.device_type = Some(device_type);
    event.ip_address = Some(ip.to_string());
    event.save(conn).await.unwrap_or(());
}

/// Logs an event of a Send, like upstream's `LogSendEventAsync`: one for its owner, and one in every organization the
/// owner is a confirmed member of. `ip` is `None` when no request caused it, like the purge of expired Sends.
/// Upstream: https://github.com/bitwarden/server/blob/9c109b6b4/src/Core/Dirt/Services/Implementations/EventService.cs#L714
pub async fn log_send_event(event_type: EventType, send: &Send, device_type: i32, ip: Option<&IpAddr>, conn: &DbConn) {
    let owner = &send.user_uuid;
    if !CONFIG.org_events_enabled() {
        return;
    }
    // Whoever accesses a Send is not known, so the organizations don't get an acting user for it, unlike for the
    // owner's own changes. Upstream does credit the owner on the event without an organization.
    let org_act_user = match event_type {
        EventType::SendAccessedText | EventType::SendAccessedFile => None,
        _ => Some(owner.clone()),
    };
    let new_event = |org_uuid: Option<OrganizationId>, act_user_uuid: Option<UserId>| {
        let mut event = Event::new(event_type as i32, None);
        event.user_uuid = Some(owner.clone());
        event.org_uuid = org_uuid;
        event.act_user_uuid = act_user_uuid;
        event.send_uuid = Some(send.uuid.clone());
        event.device_type = Some(device_type);
        event.ip_address = ip.map(ToString::to_string);
        event
    };

    let memberships = Membership::find_confirmed_by_user(owner, conn).await;
    let mut events: Vec<Event> = Vec::with_capacity(memberships.len() + 1); // An event per org and one without an org
    events.push(new_event(None, Some(owner.clone())));
    for membership in memberships {
        events.push(new_event(Some(membership.org_uuid), org_act_user.clone()));
    }

    Event::save_user_event(events, conn).await.unwrap_or(());
}

/// What a Secrets Manager event is about.
#[derive(Clone, Copy)]
pub enum SmEventTarget<'a> {
    /// The organization itself, which the event always names
    Organization,
    Secret(&'a SmSecretId),
    Project(&'a SmProjectId),
    /// The entry of a member or group for a project
    ProjectAccess(&'a SmProjectId, &'a SmSubject),
    /// Whether a member is allowed the Secrets Manager
    Member(&'a MembershipId),
    ServiceAccount(&'a SmServiceAccountId),
    /// A vault entry which was changed together with the secret it is connected to
    VaultEntry(&'a CipherId, &'a SmSecretId),
}

/// Logs who did what to a secret, project or machine account. Only ids are logged, never names or values: the server
/// has those encrypted only, but they don't belong here either way.
///
/// For what was done already, so it is written also if the organization was switched off since then. A read has its event
/// in its own transaction instead, see `SmSecretRead::load`.
pub async fn log_sm_event(
    event_type: EventType,
    target: SmEventTarget<'_>,
    org_id: &OrganizationId,
    headers: &SmHeaders,
    conn: &DbConn,
) {
    if let Some(event) = sm_event(event_type, target, org_id, headers) {
        save_sm_event(&event, conn).await;
    }
}

/// For what was done already, so a failure can't undo it. What the event would have said goes to the server log then.
pub async fn save_sm_event(event: &Event, conn: &DbConn) {
    if let Err(e) = event.save(conn).await {
        error!("An event can't be saved: {}. Error: {e:?}", describe_event(event));
    }
}

/// Everything an event of the Secrets Manager records. Ids only, it never has names or values.
fn describe_event(event: &Event) -> String {
    let ids = [
        ("organization", event.org_uuid.as_ref().map(ToString::to_string)),
        ("secret", event.secret_uuid.as_ref().map(ToString::to_string)),
        ("project", event.project_uuid.as_ref().map(ToString::to_string)),
        ("machine account", event.service_account_uuid.as_ref().map(ToString::to_string)),
        ("vault entry", event.cipher_uuid.as_ref().map(ToString::to_string)),
        ("member", event.org_user_uuid.as_ref().map(ToString::to_string)),
        ("group", event.group_uuid.as_ref().map(ToString::to_string)),
        ("acting user", event.act_user_uuid.as_ref().map(ToString::to_string)),
        ("IP", event.ip_address.clone()),
    ];
    let ids: String = ids.into_iter().filter_map(|(name, id)| Some(format!(", {name} {}", id?))).collect();
    format!("type {} at {}{ids}", event.event_type, format_date(&event.event_date))
}

/// The event, unless the event log is off.
pub fn sm_event(
    event_type: EventType,
    target: SmEventTarget<'_>,
    org_id: &OrganizationId,
    headers: &SmHeaders,
) -> Option<Event> {
    if !CONFIG.org_events_enabled() {
        return None;
    }
    let mut event = Event::new(event_type as i32, None);
    // A machine account can't manage machine accounts, so this never overwrites the acting one below
    match target {
        SmEventTarget::Organization => {}
        SmEventTarget::Secret(id) => event.secret_uuid = Some(id.clone()),
        SmEventTarget::Project(id) => event.project_uuid = Some(id.clone()),
        SmEventTarget::ProjectAccess(id, subject) => {
            event.project_uuid = Some(id.clone());
            match subject {
                SmSubject::Member(uuid) => event.org_user_uuid = Some(uuid.clone()),
                SmSubject::Group(uuid) => event.group_uuid = Some(uuid.clone()),
            }
        }
        SmEventTarget::Member(id) => event.org_user_uuid = Some(id.clone()),
        SmEventTarget::ServiceAccount(id) => event.service_account_uuid = Some(id.clone()),
        SmEventTarget::VaultEntry(cipher_id, id) => {
            event.cipher_uuid = Some(cipher_id.clone());
            event.secret_uuid = Some(id.clone());
        }
    }
    match &headers.principal {
        SmPrincipal::User(user_id) => event.act_user_uuid = Some(user_id.clone()),
        SmPrincipal::Machine {
            service_account_uuid,
            ..
        } => event.service_account_uuid = Some(service_account_uuid.clone()),
    }
    event.org_uuid = Some(org_id.clone());
    event.device_type = headers.device_type;
    event.ip_address = Some(headers.ip.ip.to_string());
    Some(event)
}

pub async fn event_cleanup_job(pool: DbPool) {
    debug!("Start events cleanup job");
    if CONFIG.events_days_retain().is_none_or(|d| d == 0) {
        debug!("events_days_retain is not configured or set to 0, skipping");
        return;
    }

    let Ok(conn) = pool.get().await else {
        error!("Failed to get DB connection while trying to cleanup the events table");
        return;
    };

    if let Err(e) = Event::clean_events(&conn).await {
        error!("Failed to cleanup the events table: {e}");
    }
}

#[cfg(all(test, sqlite))]
mod tests {
    use super::*;
    use crate::{
        auth::ClientIp,
        db::{
            models::{Device, SmSwitch, User},
            test_db,
        },
    };

    /// The clients can't write an event of the Secrets Manager, whether it is on or off.
    #[test]
    fn clients_cannot_collect_events_of_the_secrets_manager() {
        test_db::run_with_env(&[("ORG_EVENTS_ENABLED", "true")], async |db| {
            let conn = db.conn();
            let accepted = EventType::OrganizationClientExportedVault as i32;
            for is_on in [false, true] {
                let org = test_db::organization(&conn).await.uuid;
                if is_on {
                    SmSwitch::test_set(&org, true, &conn).await;
                }
                let (user, _) = test_db::member(&conn, &org, MembershipType::Owner, &[]).await;
                // The last one is accepted, so the others are refused and not lost on the way
                let events: Vec<_> = (EventType::SecretRetrieved as i32..EventType::SendCreatedText as i32)
                    .chain([accepted])
                    .map(|t| json!({"type": t, "date": "2027-01-01T00:00:00Z", "organizationId": org}))
                    .collect();
                let headers = Headers {
                    host: "http://localhost".into(),
                    device: Device::new("test".to_owned().into(), user.uuid.clone(), "test".into(), 9),
                    user,
                    ip: ClientIp {
                        ip: "127.0.0.1".parse().unwrap(),
                    },
                };
                let data = Json(serde_json::from_value(Value::Array(events)).unwrap());
                post_events_collect(data, headers, db.conn()).await.unwrap();
                let stored: Vec<i32> = conn
                    .run(move |c| {
                        use crate::db::schema::event;
                        use diesel::prelude::*;
                        event::table.filter(event::org_uuid.eq(org)).select(event::event_type).load(c).unwrap()
                    })
                    .await;
                assert_eq!(stored, [accepted], "on: {is_on}");
            }
        });
    }

    /// The events of the Secrets Manager are only for Owners and Admins, also through the ordinary event routes.
    #[test]
    fn the_ordinary_event_routes_keep_the_secrets_manager_from_others() {
        test_db::run_with_env(&[("ORG_EVENTS_ENABLED", "true")], async |db| {
            let conn = db.conn();
            let org = test_db::sm_organization(&conn).await.uuid;
            let (_, admin) = test_db::member(&conn, &org, MembershipType::Admin, &[]).await;
            let (_, custom) =
                test_db::member(&conn, &org, MembershipType::Custom, &[CustomPermission::AccessEventLogs]).await;
            let cipher = CipherId::from("cipher".to_owned());
            let mut types = Vec::new();
            for (event_type, cipher_uuid) in [
                (EventType::ProjectAccessChanged, None),
                (EventType::SecretRetrieved, None),
                (EventType::ServiceAccountTokenRevoked, None),
                (EventType::SecretsManagerSwitched, None),
                // A machine account changed an entry together with a secret
                (EventType::CipherUpdated, Some(cipher.clone())),
            ] {
                let mut event = Event::new(event_type as i32, None);
                event.org_uuid = Some(org.clone());
                event.org_user_uuid = Some(custom.uuid.clone());
                event.secret_uuid = Some(SmSecretId::from("secret".to_owned()));
                event.cipher_uuid = cipher_uuid;
                event.service_account_uuid = Some(SmServiceAccountId::from("account".to_owned()));
                event.save(&conn).await.unwrap();
                types.push(event_type as i32);
            }
            // The ordinary log shows them to Owners and Admins also while the organization is off
            SmSwitch::test_set(&org, false, &conn).await;
            let range = || EventRange {
                start: "2000-01-01T00:00:00Z".into(),
                end: "2100-01-01T00:00:00Z".into(),
                continuation_token: None,
            };
            for (member, is_admin) in [(&admin, true), (&custom, false)] {
                let headers = async || {
                    let user = User::find_by_uuid(&member.user_uuid, &conn).await.unwrap();
                    AccessEventLogsHeaders {
                        host: "http://localhost".into(),
                        device: Device::new("test".to_owned().into(), user.uuid.clone(), "test".into(), 9),
                        user,
                        membership_type: if is_admin {
                            MembershipType::Admin
                        } else {
                            MembershipType::Custom
                        },
                        membership: Membership::find_by_uuid(&member.uuid, &conn).await.unwrap(),
                        ip: ClientIp {
                            ip: "127.0.0.1".parse().unwrap(),
                        },
                        org_id: org.clone(),
                    }
                };
                let of_org = get_org_events(org.clone(), range(), headers().await, db.conn()).await.unwrap().0;
                let of_member = get_user_events(org.clone(), custom.uuid.clone(), range(), headers().await, db.conn())
                    .await
                    .unwrap()
                    .0;
                for list in [of_org, of_member] {
                    let events = list["data"].as_array().unwrap();
                    let mut listed: Vec<i64> = events.iter().map(|e| e["type"].as_i64().unwrap()).collect();
                    listed.sort_unstable();
                    let mut expected: Vec<i64> = if is_admin {
                        types.iter().map(|t| i64::from(*t)).collect()
                    } else {
                        vec![i64::from(EventType::CipherUpdated as i32)]
                    };
                    expected.sort_unstable();
                    assert_eq!(listed, expected, "{is_admin}");
                    for name in ["secretId", "serviceAccountId"] {
                        assert!(events.iter().all(|e| e[name].is_null() != is_admin), "{is_admin} {name}");
                    }
                }
            }
        });
    }
}
