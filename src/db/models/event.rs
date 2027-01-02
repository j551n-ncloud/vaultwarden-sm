use chrono::{DateTime, NaiveDateTime, TimeDelta, Utc};
use diesel::{
    prelude::*,
    sql_types::{Bool, Nullable, Timestamp},
};
use serde_json::Value;

use crate::{
    CONFIG,
    api::EmptyResult,
    db::{
        DbConn,
        schema::{event, users_organizations},
    },
    error::MapResult,
};

use super::{
    CipherId, CollectionId, GroupId, MembershipId, OrgPolicyId, OrganizationId, SendId, SmProjectId, SmSecretId,
    SmServiceAccountId, UserId,
};

// https://bitwarden.com/help/event-logs/

// Upstream: https://github.com/bitwarden/server/blob/9ebe16587175b1c0e9208f84397bb75d0d595510/src/Core/AdminConsole/Services/Implementations/EventService.cs
// Upstream: https://github.com/bitwarden/server/blob/9ebe16587175b1c0e9208f84397bb75d0d595510/src/Api/AdminConsole/Public/Models/Response/EventResponseModel.cs
// Upstream SQL: https://github.com/bitwarden/server/blob/9ebe16587175b1c0e9208f84397bb75d0d595510/src/Sql/dbo/Tables/Event.sql
#[derive(Identifiable, Queryable, Insertable, AsChangeset)]
#[diesel(table_name = event)]
#[diesel(treat_none_as_null = true)]
#[diesel(primary_key(uuid))]
pub struct Event {
    pub uuid: EventId,
    pub event_type: i32, // EventType
    pub user_uuid: Option<UserId>,
    pub org_uuid: Option<OrganizationId>,
    pub cipher_uuid: Option<CipherId>,
    pub collection_uuid: Option<CollectionId>,
    pub group_uuid: Option<GroupId>,
    pub org_user_uuid: Option<MembershipId>,
    pub act_user_uuid: Option<UserId>,
    // Upstream enum: https://github.com/bitwarden/server/blob/9ebe16587175b1c0e9208f84397bb75d0d595510/src/Core/Enums/DeviceType.cs
    pub device_type: Option<i32>,
    pub ip_address: Option<String>,
    pub event_date: NaiveDateTime,
    pub policy_uuid: Option<OrgPolicyId>,
    pub provider_uuid: Option<String>,
    pub provider_user_uuid: Option<String>,
    pub provider_org_uuid: Option<String>,
    pub send_uuid: Option<SendId>,
    pub secret_uuid: Option<SmSecretId>,
    pub project_uuid: Option<SmProjectId>,
    /// The machine account which acted, or the one an Owner or Admin managed, then with `act_user_uuid`
    pub service_account_uuid: Option<SmServiceAccountId>,
}

// Upstream enum: https://github.com/bitwarden/server/blob/v2026.6.2/src/Core/Dirt/Enums/EventType.cs
#[derive(Debug, Copy, Clone)]
pub enum EventType {
    // User
    UserLoggedIn = 1000,
    UserChangedPassword = 1001,
    UserUpdated2fa = 1002,
    UserDisabled2fa = 1003,
    UserRecovered2fa = 1004,
    UserFailedLogIn = 1005,
    UserFailedLogIn2fa = 1006,
    UserClientExportedVault = 1007,
    // UserUpdatedTempPassword = 1008, // Not supported
    // UserMigratedKeyToKeyConnector = 1009, // Not supported
    UserRequestedDeviceApproval = 1010,
    // UserTdeOffboardingPasswordSet = 1011, // Not supported

    // Cipher
    CipherCreated = 1100,
    CipherUpdated = 1101,
    CipherDeleted = 1102,
    CipherAttachmentCreated = 1103,
    CipherAttachmentDeleted = 1104,
    CipherShared = 1105,
    CipherUpdatedCollections = 1106,
    CipherClientViewed = 1107,
    CipherClientToggledPasswordVisible = 1108,
    CipherClientToggledHiddenFieldVisible = 1109,
    CipherClientToggledCardCodeVisible = 1110,
    CipherClientCopiedPassword = 1111,
    CipherClientCopiedHiddenField = 1112,
    CipherClientCopiedCardCode = 1113,
    CipherClientAutofilled = 1114,
    CipherSoftDeleted = 1115,
    CipherRestored = 1116,
    CipherClientToggledCardNumberVisible = 1117,
    CipherClientHttpAuthReleased = 1133,

    // Collection
    CollectionCreated = 1300,
    CollectionUpdated = 1301,
    CollectionDeleted = 1302,

    // Group
    GroupCreated = 1400,
    GroupUpdated = 1401,
    GroupDeleted = 1402,

    // OrganizationUser
    OrganizationUserInvited = 1500,
    OrganizationUserConfirmed = 1501,
    OrganizationUserUpdated = 1502,
    OrganizationUserRemoved = 1503, // Organization user data was deleted
    OrganizationUserUpdatedGroups = 1504,
    OrganizationUserUnlinkedSso = 1505,
    OrganizationUserResetPasswordEnroll = 1506,
    OrganizationUserResetPasswordWithdraw = 1507,
    OrganizationUserAdminResetPassword = 1508,
    // OrganizationUserResetSsoLink = 1509, // Not supported
    // OrganizationUserFirstSsoLogin = 1510, // Not supported
    OrganizationUserRevoked = 1511,
    OrganizationUserRestored = 1512,
    OrganizationUserApprovedAuthRequest = 1513,
    OrganizationUserRejectedAuthRequest = 1514,
    OrganizationUserDeleted = 1515, // Both user and organization user data were deleted
    OrganizationUserLeft = 1516,    // User voluntarily left the organization
    // OrganizationUserAutomaticallyConfirmed = 1517,
    OrganizationUserSelfRevoked = 1518, // User self-revoked due to declining organization data ownership policy
    OrganizationUserAdminResetTwoFactor = 1519,
    OrganizationUserRevokedTwoFactorNonCompliance = 1520,
    OrganizationUserRevokedSingleOrganizationNonCompliance = 1521,
    OrganizationUserNotificationBannerActionClicked = 1522,

    // Organization
    OrganizationUpdated = 1600,
    OrganizationPurgedVault = 1601,
    OrganizationClientExportedVault = 1602,
    // OrganizationVaultAccessed = 1603,
    // OrganizationEnabledSso = 1604, // Not supported
    // OrganizationDisabledSso = 1605, // Not supported
    // OrganizationEnabledKeyConnector = 1606, // Not supported
    // OrganizationDisabledKeyConnector = 1607, // Not supported
    // OrganizationSponsorshipsSynced = 1608, // Not supported
    // OrganizationCollectionManagementUpdated = 1609, // Not supported

    // Policy
    PolicyUpdated = 1700,
    // Provider (Not yet supported)
    // ProviderUserInvited = 1800, // Not supported
    // ProviderUserConfirmed = 1801, // Not supported
    // ProviderUserUpdated = 1802, // Not supported
    // ProviderUserRemoved = 1803, // Not supported
    // ProviderOrganizationCreated = 1900, // Not supported
    // ProviderOrganizationAdded = 1901, // Not supported
    // ProviderOrganizationRemoved = 1902, // Not supported
    // ProviderOrganizationVaultAccessed = 1903, // Not supported

    // OrganizationDomainAdded = 2000, // Not supported
    // OrganizationDomainRemoved = 2001, // Not supported
    // OrganizationDomainVerified = 2002, // Not supported
    // OrganizationDomainNotVerified = 2003, // Not supported

    // Secrets Manager
    SecretRetrieved = 2100,
    SecretCreated = 2101,
    SecretEdited = 2102,
    SecretDeleted = 2103, // Moved to the trash
    SecretPermanentlyDeleted = 2104,
    SecretRestored = 2105,
    // ProjectRetrieved = 2200, // Not supported
    ProjectCreated = 2201,
    ProjectEdited = 2202,
    ProjectDeleted = 2203,
    ProjectAccessChanged = 2290,   // Ours: the entry of a member or group
    SecretsManagerSwitched = 2291, // Ours: on or off for the organization
    MemberAccessChanged = 2292,    // Ours: a member was allowed the Secrets Manager, or not anymore
    // ServiceAccountUserAdded = 2300, // Not supported
    // ServiceAccountUserRemoved = 2301, // Not supported
    // ServiceAccountGroupAdded = 2302, // Not supported
    // ServiceAccountGroupRemoved = 2303, // Not supported
    ServiceAccountCreated = 2304,
    ServiceAccountDeleted = 2305,
    // Ours, upstream has no events for these. At the end of the range, away from the numbers it may still use
    ServiceAccountTokenCreated = 2490,
    ServiceAccountTokenRevoked = 2491,
    ServiceAccountAccessChanged = 2492,
    ServiceAccountRenamed = 2493,

    // Send
    SendCreatedText = 2500,
    SendCreatedTextWithEmailVerification = 2501,
    SendCreatedTextWithPasswordProtection = 2502,
    SendCreatedFile = 2503,
    SendCreatedFileWithEmailVerification = 2504,
    SendCreatedFileWithPasswordProtection = 2505,
    SendEditedText = 2506,
    SendEditedFile = 2507,
    SendDeletedText = 2508,
    SendDeletedFile = 2509,
    SendAccessedText = 2510,
    SendAccessedFile = 2511,
    // SendPolicyDisabled = 2512, // Not supported, the Send controls policy doesn't disable existing Sends
    // SendPolicyEnabled = 2513, // Not supported, the Send controls policy doesn't disable existing Sends
    // SendCreatedItem = 2514, // Not supported
    // SendEditedItem = 2515, // Not supported
    // SendDeletedItem = 2516, // Not supported
    // SendAccessedItem = 2517, // Not supported
}

/// The last event of a page. The date alone isn't enough to go on from there, several events can have the same one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventPosition {
    date: NaiveDateTime,
    uuid: EventId,
}

impl EventPosition {
    /// With the date as precise as it is stored, which the clients don't get to see.
    pub fn to_token(&self) -> String {
        let date = self.date.and_utc();
        format!("{}.{:09}_{}", date.timestamp(), date.timestamp_subsec_nanos(), self.uuid.0)
    }

    pub fn from_token(token: &str) -> Option<Self> {
        let (date, uuid) = token.split_once('_')?;
        let (seconds, nanoseconds) = date.split_once('.')?;
        Some(Self {
            date: DateTime::from_timestamp(seconds.parse().ok()?, nanoseconds.parse().ok()?)?.naive_utc(),
            uuid: EventId(uuid::Uuid::try_parse(uuid).ok()?.to_string()),
        })
    }
}

/// Local methods
impl Event {
    pub fn new(event_type: i32, event_date: Option<NaiveDateTime>) -> Self {
        let event_date = event_date.unwrap_or_else(|| Utc::now().naive_utc());
        Self {
            uuid: EventId(crate::util::get_uuid()),
            event_type,
            user_uuid: None,
            org_uuid: None,
            cipher_uuid: None,
            collection_uuid: None,
            group_uuid: None,
            org_user_uuid: None,
            act_user_uuid: None,
            device_type: None,
            ip_address: None,
            event_date,
            policy_uuid: None,
            provider_uuid: None,
            provider_user_uuid: None,
            provider_org_uuid: None,
            send_uuid: None,
            secret_uuid: None,
            project_uuid: None,
            service_account_uuid: None,
        }
    }

    /// For somebody who isn't an Owner or Admin: an event of the password manager can name a secret, when a machine
    /// account changed an entry together with it. Which secret belongs to which entry is not for them.
    pub fn without_secrets_manager(mut self) -> Self {
        self.secret_uuid = None;
        self.project_uuid = None;
        // Of the machine account which changed that entry
        self.service_account_uuid = None;
        self
    }

    pub fn to_json(&self) -> Value {
        use crate::util::format_date;

        json!({
            "type": self.event_type,
            "userId": self.user_uuid,
            "organizationId": self.org_uuid,
            "cipherId": self.cipher_uuid,
            "collectionId": self.collection_uuid,
            "groupId": self.group_uuid,
            "organizationUserId": self.org_user_uuid,
            "actingUserId": self.act_user_uuid,
            "date": format_date(&self.event_date),
            "deviceType": self.device_type,
            "ipAddress": self.ip_address,
            "policyId": self.policy_uuid,
            "providerId": self.provider_uuid,
            "providerUserId": self.provider_user_uuid,
            "providerOrganizationId": self.provider_org_uuid,
            "sendId": self.send_uuid,
            "secretId": self.secret_uuid,
            "projectId": self.project_uuid,
            "serviceAccountId": self.service_account_uuid,
            // The web vault reads the machine account an event is about from here, `serviceAccountId` is the one that acts
            "grantedServiceAccountId": self.service_account_uuid.as_ref().filter(|_| self.act_user_uuid.is_some()),
            // "installationId": null, // Not supported
        })
    }
}

/// Database methods
/// https://github.com/bitwarden/server/blob/9ebe16587175b1c0e9208f84397bb75d0d595510/src/Core/AdminConsole/Services/Implementations/EventService.cs
impl Event {
    pub const PAGE_SIZE: i64 = 30;

    /// The types of the events of the Secrets Manager, which are only for Owners and Admins.
    const SECRETS_MANAGER_TYPES: std::ops::Range<i32> =
        EventType::SecretRetrieved as i32..EventType::SendCreatedText as i32;

    /// #############
    /// Basic Queries
    pub async fn save(&self, conn: &DbConn) -> EmptyResult {
        db_run! { conn:
            mysql {
                diesel::insert_into(event::table)
                    .values(self)
                    .on_conflict(diesel::dsl::DuplicatedKeys)
                    .do_update()
                    .set(self)
                    .execute(conn)
                    .map_res("Error saving event")
            }
            postgresql, sqlite {
                diesel::insert_into(event::table)
                    .values(self)
                    .on_conflict(event::uuid)
                    .do_update()
                    .set(self)
                    .execute(conn)
                    .map_res("Error saving event")
            }
        }
    }

    pub async fn save_user_event(events: Vec<Self>, conn: &DbConn) -> EmptyResult {
        // Special save function which is able to handle multiple events.
        // SQLite doesn't support the DEFAULT argument, and does not support inserting multiple values at the same time.
        // MySQL and PostgreSQL do.
        // We also ignore duplicate if they ever will exists, else it could break the whole flow.
        db_run! { conn:
            // Unfortunately SQLite does not support inserting multiple records at the same time
            // We loop through the events here and insert them one at a time.
            sqlite {
                for event in events {
                    diesel::insert_or_ignore_into(event::table)
                    .values(&event)
                    .execute(conn)
                    .unwrap_or_default();
                }
                Ok(())
            }
            mysql {
                diesel::insert_or_ignore_into(event::table)
                .values(&events)
                .execute(conn)
                .unwrap_or_default();
                Ok(())
            }
            postgresql {
                diesel::insert_into(event::table)
                .values(&events)
                .on_conflict_do_nothing()
                .execute(conn)
                .unwrap_or_default();
                Ok(())
            }
        }
    }

    pub async fn delete(self, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::delete(event::table.filter(event::uuid.eq(self.uuid))).execute(conn).map_res("Error deleting event")
        })
        .await
    }

    /// ##############
    /// Custom Queries
    pub async fn find_by_organization_uuid(
        org_uuid: &OrganizationId,
        start: &NaiveDateTime,
        end: &NaiveDateTime,
        before: Option<NaiveDateTime>,
        with_secrets_manager: bool,
        conn: &DbConn,
    ) -> Vec<Self> {
        conn.run(move |conn| {
            // Like upstream: up to `end` included, or with a continuation token only the events strictly before it
            let before = before.into_sql::<Nullable<Timestamp>>();
            event::table
                .filter(event::org_uuid.eq(org_uuid))
                .filter(event::event_date.ge(start))
                .filter(before.is_not_null().or(event::event_date.le(end)))
                .filter(before.is_null().or(event::event_date.nullable().lt(before)))
                .filter(
                    with_secrets_manager
                        .into_sql::<Bool>()
                        .or(event::event_type.lt(Self::SECRETS_MANAGER_TYPES.start))
                        .or(event::event_type.ge(Self::SECRETS_MANAGER_TYPES.end)),
                )
                .order_by(event::event_date.desc())
                .limit(Self::PAGE_SIZE)
                .load::<Self>(conn)
                .expect("Error filtering events")
        })
        .await
    }

    pub async fn count_by_org(org_uuid: &OrganizationId, conn: &DbConn) -> i64 {
        conn.run(move |conn| {
            event::table.filter(event::org_uuid.eq(org_uuid)).count().first::<i64>(conn).ok().unwrap_or(0)
        })
        .await
    }

    pub async fn find_by_org_and_member(
        org_uuid: &OrganizationId,
        member_uuid: &MembershipId,
        start: &NaiveDateTime,
        end: &NaiveDateTime,
        before: Option<NaiveDateTime>,
        with_secrets_manager: bool,
        conn: &DbConn,
    ) -> Vec<Self> {
        conn.run(move |conn| {
            // Like upstream: up to `end` included, or with a continuation token only the events strictly before it
            let before = before.into_sql::<Nullable<Timestamp>>();
            event::table
                .inner_join(
                    users_organizations::table
                        .on(users_organizations::uuid.eq(member_uuid).and(users_organizations::org_uuid.eq(org_uuid))),
                )
                .filter(event::org_uuid.eq(org_uuid))
                .filter(event::event_date.ge(start))
                .filter(before.is_not_null().or(event::event_date.le(end)))
                .filter(before.is_null().or(event::event_date.nullable().lt(before)))
                .filter(
                    event::act_user_uuid.eq(users_organizations::user_uuid.nullable()).or(
                        // Like upstream, Send events are only listed for whoever did them, so not the accesses to
                        // the member's own Sends
                        event::send_uuid.is_null().and(
                            event::org_user_uuid
                                .eq(member_uuid)
                                .or(event::user_uuid.eq(users_organizations::user_uuid.nullable())),
                        ),
                    ),
                )
                .select(event::all_columns)
                .filter(
                    with_secrets_manager
                        .into_sql::<Bool>()
                        .or(event::event_type.lt(Self::SECRETS_MANAGER_TYPES.start))
                        .or(event::event_type.ge(Self::SECRETS_MANAGER_TYPES.end)),
                )
                .order_by(event::event_date.desc())
                .limit(Self::PAGE_SIZE)
                .load::<Self>(conn)
                .expect("Error filtering events")
        })
        .await
    }

    pub async fn find_by_cipher_uuid(
        cipher_uuid: &CipherId,
        org_uuid: &OrganizationId,
        start: &NaiveDateTime,
        end: &NaiveDateTime,
        before: Option<NaiveDateTime>,
        with_secrets_manager: bool,
        conn: &DbConn,
    ) -> Vec<Self> {
        conn.run(move |conn| {
            // Like upstream: up to `end` included, or with a continuation token only the events strictly before it
            let before = before.into_sql::<Nullable<Timestamp>>();
            event::table
                .filter(event::cipher_uuid.eq(cipher_uuid))
                .filter(event::org_uuid.eq(org_uuid))
                .filter(event::event_date.ge(start))
                .filter(before.is_not_null().or(event::event_date.le(end)))
                .filter(before.is_null().or(event::event_date.nullable().lt(before)))
                .filter(
                    with_secrets_manager
                        .into_sql::<Bool>()
                        .or(event::event_type.lt(Self::SECRETS_MANAGER_TYPES.start))
                        .or(event::event_type.ge(Self::SECRETS_MANAGER_TYPES.end)),
                )
                .order_by(event::event_date.desc())
                .limit(Self::PAGE_SIZE)
                .load::<Self>(conn)
                .expect("Error filtering events")
        })
        .await
    }

    // Upstream SQL: https://github.com/bitwarden/server/blob/9c109b6b4/src/Sql/dbo/Dirt/Stored%20Procedures/Event_ReadPageBySendId.sql
    pub async fn find_by_org_and_send(
        org_uuid: &OrganizationId,
        send_uuid: &SendId,
        start: &NaiveDateTime,
        end: &NaiveDateTime,
        before: Option<NaiveDateTime>,
        conn: &DbConn,
    ) -> Vec<Self> {
        conn.run(move |conn| {
            // Like upstream: up to `end` included, or with a continuation token only the events strictly before it
            let before = before.into_sql::<Nullable<Timestamp>>();
            event::table
                .filter(event::send_uuid.eq(send_uuid))
                .filter(event::org_uuid.eq(org_uuid))
                .filter(event::event_date.ge(start))
                .filter(before.is_not_null().or(event::event_date.le(end)))
                .filter(before.is_null().or(event::event_date.nullable().lt(before)))
                .order_by(event::event_date.desc())
                .limit(Self::PAGE_SIZE)
                .load::<Self>(conn)
                .expect("Error filtering events")
        })
        .await
    }

    /// A page of the Secrets Manager events of the organization, the newest first and up to `end` included. Also returns
    /// where the next page goes on, if there are more.
    pub async fn find_secrets_manager_by_org(
        org_uuid: &OrganizationId,
        start: &NaiveDateTime,
        end: &NaiveDateTime,
        after: Option<EventPosition>,
        page_size: usize,
        conn: &DbConn,
    ) -> (Vec<Self>, Option<EventPosition>) {
        let mut events: Vec<Self> = conn
            .run(move |conn| {
                let events = event::table
                    .filter(event::org_uuid.eq(org_uuid))
                    .filter(event::event_type.ge(Self::SECRETS_MANAGER_TYPES.start))
                    .filter(event::event_type.lt(Self::SECRETS_MANAGER_TYPES.end))
                    .filter(event::event_date.ge(start))
                    .filter(event::event_date.le(end))
                    .order_by((event::event_date.desc(), event::uuid.desc()))
                    // One more than asked for tells whether there is another page
                    .limit(i64::try_from(page_size).unwrap_or(i64::MAX).saturating_add(1));
                match after {
                    Some(EventPosition {
                        date,
                        uuid,
                    }) => events
                        .filter(event::event_date.lt(date).or(event::event_date.eq(date).and(event::uuid.lt(uuid))))
                        .load(conn),
                    None => events.load(conn),
                }
                .expect("Error filtering events")
            })
            .await;
        let has_more = events.len() > page_size;
        events.truncate(page_size);
        let next = events.last().filter(|_| has_more).map(|last| EventPosition {
            date: last.event_date,
            uuid: last.uuid.clone(),
        });
        (events, next)
    }

    pub async fn clean_events(conn: &DbConn) -> EmptyResult {
        let Some(days_to_retain) = CONFIG.events_days_retain().filter(|&d| d != 0) else {
            return Ok(());
        };

        let Some(days_to_retain) = TimeDelta::try_days(i64::from(days_to_retain)) else {
            err!("Unable to calculate the event retention date, check 'EVENTS_DAYS_RETAIN'")
        };

        let Some(dt) = Utc::now().naive_utc().checked_sub_signed(days_to_retain) else {
            err!("Unable to calculate the event retention date, check 'EVENTS_DAYS_RETAIN'")
        };
        conn.run(move |conn| {
            diesel::delete(event::table.filter(event::event_date.lt(dt)))
                .execute(conn)
                .map_res("Error cleaning old events")
        })
        .await
    }
}

#[derive(Clone, Debug, DieselNewType, FromForm, Hash, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventId(String);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_positions_are_exact_and_others_are_refused() {
        // More precise than what the clients get to see
        let position = EventPosition {
            date: DateTime::from_timestamp(1_798_682_016, 1_234_567).unwrap().naive_utc(),
            uuid: EventId(crate::util::get_uuid()),
        };
        let token = position.to_token();
        assert_eq!(token, format!("1798682016.001234567_{}", position.uuid.0));
        assert_eq!(EventPosition::from_token(&token), Some(position.clone()));

        let uuid = &position.uuid.0;
        for broken in [
            "",
            "_",
            "2026-12-31T00:00:00.000000Z",
            "1798682016.001234567",
            "1798682016.001234567_",
            "1798682016.001234567_x",
            &format!("1798682016_{uuid}"),
            &format!("x.001234567_{uuid}"),
            &format!("1798682016.9999999999_{uuid}"),
            &format!("99999999999999999.001234567_{uuid}"),
            &format!("{token}x"),
        ] {
            assert_eq!(EventPosition::from_token(broken), None, "{broken}");
        }
    }

    #[test]
    fn a_machine_account_acts_or_is_managed() {
        let account = SmServiceAccountId::from("account".to_owned());
        let mut event = Event::new(EventType::SecretRetrieved as i32, None);
        assert_eq!(event.to_json()["serviceAccountId"], Value::Null);
        assert_eq!(event.to_json()["grantedServiceAccountId"], Value::Null);

        // It acts itself
        event.service_account_uuid = Some(account);
        assert_eq!(event.to_json()["serviceAccountId"], "account");
        assert_eq!(event.to_json()["grantedServiceAccountId"], Value::Null);

        // A person manages it
        event.act_user_uuid = Some("user".to_owned().into());
        assert_eq!(event.to_json()["actingUserId"], "user");
        assert_eq!(event.to_json()["serviceAccountId"], "account");
        assert_eq!(event.to_json()["grantedServiceAccountId"], "account");
    }
}
