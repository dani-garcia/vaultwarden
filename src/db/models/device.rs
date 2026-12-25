use chrono::{NaiveDateTime, Utc};
use data_encoding::BASE64URL;
use derive_more::{Display, From};
use diesel::{
    prelude::*,
    result::{DatabaseErrorKind, Error as DieselError},
};
use serde_json::Value;

use crate::{
    api::{ApiResult, EmptyResult},
    crypto,
    db::{DbConn, schema::devices},
    error::MapResult,
    util::{format_date, get_uuid},
};
use macros::{IdFromParam, UuidFromParam};

use super::{AuthRequest, UserId};

// No `AsChangeset`, so that a copy read earlier can't be written back as a whole, see `save`
#[derive(Identifiable, Queryable, Insertable)]
#[diesel(table_name = devices)]
#[diesel(primary_key(uuid, user_uuid))]
pub struct Device {
    pub uuid: DeviceId,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,

    pub user_uuid: UserId,

    pub name: String,
    pub atype: i32, // https://github.com/bitwarden/server/blob/8d547dcc280babab70dd4a3c94ced6a34b12dfbf/src/Core/Enums/DeviceType.cs
    pub push_uuid: Option<PushId>,
    pub push_token: Option<String>,

    pub refresh_token: String,
    pub twofactor_remember: Option<String>,

    /// Device private key encrypted with the device key (trusted-device / TDE).
    pub encrypted_private_key: Option<String>,
    /// Device public key encrypted with the user key.
    pub encrypted_public_key: Option<String>,
    /// User symmetric key encrypted with the device public key.
    pub encrypted_user_key: Option<String>,

    /// False once the user removed the device. Like upstream, it is only missing in the list of devices then.
    pub active: bool,
}

/// Local methods
impl Device {
    pub fn new(uuid: DeviceId, user_uuid: UserId, name: String, atype: i32) -> Self {
        let now = Utc::now().naive_utc();

        Self {
            uuid,
            created_at: now,
            updated_at: now,

            user_uuid,
            name,
            atype,

            push_uuid: Some(PushId(get_uuid())),
            push_token: None,
            refresh_token: Self::generate_refresh_token(),
            twofactor_remember: None,

            encrypted_private_key: None,
            encrypted_public_key: None,
            encrypted_user_key: None,

            active: true,
        }
    }

    #[inline(always)]
    pub fn generate_refresh_token() -> String {
        crypto::encode_random_bytes::<64>(&BASE64URL)
    }

    /// The last time this device logged in or refreshed its token, Bitwarden's `LastActivityDate`. The clients
    /// show it as "Recently active" and sort the device list by it. `updated_at` is set when the device is created,
    /// on every login and token refresh, and when the device registers a push token, so it serves as the same
    /// timestamp, as it already does for the admin panel's "Last active".
    ///
    /// Ref: <https://github.com/bitwarden/server/blob/main/src/Api/Models/Response/DeviceResponseModel.cs>
    pub fn last_activity_date(&self) -> String {
        format_date(&self.updated_at)
    }

    /// Matches upstream `DeviceExtensions.IsTrusted` / device list responses.
    pub fn is_trusted(&self) -> bool {
        self.encrypted_user_key.is_some() && self.encrypted_public_key.is_some() && self.encrypted_private_key.is_some()
    }

    pub fn to_json(&self) -> Value {
        json!({
            "id": self.uuid,
            "name": self.name,
            "type": self.atype,
            "identifier": self.uuid,
            "creationDate": format_date(&self.created_at),
            "lastActivityDate": self.last_activity_date(),
            "isTrusted": self.is_trusted(),
            "encryptedUserKey": Self::enc_string_json(self.encrypted_user_key.as_ref()),
            "encryptedPublicKey": Self::enc_string_json(self.encrypted_public_key.as_ref()),
            "object":"device"
        })
    }

    fn enc_string_json(v: Option<&String>) -> Value {
        match v {
            Some(s) if !s.is_empty() => Value::String(s.clone()),
            _ => Value::Null,
        }
    }

    pub fn refresh_twofactor_remember(&mut self) -> String {
        use crate::auth::{encode_jwt, generate_2fa_remember_claims};

        let two_factor_remember_claim = generate_2fa_remember_claims(self.uuid.clone(), self.user_uuid.clone());
        let two_factor_remember_string = encode_jwt(&two_factor_remember_claim);
        self.twofactor_remember = Some(two_factor_remember_string.clone());

        two_factor_remember_string
    }

    pub fn delete_twofactor_remember(&mut self) {
        self.twofactor_remember = None;
    }

    // This rely on the fact we only update the device after a successful login
    pub fn is_new(&self) -> bool {
        self.created_at == self.updated_at
    }

    pub fn is_push_device(&self) -> bool {
        matches!(DeviceType::from_i32(self.atype), DeviceType::Android | DeviceType::Ios)
    }

    pub fn is_cli(&self) -> bool {
        matches!(DeviceType::from_i32(self.atype), DeviceType::WindowsCLI | DeviceType::MacOsCLI | DeviceType::LinuxCLI)
    }

    pub fn is_mobile(&self) -> bool {
        matches!(DeviceType::from_i32(self.atype), DeviceType::Android | DeviceType::Ios | DeviceType::AndroidAmazon)
    }

    pub fn is_browser(&self) -> bool {
        matches!(
            DeviceType::from_i32(self.atype),
            DeviceType::ChromeBrowser
                | DeviceType::DuckDuckGoBrowser
                | DeviceType::EdgeBrowser
                | DeviceType::FirefoxBrowser
                | DeviceType::IEBrowser
                | DeviceType::OperaBrowser
                | DeviceType::SafariBrowser
                | DeviceType::UnknownBrowser
                | DeviceType::VivaldiBrowser
        )
    }

    pub fn is_desktop(&self) -> bool {
        matches!(
            DeviceType::from_i32(self.atype),
            DeviceType::WindowsDesktop | DeviceType::MacOsDesktop | DeviceType::LinuxDesktop | DeviceType::Uwp
        )
    }

    pub fn is_extension(&self) -> bool {
        matches!(
            DeviceType::from_i32(self.atype),
            DeviceType::ChromeExtension
                | DeviceType::EdgeExtension
                | DeviceType::FirefoxExtension
                | DeviceType::OperaExtension
                | DeviceType::SafariExtension
                | DeviceType::VivaldiExtension
        )
    }

    // https://github.com/bitwarden/server/blob/v2026.4.2/src/Identity/Utilities/LoginApprovingClientTypes.cs
    pub fn can_approve_trusted_login(&self) -> bool {
        self.is_browser() || self.is_extension() || self.is_desktop() || self.is_mobile()
    }
}

pub struct DeviceWithAuthRequest {
    pub device: Device,
    pub pending_auth_request: Option<AuthRequest>,
}

impl DeviceWithAuthRequest {
    pub fn to_json(&self) -> Value {
        let auth_request = match &self.pending_auth_request {
            Some(auth_request) => auth_request.to_json_for_pending_device(),
            None => Value::Null,
        };
        json!({
            "id": self.device.uuid,
            "name": self.device.name,
            "type": self.device.atype,
            "identifier": self.device.uuid,
            "creationDate": format_date(&self.device.created_at),
            "lastActivityDate": self.device.last_activity_date(),
            "devicePendingAuthRequest": auth_request,
            "isTrusted": self.device.is_trusted(),
            "encryptedPublicKey": Device::enc_string_json(self.device.encrypted_public_key.as_ref()),
            "encryptedUserKey": Device::enc_string_json(self.device.encrypted_user_key.as_ref()),
            "object": "device",
        })
    }

    pub fn from(c: Device, a: Option<AuthRequest>) -> Self {
        Self {
            device: c,
            pending_auth_request: a,
        }
    }
}

/// Database methods
impl Device {
    /// Inserts a new device. Returns false if another login of the user inserted it meanwhile.
    pub async fn create(&self, conn: &DbConn) -> ApiResult<bool> {
        let tries = conn.max_tries(10);
        conn.run(move |conn| {
            crate::util::retry(
                || match diesel::insert_into(devices::table).values(self).execute(conn) {
                    Err(DieselError::DatabaseError(DatabaseErrorKind::UniqueViolation, _)) => Ok(false),
                    inserted => inserted.map(|_| true),
                },
                tries,
            )
            .map_res("Error saving device")
        })
        .await
    }

    /// Saves the last activity and the push registration, but only while the device still has the session this copy
    /// was read with. A security stamp change replaces the refresh token, and writing back the whole copy would undo
    /// that, restore the trust keys the device lost meanwhile, or list it again after it was removed.
    pub async fn save(&mut self, conn: &DbConn) -> EmptyResult {
        self.updated_at = Utc::now().naive_utc();

        let device = &*self;
        let tries = conn.max_tries(10);
        let updated: usize = conn
            .run(move |conn| {
                crate::util::retry(
                    || {
                        diesel::update(devices::table)
                            .filter(devices::uuid.eq(&device.uuid))
                            .filter(devices::user_uuid.eq(&device.user_uuid))
                            .filter(devices::refresh_token.eq(&device.refresh_token))
                            .set((
                                devices::updated_at.eq(device.updated_at),
                                devices::push_uuid.eq(&device.push_uuid),
                                devices::push_token.eq(&device.push_token),
                            ))
                            .execute(conn)
                    },
                    tries,
                )
                .map_res("Error saving device")
            })
            .await?;

        if updated == 0 {
            err!("The session of this device has ended", format!("Device {} has no such session", self.uuid))
        }
        Ok(())
    }

    /// Saves the remembered 2FA token, which `save` leaves alone, under the same condition.
    pub async fn save_twofactor_remember(&self, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::update(devices::table)
                .filter(devices::uuid.eq(&self.uuid))
                .filter(devices::user_uuid.eq(&self.user_uuid))
                .filter(devices::refresh_token.eq(&self.refresh_token))
                .set(devices::twofactor_remember.eq(&self.twofactor_remember))
                .execute(conn)
                .map_res("Error saving two factor remember token")
        })
        .await
    }

    /// Saves the trust keys. Returns false if the device was deleted meanwhile.
    pub async fn save_trust_keys(&self, conn: &DbConn) -> ApiResult<bool> {
        conn.run(move |conn| {
            diesel::update(devices::table)
                .filter(devices::uuid.eq(&self.uuid))
                .filter(devices::user_uuid.eq(&self.user_uuid))
                .set((
                    devices::encrypted_private_key.eq(&self.encrypted_private_key),
                    devices::encrypted_public_key.eq(&self.encrypted_public_key),
                    devices::encrypted_user_key.eq(&self.encrypted_user_key),
                ))
                .execute(conn)
                .map(|updated| updated == 1)
                .map_res("Error saving device keys")
        })
        .await
    }

    /// Replaces the keys a rotation wrapped anew, unless the device lost its trust meanwhile.
    pub async fn rotate_trust_keys(&self, user_key: &str, public_key: &str, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::update(devices::table)
                .filter(devices::uuid.eq(&self.uuid))
                .filter(devices::user_uuid.eq(&self.user_uuid))
                .filter(devices::encrypted_user_key.is_not_null())
                .set((devices::encrypted_user_key.eq(user_key), devices::encrypted_public_key.eq(public_key)))
                .execute(conn)
                .map_res("Error rotating device keys")
        })
        .await
    }

    /// Drops the trust keys of a device. Returns false if the user has no such device.
    pub async fn untrust(uuid: &DeviceId, user_uuid: &UserId, conn: &DbConn) -> ApiResult<bool> {
        conn.run(move |conn| {
            diesel::update(devices::table)
                .filter(devices::uuid.eq(uuid))
                .filter(devices::user_uuid.eq(user_uuid))
                .set((
                    devices::encrypted_private_key.eq::<Option<String>>(None),
                    devices::encrypted_public_key.eq::<Option<String>>(None),
                    devices::encrypted_user_key.eq::<Option<String>>(None),
                ))
                .execute(conn)
                .map(|updated| updated == 1)
                .map_res("Error removing device keys")
        })
        .await
    }

    /// Takes the device out of the list and ends its trust. Without the push token it registers for push notifications
    /// again when it reports the token the next time, as upstream always does then.
    pub async fn deactivate(&self, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::update(devices::table)
                .filter(devices::uuid.eq(&self.uuid))
                .filter(devices::user_uuid.eq(&self.user_uuid))
                .set((
                    devices::active.eq(false),
                    devices::push_token.eq::<Option<String>>(None),
                    devices::encrypted_private_key.eq::<Option<String>>(None),
                    devices::encrypted_public_key.eq::<Option<String>>(None),
                    devices::encrypted_user_key.eq::<Option<String>>(None),
                ))
                .execute(conn)
                .map_res("Error deactivating device")
        })
        .await
    }

    pub async fn delete_all_by_user(user_uuid: &UserId, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::delete(devices::table.filter(devices::user_uuid.eq(user_uuid)))
                .execute(conn)
                .map_res("Error removing devices for user")
        })
        .await
    }

    pub async fn find_by_uuid_and_user(uuid: &DeviceId, user_uuid: &UserId, conn: &DbConn) -> Option<Self> {
        conn.run(move |conn| {
            devices::table
                .filter(devices::uuid.eq(uuid))
                .filter(devices::user_uuid.eq(user_uuid))
                .first::<Self>(conn)
                .ok()
        })
        .await
    }

    pub async fn find_with_auth_request_by_user(user_uuid: &UserId, conn: &DbConn) -> Vec<DeviceWithAuthRequest> {
        let devices = Self::find_by_user(user_uuid, conn).await;
        let mut result = Vec::new();
        for device in devices {
            let auth_request = AuthRequest::find_by_user_and_requested_device(user_uuid, &device.uuid, conn).await;
            result.push(DeviceWithAuthRequest::from(device, auth_request));
        }
        result
    }

    pub async fn find_by_user(user_uuid: &UserId, conn: &DbConn) -> Vec<Self> {
        conn.run(move |conn| {
            devices::table.filter(devices::user_uuid.eq(user_uuid)).load::<Self>(conn).expect("Error loading devices")
        })
        .await
    }

    pub async fn find_by_uuid(uuid: &DeviceId, conn: &DbConn) -> Option<Self> {
        conn.run(move |conn| devices::table.filter(devices::uuid.eq(uuid)).first::<Self>(conn).ok()).await
    }

    pub async fn clear_push_token_by_uuid(uuid: &DeviceId, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::update(devices::table)
                .filter(devices::uuid.eq(uuid))
                .set(devices::push_token.eq::<Option<String>>(None))
                .execute(conn)
                .map_res("Error removing push token")
        })
        .await
    }
    pub async fn find_by_refresh_token(refresh_token: &str, conn: &DbConn) -> Option<Self> {
        conn.run(move |conn| devices::table.filter(devices::refresh_token.eq(refresh_token)).first::<Self>(conn).ok())
            .await
    }

    pub async fn find_latest_active_by_user(user_uuid: &UserId, conn: &DbConn) -> Option<Self> {
        conn.run(move |conn| {
            devices::table
                .filter(devices::user_uuid.eq(user_uuid))
                .order(devices::updated_at.desc())
                .first::<Self>(conn)
                .ok()
        })
        .await
    }

    pub async fn find_last_active_by_all_users(conn: &DbConn) -> Vec<(UserId, Option<NaiveDateTime>)> {
        conn.run(move |conn| {
            devices::table
                .group_by(devices::user_uuid)
                .select((devices::user_uuid, diesel::dsl::max(devices::updated_at)))
                .load::<(UserId, Option<NaiveDateTime>)>(conn)
                .unwrap_or_default()
        })
        .await
    }

    pub async fn find_push_devices_by_user(user_uuid: &UserId, conn: &DbConn) -> Vec<Self> {
        conn.run(move |conn| {
            devices::table
                .filter(devices::user_uuid.eq(user_uuid))
                .filter(devices::push_token.is_not_null())
                .load::<Self>(conn)
                .expect("Error loading push devices")
        })
        .await
    }

    pub async fn check_user_has_push_device(user_uuid: &UserId, conn: &DbConn) -> bool {
        conn.run(move |conn| {
            devices::table
                .filter(devices::user_uuid.eq(user_uuid))
                .filter(devices::push_token.is_not_null())
                .count()
                .first::<i64>(conn)
                .ok()
                .unwrap_or(0)
                != 0
        })
        .await
    }

    pub async fn rotate_refresh_tokens_by_user(user_uuid: &UserId, conn: &DbConn) -> EmptyResult {
        // Generate a new token per device.
        // We cannot do a single UPDATE with one value because each device needs a unique token.
        let devices = Self::find_by_user(user_uuid, conn).await;
        conn.run(move |conn| {
            for device in devices {
                let _: () = diesel::update(devices::table)
                    .filter(devices::uuid.eq(device.uuid))
                    .filter(devices::user_uuid.eq(device.user_uuid))
                    .set((
                        devices::refresh_token.eq(Self::generate_refresh_token()),
                        devices::twofactor_remember.eq::<Option<String>>(None),
                    ))
                    .execute(conn)
                    .map_res("Error rotating refresh token")?;
            }
            Ok(())
        })
        .await
    }

    pub async fn clear_twofactor_remember_by_user(user_uuid: &UserId, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::update(devices::table)
                .filter(devices::user_uuid.eq(user_uuid))
                .set(devices::twofactor_remember.eq::<Option<String>>(None))
                .execute(conn)
                .map_res("Error removing two factor remember tokens")
        })
        .await
    }
}

#[derive(Display)]
pub enum DeviceType {
    #[display("Android")]
    Android = 0,
    #[display("iOS")]
    Ios = 1,
    #[display("Chrome Extension")]
    ChromeExtension = 2,
    #[display("Firefox Extension")]
    FirefoxExtension = 3,
    #[display("Opera Extension")]
    OperaExtension = 4,
    #[display("Edge Extension")]
    EdgeExtension = 5,
    #[display("Windows")]
    WindowsDesktop = 6,
    #[display("macOS")]
    MacOsDesktop = 7,
    #[display("Linux")]
    LinuxDesktop = 8,
    #[display("Chrome")]
    ChromeBrowser = 9,
    #[display("Firefox")]
    FirefoxBrowser = 10,
    #[display("Opera")]
    OperaBrowser = 11,
    #[display("Edge")]
    EdgeBrowser = 12,
    #[display("Internet Explorer")]
    IEBrowser = 13,
    #[display("Unknown Browser")]
    UnknownBrowser = 14,
    #[display("Android")]
    AndroidAmazon = 15,
    #[display("UWP")]
    Uwp = 16,
    #[display("Safari")]
    SafariBrowser = 17,
    #[display("Vivaldi")]
    VivaldiBrowser = 18,
    #[display("Vivaldi Extension")]
    VivaldiExtension = 19,
    #[display("Safari Extension")]
    SafariExtension = 20,
    #[display("SDK")]
    Sdk = 21,
    #[display("Server")]
    Server = 22,
    #[display("Windows CLI")]
    WindowsCLI = 23,
    #[display("macOS CLI")]
    MacOsCLI = 24,
    #[display("Linux CLI")]
    LinuxCLI = 25,
    #[display("DuckDuckGo")]
    DuckDuckGoBrowser = 26,
}

impl DeviceType {
    #[expect(clippy::match_same_arms, reason = "Specifically define 14 and have a fallback for new types")]
    pub fn from_i32(value: i32) -> Self {
        match value {
            0 => Self::Android,
            1 => Self::Ios,
            2 => Self::ChromeExtension,
            3 => Self::FirefoxExtension,
            4 => Self::OperaExtension,
            5 => Self::EdgeExtension,
            6 => Self::WindowsDesktop,
            7 => Self::MacOsDesktop,
            8 => Self::LinuxDesktop,
            9 => Self::ChromeBrowser,
            10 => Self::FirefoxBrowser,
            11 => Self::OperaBrowser,
            12 => Self::EdgeBrowser,
            13 => Self::IEBrowser,
            14 => Self::UnknownBrowser,
            15 => Self::AndroidAmazon,
            16 => Self::Uwp,
            17 => Self::SafariBrowser,
            18 => Self::VivaldiBrowser,
            19 => Self::VivaldiExtension,
            20 => Self::SafariExtension,
            21 => Self::Sdk,
            22 => Self::Server,
            23 => Self::WindowsCLI,
            24 => Self::MacOsCLI,
            25 => Self::LinuxCLI,
            26 => Self::DuckDuckGoBrowser,
            _ => Self::UnknownBrowser,
        }
    }
}

#[derive(
    Clone, Debug, DieselNewType, Display, From, FromForm, Hash, PartialEq, Eq, Serialize, Deserialize, IdFromParam,
)]
pub struct DeviceId(String);

#[derive(Clone, Debug, DieselNewType, Display, From, FromForm, Serialize, Deserialize, UuidFromParam)]
pub struct PushId(pub String);

#[cfg(all(test, sqlite))]
mod tests {
    use super::*;
    use crate::db::{models::User, test_db};

    #[test]
    fn a_stale_copy_restores_neither_the_trust_nor_the_session() {
        test_db::run(async |db| {
            let conn = db.conn();
            let mut user = User::new("user@example.com", None);
            user.save(&conn).await.unwrap();
            let mut stale = Device::new(DeviceId(get_uuid()), user.uuid.clone(), String::from("Device"), 9);
            stale.encrypted_private_key = Some(String::from("private"));
            stale.encrypted_public_key = Some(String::from("public"));
            stale.encrypted_user_key = Some(String::from("user"));
            assert!(stale.create(&conn).await.unwrap());
            let id = stale.uuid.clone();
            let stored = async || Device::find_by_uuid_and_user(&id, &user.uuid, &conn).await.unwrap();

            assert!(Device::untrust(&id, &user.uuid, &conn).await.unwrap());
            stale.save(&conn).await.unwrap();
            assert!(!stored().await.is_trusted());

            Device::rotate_refresh_tokens_by_user(&user.uuid, &conn).await.unwrap();
            assert!(stale.save(&conn).await.is_err());
            assert_ne!(stored().await.refresh_token, stale.refresh_token);
        });
    }
}
