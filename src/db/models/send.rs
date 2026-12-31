use std::path::Path;

use chrono::{DateTime, NaiveDateTime, TimeDelta, Utc};
use data_encoding::BASE64URL_NOPAD;
use derive_more::{AsRef, Deref, Display, From};
use diesel::prelude::*;
use macros::{IdFromParam, UuidFromParam};
use serde_json::Value;
use serde_repr::Deserialize_repr;
use uuid::Uuid;

use crate::{
    CONFIG,
    api::EmptyResult,
    config::{PathType, item_sharing_enabled},
    db::{
        DbConn, DbPool,
        schema::{ciphers, sends, sends_otp},
    },
    error::MapResult,
    util::{LowerCase, NumberOrString, format_date},
};

use super::{Cipher, CipherId, User, UserId};

#[derive(Identifiable, Queryable, Insertable, AsChangeset, Selectable)]
#[diesel(table_name = sends)]
#[diesel(treat_none_as_null = true)]
#[diesel(primary_key(uuid))]
pub struct Send {
    pub uuid: SendId,

    pub user_uuid: UserId,

    pub name: String,
    pub notes: Option<String>,

    pub atype: i32,
    pub auth_type: i32,
    pub data: String,
    pub akey: String,
    pub password_hash: Option<Vec<u8>>,
    password_salt: Option<Vec<u8>>,
    password_iter: Option<i32>,

    pub max_access_count: Option<i32>,
    pub access_count: i32,
    pub emails: Option<String>,

    pub creation_date: NaiveDateTime,
    pub revision_date: NaiveDateTime,
    pub expiration_date: Option<NaiveDateTime>,
    pub deletion_date: NaiveDateTime,

    pub disabled: bool,
    pub hide_email: bool,
}

#[derive(Copy, Clone, Deserialize_repr, PartialEq, Eq, num_derive::FromPrimitive)]
#[repr(u8)]
pub enum SendType {
    Text = 0,
    File = 1,
    // A copy of a vault item
    Item = 2,
}

/// The data of an Item Send. The clients encrypt the item as a whole into `data`.
///
/// https://github.com/bitwarden/server/blob/main/src/Api/Tools/Models/SendDataModel.cs
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SendItemData {
    encryption_version: i32,
    pub data: String,
    pub metadata: SendItemMetadata,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SendItemMetadata {
    pub item_id: CipherId,
    folder_name: Option<String>,
    collection_names: Option<Vec<String>>,
    organization_name: Option<String>,
    creation_date: Option<DateTime<Utc>>,
    revision_date: Option<DateTime<Utc>>,
}

#[derive(Copy, Clone, Deserialize_repr, Eq, PartialEq, num_derive::FromPrimitive)]
#[repr(u8)]
pub enum SendAuthType {
    // Send requires email OTP verification
    Email = 0,
    // Send requires a password
    Password = 1,
    // Send requires no auth
    None = 2,
}

impl Send {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        atype: SendType,
        auth_type: SendAuthType,
        user_uuid: UserId,
        name: String,
        notes: Option<String>,
        data: String,
        akey: String,
        max_access_count: Option<i32>,
        emails: Option<String>,
        expiration_date: Option<NaiveDateTime>,
        deletion_date: NaiveDateTime,
        disabled: bool,
        hide_email: bool,
    ) -> Self {
        let now = Utc::now().naive_utc();

        Self {
            uuid: SendId::from(crate::util::get_uuid()),
            user_uuid,
            name,
            notes,
            atype: atype as i32,
            auth_type: auth_type as i32,
            data,
            akey,
            password_hash: None,
            password_salt: None,
            password_iter: None,

            max_access_count,
            access_count: 0,
            emails: emails.map(|e| e.trim().to_lowercase()).filter(|e| !e.is_empty()),

            creation_date: now,
            revision_date: now,
            expiration_date,
            deletion_date,

            disabled,
            hide_email,
        }
    }

    pub fn set_password(&mut self, password: Option<&str>) {
        const PASSWORD_ITER: i32 = 100_000;

        if let Some(password) = password {
            self.password_iter = Some(PASSWORD_ITER);
            let salt = crate::crypto::get_random_bytes::<64>().to_vec();
            let hash = crate::crypto::hash_password(password.as_bytes(), &salt, PASSWORD_ITER as u32);
            self.password_salt = Some(salt);
            self.password_hash = Some(hash);
        } else {
            self.password_iter = None;
            self.password_salt = None;
            self.password_hash = None;
        }
    }

    pub fn check_password(&self, password: &str) -> bool {
        match (&self.password_hash, &self.password_salt, self.password_iter) {
            (Some(hash), Some(salt), Some(iter)) => {
                crate::crypto::verify_password_hash(password.as_bytes(), salt, hash, iter.cast_unsigned())
            }
            _ => false,
        }
    }

    pub async fn creator_identifier(&self, conn: &DbConn) -> Option<String> {
        if !self.hide_email
            && let Some(user) = User::find_by_uuid(&self.user_uuid, conn).await
        {
            Some(user.email)
        } else {
            None
        }
    }

    /// The vault item an Item Send is a copy of.
    pub fn item_id(&self) -> Option<CipherId> {
        if self.atype != SendType::Item as i32 {
            return None;
        }
        serde_json::from_str::<SendItemData>(&self.data).ok().map(|data| data.metadata.item_id)
    }

    /// An Item Send can only be opened while item sharing is enabled and, like upstream, its item exists. An item
    /// in the trash still does. Always true for the other types.
    pub async fn is_item_available(&self, conn: &DbConn) -> bool {
        if self.atype != SendType::Item as i32 {
            return true;
        }
        match self.item_id() {
            Some(item_id) if item_sharing_enabled() => Cipher::find_by_uuid(&item_id, conn).await.is_some(),
            _ => false,
        }
    }

    fn access_id(&self) -> String {
        BASE64URL_NOPAD.encode(Uuid::parse_str(&self.uuid).unwrap_or_default().as_bytes())
    }

    pub fn to_json(&self) -> Value {
        let mut data = serde_json::from_str::<LowerCase<Value>>(&self.data).map_or_default(|d| d.data);

        // Mobile clients expect size to be a string instead of a number
        if let Some(size) = data.get("size").and_then(Value::as_i64) {
            data["size"] = Value::String(size.to_string());
        }

        json!({
            "id": self.uuid,
            "accessId": self.access_id(),
            "type": self.atype,

            "name": self.name,
            "notes": self.notes,
            "text": (self.atype == SendType::Text as i32).then_some(&data),
            "file": (self.atype == SendType::File as i32).then_some(&data),
            "data": (self.atype == SendType::Item as i32).then_some(&data),

            "key": self.akey,
            "maxAccessCount": self.max_access_count,
            "accessCount": self.access_count,
            "password": self.password_hash.as_deref().map(|h| BASE64URL_NOPAD.encode(h)),
            "authType": self.auth_type,
            "disabled": self.disabled,
            "hideEmail": self.hide_email,
            "emails": self.emails,

            "revisionDate": format_date(&self.revision_date),
            "expirationDate": self.expiration_date.as_ref().map(format_date),
            "deletionDate": format_date(&self.deletion_date),
            "object": "send",
        })
    }

    pub async fn to_json_access(&self, conn: &DbConn) -> Value {
        let mut data = serde_json::from_str::<LowerCase<Value>>(&self.data).map_or_default(|d| d.data);

        // Mobile clients expect size to be a string instead of a number
        if let Some(size) = data.get("size").and_then(Value::as_i64) {
            data["size"] = Value::String(size.to_string());
        }

        json!({
            "id": self.access_id(),
            "type": self.atype,

            "name": self.name,
            "text": (self.atype == SendType::Text as i32).then_some(&data),
            "file": (self.atype == SendType::File as i32).then_some(&data),
            "data": (self.atype == SendType::Item as i32).then_some(&data),

            "expirationDate": self.expiration_date.as_ref().map(format_date),
            "creatorIdentifier": self.creator_identifier(conn).await,
            "object": "send-access",
        })
    }
}

impl Send {
    pub async fn save(&mut self, conn: &DbConn) -> EmptyResult {
        self.update_users_revision(conn).await;
        self.revision_date = Utc::now().naive_utc();

        db_run! { conn:
            mysql {
                diesel::insert_into(sends::table)
                    .values(&*self)
                    .on_conflict(diesel::dsl::DuplicatedKeys)
                    .do_update()
                    .set(&*self)
                    .execute(conn)
                    .map_res("Error saving send")
            }
            postgresql, sqlite {
                diesel::insert_into(sends::table)
                    .values(&*self)
                    .on_conflict(sends::uuid)
                    .do_update()
                    .set(&*self)
                    .execute(conn)
                    .map_res("Error saving send")
            }
        }
    }

    /// Registers an access, incrementing `access_count` only while below `max_access_count`.
    /// Returns false when the limit was already reached. The check and the increment are a single
    /// statement, otherwise concurrent accesses can both pass the check and exceed the limit.
    pub async fn register_access(&mut self, conn: &DbConn) -> Result<bool, crate::Error> {
        self.update_users_revision(conn).await;

        let revision_date = Utc::now().naive_utc();
        let uuid = self.uuid.clone();
        let updated = conn
            .run(move |conn| {
                diesel::update(sends::table)
                    .filter(sends::uuid.eq(uuid))
                    .filter(
                        sends::max_access_count
                            .is_null()
                            .or(sends::access_count.nullable().lt(sends::max_access_count)),
                    )
                    .set((sends::access_count.eq(sends::access_count + 1), sends::revision_date.eq(revision_date)))
                    .execute(conn)
            })
            .await?;

        if updated == 0 {
            return Ok(false);
        }

        self.access_count += 1;
        self.revision_date = revision_date;
        Ok(true)
    }

    /// Whether the Send is currently within its validity window: not disabled, not past its
    /// expiration date, and not past its deletion date. Does not consider `max_access_count`
    /// (counted on each access) or the password.
    pub fn is_accessible(&self) -> bool {
        let now = Utc::now().naive_utc();
        if self.disabled {
            return false;
        }
        if let Some(expiration) = self.expiration_date
            && now >= expiration
        {
            return false;
        }
        now < self.deletion_date
    }

    pub async fn delete(&self, conn: &DbConn) -> EmptyResult {
        self.update_users_revision(conn).await;

        if self.atype == SendType::File as i32 {
            let operator = CONFIG.opendal_operator_for_path_type(&PathType::Sends)?;
            operator.delete_with(&format!("{}/", self.uuid)).recursive(true).await.ok();
        }

        SendOTP::delete_all_by_send(&self.uuid, conn).await?;

        conn.run(move |conn| {
            diesel::delete(sends::table.filter(sends::uuid.eq(&self.uuid))).execute(conn).map_res("Error deleting send")
        })
        .await
    }

    pub async fn update_users_revision(&self, conn: &DbConn) -> Vec<UserId> {
        User::update_uuid_revision(&self.user_uuid, conn).await;
        vec![self.user_uuid.clone()]
    }

    pub async fn delete_all_by_user(user_uuid: &UserId, conn: &DbConn) -> EmptyResult {
        for send in Self::find_by_user(user_uuid, conn).await {
            send.delete(conn).await?;
        }
        Ok(())
    }

    pub async fn find_by_uuid(uuid: &SendId, conn: &DbConn) -> Option<Self> {
        conn.run(move |conn| sends::table.filter(sends::uuid.eq(uuid)).first::<Self>(conn).ok()).await
    }

    pub async fn find_by_uuid_and_user(uuid: &SendId, user_uuid: &UserId, conn: &DbConn) -> Option<Self> {
        conn.run(move |conn| {
            sends::table.filter(sends::uuid.eq(uuid)).filter(sends::user_uuid.eq(user_uuid)).first::<Self>(conn).ok()
        })
        .await
    }

    pub async fn find_by_user(user_uuid: &UserId, conn: &DbConn) -> Vec<Self> {
        conn.run(move |conn| {
            sends::table.filter(sends::user_uuid.eq(user_uuid)).load::<Self>(conn).expect("Error loading sends")
        })
        .await
    }

    pub async fn size_by_user(user_uuid: &UserId, conn: &DbConn) -> Option<i64> {
        #[derive(serde::Deserialize)]
        struct FileData {
            size: NumberOrString,
        }

        let sends = Self::find_by_user(user_uuid, conn).await;
        let mut total: i64 = 0;
        for send in sends {
            if send.atype == SendType::File as i32
                && let Ok(size) =
                    serde_json::from_str::<FileData>(&send.data).map_err(Into::into).and_then(|d| d.size.into_i64())
            {
                total = total.checked_add(size)?;
            }
        }

        Some(total)
    }

    pub async fn find_by_past_deletion_date(conn: &DbConn) -> Vec<Self> {
        let now = Utc::now().naive_utc();
        conn.run(move |conn| {
            sends::table.filter(sends::deletion_date.lt(now)).load::<Self>(conn).expect("Error loading sends")
        })
        .await
    }

    /// The Item Sends whose item was permanently deleted. Loads them one by one, as each can hold a whole item.
    pub async fn find_by_deleted_item(conn: &DbConn) -> Vec<Self> {
        conn.run(move |conn| {
            let ids = sends::table
                .filter(sends::atype.eq(SendType::Item as i32))
                .select(sends::uuid)
                .load::<SendId>(conn)
                .expect("Error loading sends");
            ids.into_iter()
                .filter_map(|id| {
                    let send = sends::table.filter(sends::uuid.eq(id)).first::<Self>(conn).ok()?;
                    let item_id = send.item_id()?;
                    let exists = diesel::select(diesel::dsl::exists(ciphers::table.filter(ciphers::uuid.eq(item_id))))
                        .get_result::<bool>(conn)
                        .expect("Error checking the item of a send");
                    (!exists).then_some(send)
                })
                .collect()
        })
        .await
    }
}

#[derive(
    Clone,
    Debug,
    AsRef,
    Deref,
    DieselNewType,
    Display,
    From,
    FromForm,
    Hash,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    UuidFromParam,
)]
pub struct SendId(String);

impl AsRef<Path> for SendId {
    #[inline]
    fn as_ref(&self) -> &Path {
        Path::new(&self.0)
    }
}

#[derive(
    Clone, Debug, AsRef, Deref, Display, From, FromForm, Hash, PartialEq, Eq, Serialize, Deserialize, IdFromParam,
)]
pub struct SendFileId(String);

impl AsRef<Path> for SendFileId {
    #[inline]
    fn as_ref(&self) -> &Path {
        Path::new(&self.0)
    }
}

#[derive(Identifiable, Queryable, Insertable, AsChangeset, Selectable)]
#[diesel(table_name = sends_otp)]
#[diesel(treat_none_as_null = true)]
#[diesel(primary_key(send_uuid, email))]
pub struct SendOTP {
    pub send_uuid: SendId,
    pub email: String,

    pub code: String,

    pub creation_date: NaiveDateTime,
    pub revision_date: NaiveDateTime,
    pub expiration_date: NaiveDateTime,
}

impl SendOTP {
    pub fn new(send_id: SendId, email: &str, code: String) -> Self {
        let now = Utc::now().naive_utc();

        Self {
            send_uuid: send_id,
            email: email.to_lowercase(),
            code,
            creation_date: now,
            revision_date: now,
            expiration_date: now + TimeDelta::try_minutes(5).unwrap(),
        }
    }

    pub async fn save(&self, conn: &DbConn) -> EmptyResult {
        db_run! { conn:
            mysql {
                diesel::insert_into(sends_otp::table)
                    .values(&*self)
                    .on_conflict(diesel::dsl::DuplicatedKeys)
                    .do_update()
                    .set((
                        sends_otp::code.eq(&self.code),
                        sends_otp::expiration_date.eq(self.expiration_date),
                        sends_otp::revision_date.eq(Utc::now().naive_utc()),
                    ))
                    .execute(conn)
                    .map_res("Error saving send_otp")
            }
            postgresql, sqlite {
                diesel::insert_into(sends_otp::table)
                    .values(&*self)
                    .on_conflict((sends_otp::send_uuid, sends_otp::email))
                    .do_update()
                    .set((
                        sends_otp::code.eq(&self.code),
                        sends_otp::expiration_date.eq(self.expiration_date),
                        sends_otp::revision_date.eq(Utc::now().naive_utc()),
                    ))
                    .execute(conn)
                    .map_res("Error saving send_otp")
            }
        }
    }

    pub async fn delete(&self, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            let deleted: usize = diesel::delete(
                sends_otp::table
                    .filter(sends_otp::send_uuid.eq(&self.send_uuid))
                    .filter(sends_otp::email.eq(&self.email))
                    .filter(sends_otp::code.eq(&self.code)),
            )
            .execute(conn)
            .map_res("Error deleting send_otp")?;
            // Another request with the same code got here first
            if deleted == 0 {
                err!("Send OTP already used")
            }
            Ok(())
        })
        .await
    }

    pub async fn delete_all_by_send(send_uuid: &SendId, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::delete(sends_otp::table.filter(sends_otp::send_uuid.eq(send_uuid)))
                .execute(conn)
                .map_res("Error deleting send_otp by send")
        })
        .await
    }

    pub async fn find_with_send(uuid: &SendId, email: Option<&String>, conn: &DbConn) -> Option<(Send, Option<Self>)> {
        if let Some(mail) = email.map(|e| e.to_lowercase()) {
            conn.run(move |conn| {
                sends::table
                    .left_join(sends_otp::table.on(sends::uuid.eq(sends_otp::send_uuid).and(sends_otp::email.eq(mail))))
                    .select(<(Send, Option<Self>)>::as_select())
                    .filter(sends::uuid.eq(uuid))
                    .first::<(Send, Option<Self>)>(conn)
                    .ok()
            })
            .await
        } else {
            Send::find_by_uuid(uuid, conn).await.map(|s| (s, None))
        }
    }

    pub async fn delete_expired(pool: DbPool) -> EmptyResult {
        debug!("Purging expired sends_otp");
        if let Ok(conn) = pool.get().await {
            conn.run(move |conn| {
                diesel::delete(sends_otp::table.filter(sends_otp::expiration_date.lt(Utc::now().naive_utc())))
                    .execute(conn)
                    .map_res("Error deleting expired Sends OTP")
            })
            .await
        } else {
            err!("Failed to get DB connection while purging expired sends_otp")
        }
    }
}

#[cfg(all(test, sqlite))]
mod tests {
    use super::*;
    use crate::db::test_db;
    use diesel::connection::SimpleConnection;

    #[test]
    fn deleting_send_removes_send_otp_rows() {
        test_db::run(async |db| {
            let conn = db.conn();
            // Bundled libsqlite3-sys compiles with SQLITE_DEFAULT_FOREIGN_KEYS=1, while system
            // SQLite (`sqlite_system`) defaults to OFF; test without relying on ON DELETE CASCADE.
            conn.run(|c| c.batch_execute("PRAGMA foreign_keys = OFF")).await.unwrap();

            let mut user = User::new("send-otp@example.com", None);
            user.save(&conn).await.unwrap();

            let mut send = Send::new(
                SendType::Text,
                SendAuthType::Email,
                user.uuid.clone(),
                "2.name".into(),
                None,
                r#"{"text":"2.text"}"#.into(),
                "2.key".into(),
                None,
                Some("recipient@example.com".into()),
                None,
                Utc::now().naive_utc() + TimeDelta::days(1),
                false,
                false,
            );
            send.save(&conn).await.unwrap();

            let otp = SendOTP::new(send.uuid.clone(), "recipient@example.com", "123456".into());
            otp.save(&conn).await.unwrap();

            send.delete(&conn).await.unwrap();

            let send_uuid = send.uuid.clone();
            let remaining = conn
                .run(move |conn| {
                    sends_otp::table.filter(sends_otp::send_uuid.eq(&send_uuid)).count().first::<i64>(conn).unwrap()
                })
                .await;
            assert_eq!(remaining, 0);
        });
    }
}
