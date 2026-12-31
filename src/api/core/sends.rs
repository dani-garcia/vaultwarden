use std::{path::Path, sync::LazyLock, time::Duration};

use chrono::{DateTime, TimeDelta, Utc};
use rocket::{
    form::Form,
    fs::{NamedFile, TempFile},
    serde::json::Json,
};
use serde_json::Value;

use crate::{
    CONFIG,
    api::{ApiResult, EmptyResult, JsonResult, Notify, UpdateType, core::log_send_event},
    auth::{ClientHeaders, Headers, Host, SendHeaders},
    config::{PathType, item_sharing_enabled},
    db::{
        DbConn, DbPool,
        models::{
            Cipher, CipherAccessScope, CipherId, Device, DeviceType, EventType, OrgPolicy, Send, SendAuthType,
            SendFileId, SendId, SendItemData, SendType, UserId,
        },
    },
    util::{NumberOrString, save_temp_file},
};

const SEND_INACCESSIBLE_MSG: &str = "Send does not exist or is no longer available";
static ANON_PUSH_DEVICE: LazyLock<Device> = LazyLock::new(|| {
    let dt = DateTime::UNIX_EPOCH.naive_utc();
    Device {
        uuid: String::from("00000000-0000-0000-0000-000000000000").into(),
        created_at: dt,
        updated_at: dt,
        user_uuid: String::from("00000000-0000-0000-0000-000000000000").into(),
        name: String::new(),
        atype: 14, // 14 == Unknown Browser
        push_uuid: Some(String::from("00000000-0000-0000-0000-000000000000").into()),
        push_token: None,
        refresh_token: String::new(),
        twofactor_remember: None,
        encrypted_private_key: None,
        encrypted_public_key: None,
        encrypted_user_key: None,
    }
});

// The max file size allowed by Bitwarden clients and add an extra 5% to avoid issues
pub(crate) const SIZE_525_MB: i64 = 550_502_400;

pub fn routes() -> Vec<rocket::Route> {
    routes![
        get_sends,
        get_send,
        post_send,
        post_access,
        post_access_file,
        put_send,
        delete_send,
        put_remove_password,
        download_send,
        post_send_file_v2,
        post_send_file_v2_data
    ]
}

pub async fn purge_sends(pool: DbPool) {
    debug!("Purging sends");
    if let Ok(conn) = pool.get().await {
        // Like upstream's `DeleteSendsJob`, the deletions are logged, as done by the server
        let mut sends = Send::find_by_past_deletion_date(&conn).await;
        for send in Send::find_by_deleted_item(&conn).await {
            if !sends.iter().any(|s| s.uuid == send.uuid) {
                sends.push(send);
            }
        }
        for send in sends {
            if send.delete(&conn).await.is_ok() {
                log_send_event(send_deleted_event_type(&send), &send, DeviceType::Server as i32, None, &conn).await;
            }
        }
    } else {
        error!("Failed to get DB connection while purging sends");
    }
}

/// The event type upstream logs for a change of this Send, depending on the type of the Send.
fn send_event_type(send: &Send, text: EventType, file: EventType, item: EventType) -> EventType {
    if send.atype == SendType::Item as i32 {
        item
    } else if send.atype == SendType::File as i32 {
        file
    } else {
        text
    }
}

/// Upstream logs which protection a new Send has. An Item Send always has email verification.
fn send_created_event_type(send: &Send) -> EventType {
    if send.auth_type == SendAuthType::Email as i32 {
        send_event_type(
            send,
            EventType::SendCreatedTextWithEmailVerification,
            EventType::SendCreatedFileWithEmailVerification,
            EventType::SendCreatedItem,
        )
    } else if send.password_hash.is_some() {
        send_event_type(
            send,
            EventType::SendCreatedTextWithPasswordProtection,
            EventType::SendCreatedFileWithPasswordProtection,
            EventType::SendCreatedItem,
        )
    } else {
        send_event_type(send, EventType::SendCreatedText, EventType::SendCreatedFile, EventType::SendCreatedItem)
    }
}

fn send_edited_event_type(send: &Send) -> EventType {
    send_event_type(send, EventType::SendEditedText, EventType::SendEditedFile, EventType::SendEditedItem)
}

fn send_deleted_event_type(send: &Send) -> EventType {
    send_event_type(send, EventType::SendDeletedText, EventType::SendDeletedFile, EventType::SendDeletedItem)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendData {
    r#type: SendType,
    auth_type: SendAuthType,
    pub key: String,
    password: Option<String>,
    max_access_count: Option<NumberOrString>,
    expiration_date: Option<DateTime<Utc>>,
    deletion_date: DateTime<Utc>,
    disabled: bool,
    hide_email: Option<bool>,
    emails: Option<String>,

    // Data field
    name: String,
    notes: Option<String>,
    text: Option<Value>,
    file: Option<Value>,
    // Item Sends, see `SendItemData`
    data: Option<Value>,
    file_length: Option<NumberOrString>,

    // Used for key rotations
    pub id: Option<SendId>,
}

/// Enforces the Send policies (`Send controls` and the legacy `Disable Send` and `Send Options` it
/// absorbs) on the Send as it would be saved. Deleting a Send is always allowed.
///
/// There is also a Vaultwarden-specific `sends_allowed` config setting that
/// controls this policy globally.
async fn enforce_send_policy(send: &Send, headers: &Headers, conn: &DbConn) -> EmptyResult {
    if !CONFIG.sends_allowed() {
        err!("Due to an Enterprise Policy, you are only able to delete an existing Send.")
    }
    OrgPolicy::check_send(&headers.user.uuid, send, conn).await
}

/// Stores a text Send that is already encrypted, as [`create_send`] does, for the test seeder (`unsafe_test_mode`).
/// Its deletion date becomes a week from now: a recorded one can be years ahead, more than a Send may be.
#[cfg(feature = "unsafe_test_mode")]
pub async fn seed_send(mut encrypted: Value, user_id: &UserId, conn: &DbConn) -> ApiResult<SendId> {
    let Some(fields) = encrypted.as_object_mut() else {
        err!("A seeded Send has to be a JSON object")
    };
    fields.insert("deletionDate".to_owned(), serde_json::to_value(Utc::now() + TimeDelta::try_days(7).unwrap())?);
    let data: SendData = serde_json::from_value(encrypted)?;
    if data.r#type != SendType::Text {
        err!("Only text Sends can be seeded: a file Send needs its file")
    }
    let mut send = create_send(data, user_id.clone())?;
    send.save(conn).await?;
    Ok(send.uuid)
}

/// Whether this client can handle Item Sends. Older clients use a format the current ones can't decrypt. In the
/// Android app, a Send type it doesn't know fails the whole sync, and no mobile app supports Item Sends yet.
pub fn supports_item_sends(device_type: i32, client_version: Option<&semver::Version>) -> bool {
    const MOBILE_APPS: [i32; 3] =
        [DeviceType::Android as i32, DeviceType::Ios as i32, DeviceType::AndroidAmazon as i32];

    !MOBILE_APPS.contains(&device_type) && client_version.is_some_and(|v| *v >= semver::Version::new(2026, 10, 0))
}

/// Whether to list this Send to a client. Like upstream, Item Sends aren't while item sharing is disabled.
fn is_listed(send: &Send, headers: &Headers, client_version: Option<&semver::Version>) -> bool {
    send.atype != SendType::Item as i32
        || (item_sharing_enabled() && supports_item_sends(headers.device.atype, client_version))
}

/// The Sends of the user that the client can handle.
pub async fn sends_json(headers: &Headers, client_version: Option<&semver::Version>, conn: &DbConn) -> Vec<Value> {
    Send::find_by_user(&headers.user.uuid, conn)
        .await
        .iter()
        .filter(|send| is_listed(send, headers, client_version))
        .map(Send::to_json)
        .collect()
}

/// Validates the data of an Item Send and returns the data to store.
fn item_data_str(data: Option<Value>) -> ApiResult<String> {
    // The same limit as upstream
    const MAX_ITEM_LEN: usize = 500_000;

    let Some(data) = data else {
        err!("Send data not provided");
    };
    let data = match serde_json::from_value::<SendItemData>(data) {
        Ok(data) => data,
        Err(e) => err!(format!("Invalid Item Send data: {e}")),
    };
    if data.data.is_empty() || data.data.len() > MAX_ITEM_LEN {
        err!("The shared item is empty or too large")
    }
    Ok(serde_json::to_string(&data)?)
}

/// Checks an Item Send as it would be saved, like upstream's `SendRequestModel` and `SendValidationService`. The
/// item is only checked when it changes, so a Send can still be edited after its item was moved to the trash.
///
/// https://github.com/bitwarden/server/blob/main/src/Core/Tools/SendFeatures/Services/SendValidationService.cs
async fn check_item_send(
    send: &Send,
    stored_item_id: Option<CipherId>,
    user_id: &UserId,
    conn: &DbConn,
) -> EmptyResult {
    const SSH_KEY: i32 = 5;

    if send.atype != SendType::Item as i32 {
        return Ok(());
    }
    if !item_sharing_enabled() {
        err!("Item Sends are disabled on this server")
    }
    if send.auth_type != SendAuthType::Email as i32 || send.emails.is_none() {
        err!("Item-type Sends require email verification")
    }

    // The same error for missing and restricted items, so item ids can't be probed
    let Some(item_id) = send.item_id() else {
        err!("Item not found.")
    };
    if stored_item_id.as_ref() == Some(&item_id) {
        return Ok(());
    }
    let Some(cipher) = Cipher::find_by_uuid(&item_id, conn).await else {
        err!("Item not found.")
    };
    // Neither read-only nor with hidden passwords. Always the case for the user's own items.
    let can_share = matches!(
        cipher.get_access_restrictions(user_id, CipherAccessScope::User, None, conn).await,
        Some((false, false, _))
    );
    if !can_share
        || cipher.atype == SSH_KEY
        || cipher.deleted_at.is_some()
        || cipher.get_archived_at(user_id, conn).await.is_some()
    {
        err!("Item not found.")
    }
    Ok(())
}

fn create_send(data: SendData, user_id: UserId) -> ApiResult<Send> {
    let data_val = match data.r#type {
        SendType::Text => data.text,
        SendType::File => data.file,
        SendType::Item => data.data,
    };

    let data_str = if data.r#type == SendType::Item {
        item_data_str(data_val)?
    } else if let Some(mut d) = data_val {
        d.as_object_mut().and_then(|o| o.remove("response"));
        serde_json::to_string(&d)?
    } else {
        err!("Send data not provided");
    };

    if data.deletion_date > Utc::now() + TimeDelta::try_days(31).unwrap() {
        err!(
            "You cannot have a Send with a deletion date that far into the future. Adjust the Deletion Date to a value less than 31 days from now and try again."
        );
    }

    if !CONFIG.mail_enabled() && data.emails.is_some() {
        err!("Email are disabled, cannot send verification code");
    }

    // Like on an edit, saving it without a password would open the Send to everyone
    if data.auth_type == SendAuthType::Password && data.password.is_none() {
        err!("A password is required")
    }

    let max_access_count = match data.max_access_count {
        Some(m) => Some(m.into_i32()?),
        _ => None,
    };

    let mut send = Send::new(
        data.r#type,
        data.auth_type,
        user_id,
        data.name,
        data.notes,
        data_str,
        data.key,
        max_access_count,
        data.emails,
        data.expiration_date.map(|d| d.naive_utc()),
        data.deletion_date.naive_utc(),
        data.disabled,
        data.hide_email.unwrap_or(false),
    );

    send.set_password(data.password.as_deref());

    Ok(send)
}

#[get("/sends")]
async fn get_sends(headers: Headers, client: ClientHeaders, conn: DbConn) -> Json<Value> {
    Json(json!({
      "data": sends_json(&headers, client.client_version.as_ref(), &conn).await,
      "object": "list",
      "continuationToken": null
    }))
}

#[get("/sends/<send_id>")]
async fn get_send(send_id: SendId, headers: Headers, client: ClientHeaders, conn: DbConn) -> JsonResult {
    if let Some(send) = Send::find_by_uuid_and_user(&send_id, &headers.user.uuid, &conn).await
        && is_listed(&send, &headers, client.client_version.as_ref())
    {
        Ok(Json(send.to_json()))
    } else {
        err_code!("Resource not found.", "Invalid send uuid or does not belong to user", 404)
    }
}

#[post("/sends", data = "<data>")]
async fn post_send(data: Json<SendData>, headers: Headers, conn: DbConn, nt: Notify<'_>) -> JsonResult {
    let data: SendData = data.into_inner();

    if data.r#type == SendType::File {
        err!("File sends should use /api/sends/file/v2")
    }

    let mut send = create_send(data, headers.user.uuid.clone())?;
    check_item_send(&send, None, &headers.user.uuid, &conn).await?;
    enforce_send_policy(&send, &headers, &conn).await?;
    send.save(&conn).await?;
    nt.send_send_update(
        UpdateType::SyncSendCreate,
        &send,
        &send.update_users_revision(&conn).await,
        &headers.device,
        &conn,
    )
    .await;
    log_send_event(send_created_event_type(&send), &send, headers.device.atype, Some(&headers.ip.ip), &conn).await;

    Ok(Json(send.to_json()))
}

#[derive(FromForm)]
struct UploadDataV2<'f> {
    data: TempFile<'f>,
}

// Upstream: https://github.com/bitwarden/server/blob/9ebe16587175b1c0e9208f84397bb75d0d595510/src/Api/Tools/Controllers/SendsController.cs#L165
#[post("/sends/file/v2", data = "<data>")]
async fn post_send_file_v2(data: Json<SendData>, headers: Headers, conn: DbConn) -> JsonResult {
    let data = data.into_inner();

    if data.r#type != SendType::File {
        err!("Send content is not a file");
    }

    let file_length = if let Some(m) = &data.file_length {
        m.into_i64()?
    } else {
        err!("Invalid send length")
    };
    if file_length < 0 {
        err!("Send size can't be negative")
    }

    let size_limit = match CONFIG.user_send_limit() {
        Some(0) => err!("File uploads are disabled"),
        Some(limit_kb) => {
            let Some(already_used) = Send::size_by_user(&headers.user.uuid, &conn).await else {
                err!("Existing sends overflow")
            };
            let Some(left) = limit_kb.checked_mul(1024).and_then(|l| l.checked_sub(already_used)) else {
                err!("Send size overflow");
            };
            if left <= 0 {
                err!("Send storage limit reached! Delete some sends to free up space")
            }
            i64::clamp(left, 0, SIZE_525_MB)
        }
        None => SIZE_525_MB,
    };

    if file_length > size_limit {
        err!("Send storage limit exceeded with this file");
    }

    let mut send = create_send(data, headers.user.uuid.clone())?;
    enforce_send_policy(&send, &headers, &conn).await?;

    let file_id = crate::crypto::generate_send_file_id();

    let mut data_value: Value = serde_json::from_str(&send.data)?;
    let Some(o) = data_value.as_object_mut() else {
        err!("Invalid Send file data")
    };
    o.insert(String::from("id"), Value::String(file_id.clone()));
    o.insert(String::from("size"), Value::Number(file_length.into()));
    o.insert(String::from("sizeName"), Value::String(crate::util::get_display_size(file_length)));
    send.data = serde_json::to_string(&data_value)?;
    send.save(&conn).await?;
    // Like upstream, the creation is logged here, and not again when the file is uploaded
    log_send_event(send_created_event_type(&send), &send, headers.device.atype, Some(&headers.ip.ip), &conn).await;

    Ok(Json(json!({
        "fileUploadType": 0, // 0 == Direct | 1 == Azure
        "object": "send-fileUpload",
        "url": format!("/sends/{}/file/{file_id}", send.uuid),
        "sendResponse": send.to_json()
    })))
}

#[derive(Deserialize)]
#[expect(non_snake_case, reason = "Bitwarden clients use this format")]
pub struct SendFileData {
    id: SendFileId,
    size: u64,
    fileName: String,
}

// https://github.com/bitwarden/server/blob/9ebe16587175b1c0e9208f84397bb75d0d595510/src/Api/Tools/Controllers/SendsController.cs#L195
#[post("/sends/<send_id>/file/<file_id>", format = "multipart/form-data", data = "<data>", rank = 2)]
async fn post_send_file_v2_data(
    send_id: SendId,
    file_id: SendFileId,
    data: Form<UploadDataV2<'_>>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    let data = data.into_inner();

    let Some(send) = Send::find_by_uuid_and_user(&send_id, &headers.user.uuid, &conn).await else {
        err_code!("Resource not found.", "Invalid send uuid or does not belong to user.", 404)
    };

    if send.atype != SendType::File as i32 {
        err!("Send is not a file type send.");
    }
    enforce_send_policy(&send, &headers, &conn).await?;

    let Ok(send_data) = serde_json::from_str::<SendFileData>(&send.data) else {
        err!("Unable to decode send data as json.")
    };

    match data.data.raw_name() {
        Some(raw_file_name)
            if raw_file_name.dangerous_unsafe_unsanitized_raw() == send_data.fileName
            // be less strict only if using CLI, cf. https://github.com/dani-garcia/vaultwarden/issues/5614
            || (headers.device.is_cli() && send_data.fileName.ends_with(raw_file_name.dangerous_unsafe_unsanitized_raw().as_str())
            ) => {}
        Some(raw_file_name) => err!(
            "Send file name does not match.",
            format!(
                "Expected file name '{}' got '{}'",
                send_data.fileName.escape_debug(),
                raw_file_name.dangerous_unsafe_unsanitized_raw().as_str().escape_debug()
            )
        ),
        _ => err!("Send file name does not match or is not provided."),
    }

    if file_id != send_data.id {
        err!("Send file does not match send data.", format!("Expected id {} got {file_id}", send_data.id));
    }

    let file_path = format!("{send_id}/{file_id}");

    // Like upstream, checked first, so that another upload can't delete a Send whose file was uploaded
    if CONFIG.opendal_operator_for_path_type(&PathType::Sends)?.exists(&file_path).await? {
        err!("File has already been uploaded.")
    }

    let size = data.data.len();
    if size != send_data.size {
        // Like upstream, a file of another size than announced deletes its Send, which is logged
        send.delete(&conn).await?;
        nt.send_send_update(
            UpdateType::SyncSendDelete,
            &send,
            &send.update_users_revision(&conn).await,
            &headers.device,
            &conn,
        )
        .await;
        log_send_event(EventType::SendDeletedFile, &send, headers.device.atype, Some(&headers.ip.ip), &conn).await;
        err!("Send file size does not match.", format!("Expected a file size of {} got {size}", send_data.size));
    }

    save_temp_file(&PathType::Sends, &file_path, data.data, false).await?;

    nt.send_send_update(
        UpdateType::SyncSendCreate,
        &send,
        &send.update_users_revision(&conn).await,
        &headers.device,
        &conn,
    )
    .await;

    Ok(())
}

#[post("/sends/access")]
async fn post_access(headers: SendHeaders, client: ClientHeaders, conn: DbConn, nt: Notify<'_>) -> JsonResult {
    let Some(mut send) = Send::find_by_uuid(&headers.send_id, &conn).await else {
        err_code!(SEND_INACCESSIBLE_MSG, 404)
    };
    if !send.is_accessible() || !send.is_item_available(&conn).await {
        err_code!(SEND_INACCESSIBLE_MSG, 404)
    }
    // Files are incremented and logged during the download, like upstream
    if send.atype != SendType::File as i32 {
        if !send.register_access(&conn).await? {
            err_code!(SEND_INACCESSIBLE_MSG, 404)
        }
        let event_type = send_event_type(
            &send,
            EventType::SendAccessedText,
            EventType::SendAccessedFile,
            EventType::SendAccessedItem,
        );
        log_send_event(event_type, &send, client.device_type, Some(&client.ip.ip), &conn).await;
    }
    process_access(send, conn, nt).await
}

async fn process_access(send: Send, conn: DbConn, nt: Notify<'_>) -> JsonResult {
    nt.send_send_update(
        UpdateType::SyncSendUpdate,
        &send,
        &send.update_users_revision(&conn).await,
        &ANON_PUSH_DEVICE,
        &conn,
    )
    .await;

    Ok(Json(send.to_json_access(&conn).await))
}

#[post("/sends/access/file/<file_id>", rank = 1)]
async fn post_access_file(
    file_id: SendFileId,
    headers: SendHeaders,
    client: ClientHeaders,
    host: Host,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    let Some(mut send) = Send::find_by_uuid(&headers.send_id, &conn).await else {
        err_code!(SEND_INACCESSIBLE_MSG, 404)
    };
    if !send.is_accessible() {
        err_code!(SEND_INACCESSIBLE_MSG, 404)
    }
    check_send_file_id(&send, &file_id)?;
    if !send.register_access(&conn).await? {
        err_code!(SEND_INACCESSIBLE_MSG, 404)
    }
    process_access_file(send, file_id, host, client, conn, nt).await
}

fn check_send_file_id(send: &Send, file_id: &SendFileId) -> EmptyResult {
    if send.atype != SendType::File as i32 {
        err!("Send is not a file type send.");
    }
    match serde_json::from_str::<SendFileData>(&send.data) {
        Ok(data) if &data.id == file_id => Ok(()),
        _ => err_code!(SEND_INACCESSIBLE_MSG, 404),
    }
}

async fn process_access_file(
    send: Send,
    file_id: SendFileId,
    host: Host,
    client: ClientHeaders,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    nt.send_send_update(
        UpdateType::SyncSendUpdate,
        &send,
        &send.update_users_revision(&conn).await,
        &ANON_PUSH_DEVICE,
        &conn,
    )
    .await;

    let url = download_url(&host, &send.uuid, &file_id).await?;
    // Upstream logs it once the download URL was created, not when the file is downloaded with it
    log_send_event(EventType::SendAccessedFile, &send, client.device_type, Some(&client.ip.ip), &conn).await;

    Ok(Json(json!({
        "object": "send-fileDownload",
        "id": file_id,
        "url": url,
    })))
}

async fn download_url(host: &Host, send_id: &SendId, file_id: &SendFileId) -> Result<String, crate::Error> {
    let operator = CONFIG.opendal_operator_for_path_type(&PathType::Sends)?;

    if crate::storage::is_fs_operator(&operator) {
        let token_claims = crate::auth::generate_send_claims(send_id, file_id);
        let token = crate::auth::encode_jwt(&token_claims);

        Ok(format!("{}/api/sends/{send_id}/{file_id}?t={token}", host.host))
    } else {
        Ok(operator.presign_read(&format!("{send_id}/{file_id}"), Duration::from_mins(5)).await?.uri().to_string())
    }
}

#[get("/sends/<send_id>/<file_id>?<t>")]
async fn download_send(send_id: SendId, file_id: SendFileId, t: &str) -> Option<NamedFile> {
    if let Ok(claims) = crate::auth::decode_send(t)
        && claims.sub == format!("{send_id}/{file_id}")
    {
        return NamedFile::open(Path::new(&CONFIG.sends_folder()).join(send_id).join(file_id)).await.ok();
    }
    None
}

#[put("/sends/<send_id>", data = "<data>")]
async fn put_send(send_id: SendId, data: Json<SendData>, headers: Headers, conn: DbConn, nt: Notify<'_>) -> JsonResult {
    let data: SendData = data.into_inner();

    if !CONFIG.mail_enabled() && data.emails.is_some() {
        err!("Email are disabled, cannot send verification code");
    }

    let Some(mut send) = Send::find_by_uuid_and_user(&send_id, &headers.user.uuid, &conn).await else {
        err_code!("Resource not found.", "Send send_id is invalid or does not belong to user", 404)
    };

    update_send_from_data(&mut send, data, &headers, &conn, &nt, UpdateType::SyncSendUpdate).await?;
    log_send_event(send_edited_event_type(&send), &send, headers.device.atype, Some(&headers.ip.ip), &conn).await;

    Ok(Json(send.to_json()))
}

async fn update_send_from_data(
    send: &mut Send,
    data: SendData,
    headers: &Headers,
    conn: &DbConn,
    nt: &Notify<'_>,
    ut: UpdateType,
) -> EmptyResult {
    if send.user_uuid != headers.user.uuid {
        err!("Send is not owned by user")
    }

    if send.atype != data.r#type as i32 {
        err!("Sends can't change type")
    }

    if data.deletion_date > Utc::now() + TimeDelta::try_days(31).unwrap() {
        err!(
            "You cannot have a Send with a deletion date that far into the future. Adjust the Deletion Date to a value less than 31 days from now and try again."
        );
    }

    let stored_item_id = send.item_id();

    // When updating a file Send, we receive nulls in the File field, as it's immutable,
    // so we only need to update the data field in the Text and Item cases
    if data.r#type == SendType::Item {
        send.data = item_data_str(data.data)?;
    } else if data.r#type == SendType::Text {
        let data_str = if let Some(mut d) = data.text {
            d.as_object_mut().and_then(|d| d.remove("response"));
            serde_json::to_string(&d)?
        } else {
            err!("Send data not provided");
        };
        send.data = data_str;
    }

    send.name = data.name;
    send.akey = data.key;
    send.deletion_date = data.deletion_date.naive_utc();
    send.notes = data.notes;
    send.max_access_count = data.max_access_count.map(|m| m.into_i32()).transpose()?;
    send.expiration_date = data.expiration_date.map(|d| d.naive_utc());
    send.hide_email = data.hide_email.unwrap_or(false);
    send.disabled = data.disabled;

    send.auth_type = data.auth_type as i32;
    match data.auth_type {
        SendAuthType::Email => {
            send.emails = data.emails.map(|e| e.trim().to_lowercase()).filter(|e| !e.is_empty());
            send.set_password(None);
        }
        SendAuthType::Password => {
            send.emails = None;
            // Only change the value if it's present
            if let Some(password) = data.password {
                send.set_password(Some(&password));
            } else if send.password_hash.is_none() {
                // Without a stored or a new password, saving it would open the Send to everyone
                err!("A password is required")
            }
        }
        SendAuthType::None => {
            send.emails = None;
            send.set_password(None);
        }
    }

    check_item_send(send, stored_item_id, &headers.user.uuid, conn).await?;
    enforce_send_policy(send, headers, conn).await?;
    send.save(conn).await?;
    if ut != UpdateType::None {
        nt.send_send_update(ut, send, &send.update_users_revision(conn).await, &headers.device, conn).await;
    }
    Ok(())
}

#[delete("/sends/<send_id>")]
async fn delete_send(send_id: SendId, headers: Headers, conn: DbConn, nt: Notify<'_>) -> EmptyResult {
    let Some(send) = Send::find_by_uuid_and_user(&send_id, &headers.user.uuid, &conn).await else {
        err_code!("Resource not found.", "Invalid send uuid, or does not belong to user", 404)
    };

    send.delete(&conn).await?;
    nt.send_send_update(
        UpdateType::SyncSendDelete,
        &send,
        &send.update_users_revision(&conn).await,
        &headers.device,
        &conn,
    )
    .await;
    log_send_event(send_deleted_event_type(&send), &send, headers.device.atype, Some(&headers.ip.ip), &conn).await;

    Ok(())
}

#[put("/sends/<send_id>/remove-password")]
async fn put_remove_password(send_id: SendId, headers: Headers, conn: DbConn, nt: Notify<'_>) -> JsonResult {
    let Some(mut send) = Send::find_by_uuid_and_user(&send_id, &headers.user.uuid, &conn).await else {
        err_code!("Resource not found.", "Invalid send uuid, or does not belong to user", 404)
    };

    send.set_password(None);
    send.emails = None;
    send.auth_type = SendAuthType::None as i32;
    check_item_send(&send, send.item_id(), &headers.user.uuid, &conn).await?;
    enforce_send_policy(&send, &headers, &conn).await?;
    send.save(&conn).await?;
    nt.send_send_update(
        UpdateType::SyncSendUpdate,
        &send,
        &send.update_users_revision(&conn).await,
        &headers.device,
        &conn,
    )
    .await;
    log_send_event(send_edited_event_type(&send), &send, headers.device.atype, Some(&headers.ip.ip), &conn).await;

    Ok(Json(send.to_json()))
}

#[cfg(all(test, sqlite))]
mod tests {
    use super::*;
    use crate::db::{
        models::{CollectionCipher, CollectionUser, MembershipType, OrgPolicyType},
        test_db,
    };

    fn item_send(item_id: &CipherId, user_id: &UserId) -> Send {
        let data = item_data_str(Some(json!({
            "encryptionVersion": 1,
            "data": "sealed",
            "metadata": {"itemId": item_id, "folderName": "2.folder", "creationDate": "2026-01-02T03:04:05.678Z"},
        })))
        .unwrap();
        Send::new(
            SendType::Item,
            SendAuthType::Email,
            user_id.clone(),
            "2.name".into(),
            None,
            data,
            "2.key".into(),
            None,
            Some("a@example.com".into()),
            None,
            (Utc::now() + TimeDelta::try_days(1).unwrap()).naive_utc(),
            false,
            false,
        )
    }

    #[test]
    fn item_sends_are_only_for_clients_that_support_them() {
        let version = |v: &str| Some(semver::Version::parse(v).unwrap());
        let browser = DeviceType::ChromeBrowser as i32;
        assert!(supports_item_sends(browser, version("2026.10.0").as_ref()));
        assert!(supports_item_sends(browser, version("2027.1.0").as_ref()));
        assert!(!supports_item_sends(browser, version("2026.9.3").as_ref()));
        assert!(!supports_item_sends(browser, None));
        assert!(!supports_item_sends(DeviceType::Android as i32, version("2027.1.0").as_ref()));
    }

    #[test]
    fn item_data_keeps_the_metadata() {
        let send = item_send(&"item".to_owned().into(), &"user".to_owned().into());
        assert_eq!(send.item_id(), Some("item".to_owned().into()));
        let json = send.to_json();
        assert!(json["text"].is_null() && json["file"].is_null());
        assert_eq!(json["data"]["encryptionVersion"], 1);
        assert_eq!(json["data"]["data"], "sealed");
        assert_eq!(json["data"]["metadata"]["itemId"], "item");
        assert_eq!(json["data"]["metadata"]["folderName"], "2.folder");
        assert_eq!(json["data"]["metadata"]["creationDate"], "2026-01-02T03:04:05.678Z");

        let metadata = json!({"itemId": "item"});
        let too_long = "a".repeat(500_001);
        for data in [
            json!({"encryptionVersion": 1, "data": "sealed"}),
            json!({"encryptionVersion": 1, "data": "sealed", "metadata": {}}),
            json!({"encryptionVersion": 1, "data": "", "metadata": metadata}),
            json!({"encryptionVersion": 1, "data": too_long, "metadata": metadata}),
        ] {
            assert!(item_data_str(Some(data)).is_err());
        }
        assert!(item_data_str(None).is_err());
    }

    #[test]
    fn item_sends_follow_the_send_controls_policy() {
        test_db::run(async |db| {
            let conn = db.conn();
            let org = test_db::organization(&conn).await;
            let (user, _) = test_db::member(&conn, &org.uuid, MembershipType::User, &[]).await;
            let item = item_send(&"item".to_owned().into(), &user.uuid);
            let mut text = item_send(&"item".to_owned().into(), &user.uuid);
            text.atype = SendType::Text as i32;

            let mut policy = OrgPolicy::new(org.uuid.clone(), OrgPolicyType::SendControls, true, "null".into());
            for (data, item_allowed, text_allowed) in [
                (json!({"allowedSendTypes": [2]}), true, false),
                (json!({"allowedSendTypes": [0, 1]}), false, true),
                (json!({"whoCanAccess": 1}), false, false),
                (json!({"whoCanAccess": 2}), true, true),
            ] {
                policy.data = data.to_string();
                policy.save(&conn).await.unwrap();
                assert_eq!(OrgPolicy::check_send(&user.uuid, &item, &conn).await.is_ok(), item_allowed, "{data}");
                assert_eq!(OrgPolicy::check_send(&user.uuid, &text, &conn).await.is_ok(), text_allowed, "{data}");
            }

            // Without email there are no Item Sends, so they can't be the only allowed type
            let save = |types: Value| {
                let data = Some(json!({"allowedSendTypes": types}));
                OrgPolicy::send_policy_data(OrgPolicyType::SendControls, true, data)
            };
            assert!(save(json!([2])).is_err());
            assert!(save(json!([0, 2])).is_ok());
            assert!(save(json!([])).is_err());
            assert!(save(json!([3])).is_err());
        });
    }

    #[test]
    fn item_sends_need_an_item_the_user_can_share() {
        test_db::run(async |db| {
            let conn = db.conn();
            let org = test_db::organization(&conn).await;
            let (user, _) = test_db::member(&conn, &org.uuid, MembershipType::User, &[]).await;
            let (other, _) = test_db::member(&conn, &org.uuid, MembershipType::User, &[]).await;
            let can_share = async |cipher: &Cipher, stored: Option<CipherId>| {
                check_item_send(&item_send(&cipher.uuid, &user.uuid), stored, &user.uuid, &conn).await.is_ok()
            };
            let personal = async |atype: i32, owner: &UserId| {
                let mut cipher = Cipher::new(atype);
                cipher.name = "2.name".into();
                cipher.user_uuid = Some(owner.clone());
                cipher.save(&conn).await.unwrap();
                cipher
            };

            let mut own = personal(1, &user.uuid).await;
            assert!(can_share(&own, None).await);
            assert!(!can_share(&personal(1, &other.uuid).await, None).await);
            assert!(!can_share(&personal(5, &user.uuid).await, None).await);
            assert!(!can_share(&Cipher::new(1), None).await);

            own.set_archived_at(Utc::now().naive_utc(), &user.uuid, &conn).await.unwrap();
            assert!(!can_share(&own, None).await);
            own.unarchive(&user.uuid, &conn).await.unwrap();

            let mut open = item_send(&own.uuid, &user.uuid);
            open.auth_type = SendAuthType::None as i32;
            assert!(check_item_send(&open, None, &user.uuid, &conn).await.is_err());
            open.auth_type = SendAuthType::Email as i32;
            open.emails = None;
            assert!(check_item_send(&open, None, &user.uuid, &conn).await.is_err());

            // Organization items need edit access with visible passwords
            let mut shared = Cipher::new(1);
            shared.name = "2.name".into();
            shared.organization_uuid = Some(org.uuid.clone());
            shared.save(&conn).await.unwrap();
            let collection = test_db::collection(&conn, &org.uuid).await;
            CollectionCipher::save(&shared.uuid, &collection.uuid, &conn).await.unwrap();
            assert!(!can_share(&shared, None).await);
            for (read_only, hide_passwords) in [(true, false), (false, true), (false, false)] {
                CollectionUser::save(&user.uuid, &collection.uuid, read_only, hide_passwords, false, &conn)
                    .await
                    .unwrap();
                assert_eq!(can_share(&shared, None).await, !read_only && !hide_passwords);
            }

            // An item in the trash can't be shared anymore, but the Sends it already has keep working
            let mut send = item_send(&own.uuid, &user.uuid);
            send.save(&conn).await.unwrap();
            own.deleted_at = Some(Utc::now().naive_utc());
            own.save(&conn).await.unwrap();
            assert!(!can_share(&own, None).await);
            assert!(can_share(&own, Some(own.uuid.clone())).await);
            assert!(send.is_item_available(&conn).await);
            assert!(Send::find_by_deleted_item(&conn).await.is_empty());

            own.delete(&conn).await.unwrap();
            assert!(!send.is_item_available(&conn).await);
            let deleted = Send::find_by_deleted_item(&conn).await;
            assert!(deleted.len() == 1 && deleted[0].uuid == send.uuid);
        });
    }

    #[test]
    fn password_protected_sends_need_a_password() {
        test_db::run(async |_| {
            let create = |password: Option<&str>| {
                let data = json!({
                    "type": 0, "authType": 1, "key": "2.key", "name": "2.name", "text": {"text": "2.text"},
                    "password": password, "disabled": false, "deletionDate": Utc::now() + TimeDelta::days(1),
                });
                create_send(serde_json::from_value(data).unwrap(), "user".to_owned().into())
            };
            assert!(create(None).is_err());
            assert!(create(Some("hash")).is_ok_and(|send| send.password_hash.is_some()));
        });
    }
}
