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
    config::PathType,
    db::{
        DbConn, DbPool,
        models::{Device, DeviceType, EventType, OrgPolicy, Send, SendAuthType, SendFileId, SendId, SendType, UserId},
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
        for send in Send::find_by_past_deletion_date(&conn).await {
            if send.delete(&conn).await.is_ok() {
                let event_type = send_event_type(&send, EventType::SendDeletedText, EventType::SendDeletedFile);
                log_send_event(event_type, &send, DeviceType::Server as i32, None, &conn).await;
            }
        }
    } else {
        error!("Failed to get DB connection while purging sends");
    }
}

/// The event type upstream logs for a change of this Send: `text` for a text Send, `file` for a file Send.
fn send_event_type(send: &Send, text: EventType, file: EventType) -> EventType {
    if send.atype == SendType::File as i32 {
        file
    } else {
        text
    }
}

/// Upstream logs which protection a new Send has. Sends with email verification are not supported.
fn send_created_event_type(send: &Send) -> EventType {
    if send.password_hash.is_some() {
        send_event_type(
            send,
            EventType::SendCreatedTextWithPasswordProtection,
            EventType::SendCreatedFileWithPasswordProtection,
        )
    } else {
        send_event_type(send, EventType::SendCreatedText, EventType::SendCreatedFile)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendData {
    r#type: SendType,
    // Optional like upstream: older clients don't send it, and web/desktop/browser 2026.3 and 2026.4 send it with a misspelled name
    auth_type: Option<SendAuthType>,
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

/// The access type of a Send saved by a client that doesn't send `authType`, like upstream's `InferAuthType`:
/// emails take precedence over a password, and without either an existing password is kept.
///
/// Ref: <https://github.com/bitwarden/server/blob/218e7e474bd58c460302f7c8f44f020eaa657cf9/src/Api/Tools/Models/Request/SendRequestModel.cs#L295-L319>
fn infer_auth_type(emails: Option<&str>, password: Option<&str>, has_stored_password: bool) -> SendAuthType {
    if emails.is_some_and(|e| !e.trim().is_empty()) {
        SendAuthType::Email
    } else if password.is_some() || has_stored_password {
        SendAuthType::Password
    } else {
        SendAuthType::None
    }
}

fn create_send(data: SendData, user_id: UserId) -> ApiResult<Send> {
    let data_val = match data.r#type {
        SendType::Text => data.text,
        SendType::File => data.file,
    };

    let data_str = if let Some(mut d) = data_val {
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

    let max_access_count = match data.max_access_count {
        Some(m) => Some(m.into_i32()?),
        _ => None,
    };

    let auth_type =
        data.auth_type.unwrap_or_else(|| infer_auth_type(data.emails.as_deref(), data.password.as_deref(), false));

    let mut send = Send::new(
        data.r#type,
        auth_type,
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
async fn get_sends(headers: Headers, conn: DbConn) -> Json<Value> {
    let sends = Send::find_by_user(&headers.user.uuid, &conn);
    let sends_json: Vec<Value> = sends.await.iter().map(Send::to_json).collect();

    Json(json!({
      "data": sends_json,
      "object": "list",
      "continuationToken": null
    }))
}

#[get("/sends/<send_id>")]
async fn get_send(send_id: SendId, headers: Headers, conn: DbConn) -> JsonResult {
    if let Some(send) = Send::find_by_uuid_and_user(&send_id, &headers.user.uuid, &conn).await {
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
    if !send.is_accessible() {
        err_code!(SEND_INACCESSIBLE_MSG, 404)
    }
    // Files are incremented and logged during the download, like upstream
    if send.atype == SendType::Text as i32 {
        if !send.register_access(&conn).await? {
            err_code!(SEND_INACCESSIBLE_MSG, 404)
        }
        log_send_event(EventType::SendAccessedText, &send, client.device_type, Some(&client.ip.ip), &conn).await;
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
    let event_type = send_event_type(&send, EventType::SendEditedText, EventType::SendEditedFile);
    log_send_event(event_type, &send, headers.device.atype, Some(&headers.ip.ip), &conn).await;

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

    // When updating a file Send, we receive nulls in the File field, as it's immutable,
    // so we only need to update the data field in the Text case
    if data.r#type == SendType::Text {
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

    let auth_type = data.auth_type.unwrap_or_else(|| {
        // Like upstream, an email Send that loses its emails becomes unprotected
        let has_stored_password = send.auth_type != SendAuthType::Email as i32 && send.password_hash.is_some();
        infer_auth_type(data.emails.as_deref(), data.password.as_deref(), has_stored_password)
    });
    send.auth_type = auth_type as i32;
    match auth_type {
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
    let event_type = send_event_type(&send, EventType::SendDeletedText, EventType::SendDeletedFile);
    log_send_event(event_type, &send, headers.device.atype, Some(&headers.ip.ip), &conn).await;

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
    let event_type = send_event_type(&send, EventType::SendEditedText, EventType::SendEditedFile);
    log_send_event(event_type, &send, headers.device.atype, Some(&headers.ip.ip), &conn).await;

    Ok(Json(send.to_json()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn infer_auth_type_like_upstream() {
        assert_eq!(infer_auth_type(None, None, false), SendAuthType::None);
        assert_eq!(infer_auth_type(Some(" "), None, false), SendAuthType::None);
        assert_eq!(infer_auth_type(None, Some("hash"), false), SendAuthType::Password);
        assert_eq!(infer_auth_type(Some("a@example.com"), Some("hash"), false), SendAuthType::Email);
        // An edit without a new password keeps the stored one
        assert_eq!(infer_auth_type(None, None, true), SendAuthType::Password);
        assert_eq!(infer_auth_type(Some("a@example.com"), None, true), SendAuthType::Email);
    }
}
