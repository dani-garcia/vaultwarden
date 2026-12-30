use std::collections::{HashMap, HashSet};

use chrono::{NaiveDateTime, Utc};

use rocket::{
    Route,
    form::{Form, FromForm},
    fs::TempFile,
    http::Status,
    serde::json::Json,
};
use serde_json::Value;

use crate::{
    CONFIG,
    api::{self, EmptyResult, JsonResult, Notify, PasswordOrOtpData, UpdateType, core::log_event},
    auth::ClientVersion,
    auth::{Headers, OrgIdGuard, OwnerHeaders},
    config::PathType,
    crypto,
    db::{
        DbConn, DbPool,
        models::{
            Archive, Attachment, AttachmentId, Cipher, CipherAccessScope, CipherId, Collection, CollectionCipher,
            CollectionGroup, CollectionId, CollectionUser, CustomPermission, EventType, Favorite, Folder, FolderCipher,
            FolderId, Group, KeyId, Membership, MembershipType, OrgPolicy, OrgPolicyType, OrganizationId, RepromptType,
            Send, User, UserId, access_rank, is_data_blob_encrypted,
        },
    },
    util::{NumberOrString, deser_opt_nonempty_str, save_temp_file},
};

use super::{folders::FolderData, sends::SIZE_525_MB};

pub fn routes() -> Vec<Route> {
    // Note that many routes have an `admin` variant; this seems to be
    // because the stored procedure that upstream Bitwarden uses to determine
    // whether the user can edit a cipher doesn't take into account whether
    // the user is an org owner/admin. The `admin` variant first checks
    // whether the user is an owner/admin of the relevant org, and if so,
    // allows the operation unconditionally.
    //
    // vaultwarden factors in the org owner/admin status as part of
    // determining the write accessibility of a cipher, so most
    // admin/non-admin implementations can be shared.
    routes![
        sync,
        get_ciphers,
        get_cipher,
        get_cipher_admin,
        get_cipher_details,
        post_ciphers,
        put_cipher_admin,
        post_ciphers_admin,
        post_ciphers_create,
        post_ciphers_import,
        get_attachment,
        get_attachment_admin,
        post_attachment_v2,
        post_attachment_v2_data,
        post_attachment,       // legacy
        post_attachment_admin, // legacy
        post_attachment_share,
        delete_attachment_post,
        delete_attachment_post_admin,
        delete_attachment,
        delete_attachment_admin,
        post_cipher_admin,
        post_cipher_share,
        put_cipher_share,
        put_cipher_share_selected,
        post_cipher,
        post_cipher_partial,
        put_cipher,
        put_cipher_partial,
        delete_cipher_post,
        delete_cipher_post_admin,
        delete_cipher_put,
        delete_cipher_put_admin,
        delete_cipher,
        delete_cipher_admin,
        delete_cipher_selected,
        delete_cipher_selected_post,
        delete_cipher_selected_put,
        delete_cipher_selected_admin,
        delete_cipher_selected_post_admin,
        delete_cipher_selected_put_admin,
        restore_cipher_put,
        restore_cipher_put_admin,
        restore_cipher_selected,
        restore_cipher_selected_admin,
        purge_org_vault,
        purge_personal_vault,
        move_cipher_selected,
        move_cipher_selected_put,
        put_collections2_update,
        post_collections2_update,
        put_collections_update,
        post_collections_update,
        post_collections_admin,
        put_collections_admin,
        put_shared_folders2_update,
        put_shared_folders_update,
        put_shared_folders_admin,
        archive_cipher_put,
        archive_cipher_selected,
        unarchive_cipher_put,
        unarchive_cipher_selected,
    ]
}

pub async fn purge_trashed_ciphers(pool: DbPool) {
    debug!("Purging trashed ciphers");
    if let Ok(conn) = pool.get().await {
        Cipher::purge_trash(&conn).await;
    } else {
        error!("Failed to get DB connection while purging trashed ciphers");
    }
}

#[derive(FromForm, Default)]
struct SyncData {
    #[field(name = "excludeDomains")]
    exclude_domains: bool, // Default: 'false'
}

#[get("/sync?<data..>")]
async fn sync(data: SyncData, headers: Headers, client_version: Option<ClientVersion>, conn: DbConn) -> JsonResult {
    let user_json = headers.user.to_json(&conn).await;

    // Get all ciphers which are visible by the user
    let mut ciphers = Cipher::find_by_user_visible(&headers.user.uuid, &conn).await;

    // Filter out SSH keys if the client version is less than 2024.12.0
    let show_ssh_keys = client_version.is_some_and(|v| {
        let ver_match = semver::VersionReq::parse(">=2024.12.0").unwrap();
        ver_match.matches(&v.0)
    });
    if !show_ssh_keys {
        ciphers.retain(|c| c.atype != 5);
    }

    let cipher_sync_data = CipherSyncData::new(&headers.user.uuid, CipherSyncType::User, &conn).await;

    // Lets generate the ciphers_json using all the gathered info
    let mut ciphers_json = Vec::with_capacity(ciphers.len());
    for c in ciphers {
        ciphers_json.push(
            c.to_json(&headers.host, &headers.user.uuid, Some(&cipher_sync_data), CipherSyncType::User, &conn).await?,
        );
    }

    let collections = Collection::find_by_user_uuid(headers.user.uuid.clone(), &conn).await;
    let mut collections_json = Vec::with_capacity(collections.len());
    for c in collections {
        collections_json.push(c.to_json_details(&headers.user.uuid, Some(&cipher_sync_data), &conn).await);
    }

    let folders_json: Vec<Value> =
        Folder::find_by_user(&headers.user.uuid, &conn).await.iter().map(Folder::to_json).collect();

    let sends_json: Vec<Value> =
        Send::find_by_user(&headers.user.uuid, &conn).await.iter().map(Send::to_json).collect();

    let policies_json: Vec<Value> =
        OrgPolicy::find_confirmed_by_user(&headers.user.uuid, &conn).await.iter().map(OrgPolicy::to_json).collect();

    let policies_new_json: Vec<Value> = OrgPolicy::find_accepted_and_confirmed_by_user(&headers.user.uuid, &conn)
        .await
        .iter()
        .map(OrgPolicy::to_json)
        .collect();

    let domains_json = if data.exclude_domains {
        Value::Null
    } else {
        api::core::get_eq_domains(&headers, true).into_inner()
    };

    let user_decryption = api::user_decryption::build_sync_user_decryption(&headers.user, &headers.device, &conn).await;

    Ok(Json(json!({
        "profile": user_json,
        "folders": folders_json,
        "collections": collections_json,
        "policies": policies_json,
        "policiesNew": policies_new_json,
        "ciphers": ciphers_json,
        "domains": domains_json,
        "sends": sends_json,
        "userDecryption": user_decryption,
        "object": "sync"
    })))
}

#[get("/ciphers")]
async fn get_ciphers(headers: Headers, conn: DbConn) -> JsonResult {
    let ciphers = Cipher::find_by_user_visible(&headers.user.uuid, &conn).await;
    let cipher_sync_data = CipherSyncData::new(&headers.user.uuid, CipherSyncType::User, &conn).await;

    let mut ciphers_json = Vec::with_capacity(ciphers.len());
    for c in ciphers {
        ciphers_json.push(
            c.to_json(&headers.host, &headers.user.uuid, Some(&cipher_sync_data), CipherSyncType::User, &conn).await?,
        );
    }

    Ok(Json(json!({
      "data": ciphers_json,
      "object": "list",
      "continuationToken": null
    })))
}

#[get("/ciphers/<cipher_id>")]
async fn get_cipher(cipher_id: CipherId, headers: Headers, conn: DbConn) -> JsonResult {
    get_cipher_impl(cipher_id, &headers, CipherAccessScope::User, &conn).await
}

#[get("/ciphers/<cipher_id>/admin")]
async fn get_cipher_admin(cipher_id: CipherId, headers: Headers, conn: DbConn) -> JsonResult {
    get_cipher_impl(cipher_id, &headers, CipherAccessScope::OrganizationAdmin, &conn).await
}

#[get("/ciphers/<cipher_id>/details")]
async fn get_cipher_details(cipher_id: CipherId, headers: Headers, conn: DbConn) -> JsonResult {
    get_cipher(cipher_id, headers, conn).await
}

async fn get_cipher_impl(
    cipher_id: CipherId,
    headers: &Headers,
    scope: CipherAccessScope,
    conn: &DbConn,
) -> JsonResult {
    let Some(cipher) = Cipher::find_by_uuid(&cipher_id, conn).await else {
        err!("Cipher doesn't exist")
    };

    if !cipher.is_accessible_to_user(&headers.user.uuid, scope, conn).await {
        err!("Cipher is not owned by user")
    }

    Ok(Json(cipher_json_for_scope(&cipher, headers, scope, conn).await?))
}

/// The cipher, as answered to a route authorized with `scope`.
async fn cipher_json_for_scope(
    cipher: &Cipher,
    headers: &Headers,
    scope: CipherAccessScope,
    conn: &DbConn,
) -> Result<Value, crate::Error> {
    match scope {
        CipherAccessScope::User => {
            cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, conn).await
        }
        CipherAccessScope::OrganizationAdmin => {
            let mut response = cipher.to_json_org_admin(&headers.host, &headers.user.uuid, conn).await?;
            add_my_items_collection_ids(&mut response, cipher, headers, conn).await;
            Ok(response)
        }
    }
}

/// Like upstream's administrative cipher responses, those to members with organization-wide cipher authority also
/// list the members' My Items collections the cipher is in, which they don't see otherwise.
async fn add_my_items_collection_ids(response: &mut Value, cipher: &Cipher, headers: &Headers, conn: &DbConn) {
    let Some(org_uuid) = &cipher.organization_uuid else {
        return;
    };
    let member = Membership::find_confirmed_by_user_and_org(&headers.user.uuid, org_uuid, conn).await;
    if CipherAccessScope::for_member(member.as_ref()) != CipherAccessScope::OrganizationAdmin {
        return;
    }
    if let Some(collection_ids) = response["collectionIds"].as_array_mut() {
        for my_items in CollectionCipher::find_my_items_of_cipher(&cipher.uuid, conn).await {
            let my_items = json!(my_items);
            if !collection_ids.contains(&my_items) {
                collection_ids.push(my_items);
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CipherData {
    // Id is optional as it is included only in bulk share
    #[serde(alias = "Id")]
    pub id: Option<CipherId>,
    // Folder id is not included in import
    #[serde(default, deserialize_with = "deser_opt_nonempty_str")]
    pub folder_id: Option<FolderId>,
    // TODO: Some of these might appear all the time, no need for Option
    #[serde(alias = "organizationID")]
    pub organization_id: Option<OrganizationId>,

    key: Option<String>,

    // Added in web-v2025.6.0. Deprecated upstream for `encrypted_by_key_id`, but still checked when sent
    pub encrypted_for: Option<UserId>,
    // Added in web-v2025.8.1, Optional for compat
    pub encrypted_by_key_id: Option<KeyId>,

    /*
    Login = 1,
    SecureNote = 2,
    Card = 3,
    Identity = 4,
    SshKey = 5
    BankAccount = 6
    DriversLicense = 7
    Passport = 8
    */
    pub r#type: i32,
    // Absent on a blob-encrypted cipher, whose name is sealed inside `data`
    pub name: Option<String>,
    pub notes: Option<String>,
    fields: Option<Value>,

    // Only one of these should exist, depending on type
    login: Option<Value>,
    secure_note: Option<Value>,
    card: Option<Value>,
    identity: Option<Value>,
    ssh_key: Option<Value>,
    bank_account: Option<Value>,
    drivers_license: Option<Value>,
    passport: Option<Value>,

    // The sealed blob of a v2 account's cipher, which replaces all of the fields above
    data: Option<String>,

    favorite: Option<bool>,
    reprompt: Option<i32>,

    pub password_history: Option<Value>,

    // These are used during key rotation
    #[cfg_attr(not(feature = "unsafe_test_mode"), expect(unused, reason = "Only read by the unsafe test seeder"))]
    attachments: Option<Value>,
    attachments2: Option<HashMap<AttachmentId, Attachments2Data>>,

    // The revision datetime (in ISO 8601 format) of the client's local copy
    // of the cipher. This is used to prevent a client from updating a cipher
    // when it doesn't have the latest version, as that can result in data
    // loss. It's not an error when no value is provided; this can happen
    // when using older client versions, or if the operation doesn't involve
    // updating an existing cipher.
    last_known_revision_date: Option<String>,
    archived_date: Option<String>,
}

/// A field of a [`CipherData`] that fails upstream's model validation.
#[derive(Debug)]
pub struct CipherValidationError {
    pub field: &'static str,
    pub message: String,
}

impl From<CipherValidationError> for crate::Error {
    fn from(e: CipherValidationError) -> Self {
        Self::new_msg(e.message)
    }
}

/// The cipher must have been encrypted for the acting user. Only checked when the client sends the field.
///
/// Ref: <https://github.com/bitwarden/server/blob/9030c42bf7d8f9ac2ff9fee85c39588d5eb81499/src/Api/Vault/Controllers/CiphersController.cs#L1857-L1870>
fn validate_encrypted_for_user(data: &CipherData, user_id: &UserId) -> EmptyResult {
    if data.encrypted_for.as_ref().is_some_and(|encrypted_for| encrypted_for != user_id) {
        err!("Cipher was not encrypted for the current user. Please try again.")
    }
    Ok(())
}

/// [`validate_encrypted_for_user`], plus the key id of a user-owned cipher, when both ids are known.
///
/// Ref: <https://github.com/bitwarden/server/blob/9030c42bf7d8f9ac2ff9fee85c39588d5eb81499/src/Api/Vault/Controllers/CiphersController.cs#L1886-L1911>
fn validate_encrypted_by_user(data: &CipherData, user: &User, is_org_cipher: bool) -> EmptyResult {
    validate_encrypted_for_user(data, &user.uuid)?;

    if !is_org_cipher
        && let (Some(cipher_key_id), Some(user_key_id)) = (&data.encrypted_by_key_id, &user.key_id)
        && cipher_key_id != user_key_id
    {
        err!("Cipher was not encrypted with the current user key. Please try again.")
    }
    Ok(())
}

/// Upstream's `[StringLength(500000)]` on `CipherRequestModel.Data`
const MAX_CIPHER_DATA_LENGTH: usize = 500_000;

impl CipherData {
    /// Whether `data` is a blob rather than the per-type fields. Parses `data`, so keep the result.
    pub fn is_blob(&self) -> bool {
        self.data.as_deref().is_some_and(is_data_blob_encrypted)
    }

    /// Saving's last checks: a known type, and its data unless it's a blob.
    pub fn validate_type_data(&self, is_blob: bool) -> EmptyResult {
        let type_data = match self.r#type {
            1 => &self.login,
            2 => &self.secure_note,
            3 => &self.card,
            4 => &self.identity,
            5 => &self.ssh_key,
            6 => &self.bank_account,
            7 => &self.drivers_license,
            8 => &self.passport,
            _ => err!("Invalid type"),
        };
        if !is_blob && type_data.is_none() {
            err!("Data missing")
        }
        Ok(())
    }

    /// Upstream's model checks that depend on the format: the size of `data`, and a name unless it's a blob.
    ///
    /// Ref: <https://github.com/bitwarden/server/blob/9030c42bf7d8f9ac2ff9fee85c39588d5eb81499/src/Api/Vault/Models/Request/CipherRequestModel.cs#L76-L77>
    /// and <https://github.com/bitwarden/server/blob/9030c42bf7d8f9ac2ff9fee85c39588d5eb81499/src/Api/Vault/Models/Request/CipherRequestModel.cs#L91-L99>
    pub fn validate_content(&self, is_blob: bool) -> Result<(), CipherValidationError> {
        if let Some(data) = &self.data
            && data.len() > MAX_CIPHER_DATA_LENGTH
        {
            return Err(CipherValidationError {
                field: "Data",
                message: format!("The field Data must be a string with a maximum length of {MAX_CIPHER_DATA_LENGTH}."),
            });
        }

        // A blob carries the name inside it, so only the other formats need one
        if !is_blob && self.name.as_deref().is_none_or(|n| n.trim().is_empty()) {
            return Err(CipherValidationError {
                field: "Name",
                message: String::from("The Name field is required."),
            });
        }

        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PartialCipherData {
    #[serde(default, deserialize_with = "deser_opt_nonempty_str")]
    folder_id: Option<FolderId>,
    favorite: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Attachments2Data {
    file_name: String,
    key: String,
}

/// Called when an org admin clones an org cipher.
#[post("/ciphers/admin", data = "<data>")]
async fn post_ciphers_admin(data: Json<ShareCipherData>, headers: Headers, conn: DbConn, nt: Notify<'_>) -> JsonResult {
    // The same as /ciphers/create, only answered like the other administrative routes
    post_ciphers_create_impl(data, headers, CipherAccessScope::OrganizationAdmin, conn, nt).await
}

/// Called when creating a new org-owned cipher, or cloning a cipher (whether
/// user- or org-owned). When cloning a cipher to a user-owned cipher,
/// `organizationId` is null.
#[post("/ciphers/create", data = "<data>")]
async fn post_ciphers_create(
    data: Json<ShareCipherData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    post_ciphers_create_impl(data, headers, CipherAccessScope::User, conn, nt).await
}

async fn post_ciphers_create_impl(
    data: Json<ShareCipherData>,
    headers: Headers,
    response_scope: CipherAccessScope,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    let mut data: ShareCipherData = data.into_inner();

    validate_encrypted_by_user(&data.cipher, &headers.user, data.cipher.organization_id.is_some())?;

    // This check is usually only needed in update_cipher_from_data(), but we
    // need it here as well to avoid creating an empty cipher in the call to
    // cipher.save() below.
    enforce_personal_ownership_policy(Some(&data.cipher), &headers, &conn).await?;

    if response_scope == CipherAccessScope::OrganizationAdmin {
        let Some(org_id) = data.cipher.organization_id.as_ref() else {
            err!("Cipher is not owned by an organization")
        };
        if !Membership::find_confirmed_by_user_and_org(&headers.user.uuid, org_id, &conn)
            .await
            .is_some_and(|member| member.can_edit_any_collection())
        {
            err!("Cipher is not write accessible")
        }
    }

    let mut cipher = Cipher::new(data.cipher.r#type);
    cipher.user_uuid = Some(headers.user.uuid.clone());

    // When cloning a cipher, the Bitwarden clients seem to set this field
    // based on the cipher being cloned (when creating a new cipher, it's set
    // to null as expected). However, `cipher.created_at` is initialized to
    // the current time, so the stale data check will end up failing down the
    // line. Since this function only creates new ciphers (whether by cloning
    // or otherwise), we can just ignore this field entirely.
    data.cipher.last_known_revision_date = None;

    share_cipher_by_uuid(&cipher.uuid.clone(), Some(cipher), data, &headers, response_scope, &conn, &nt, None).await
}

/// Called when creating a new user-owned cipher.
#[post("/ciphers", data = "<data>")]
async fn post_ciphers(data: Json<CipherData>, headers: Headers, conn: DbConn, nt: Notify<'_>) -> JsonResult {
    let mut data: CipherData = data.into_inner();

    validate_encrypted_by_user(&data, &headers.user, data.organization_id.is_some())?;

    // The web/browser clients set this field to null as expected, but the
    // mobile clients seem to set the invalid value `0001-01-01T00:00:00`,
    // which results in a warning message being logged. This field isn't
    // needed when creating a new cipher, so just ignore it unconditionally.
    data.last_known_revision_date = None;

    let mut cipher = Cipher::new(data.r#type);
    update_cipher_from_data(&mut cipher, data, &headers, None, &conn, &nt, UpdateType::SyncCipherCreate, true, false)
        .await?;

    Ok(Json(cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, &conn).await?))
}

/// Enforces the personal ownership policy on user-owned ciphers, if applicable.
/// A non-owner/admin user belonging to an org with the personal ownership policy
/// enabled isn't allowed to create new user-owned ciphers or modify existing ones
/// (that were created before the policy was applicable to the user). The user is
/// allowed to delete or share such ciphers to an org, however.
///
/// Ref: https://bitwarden.com/help/article/policies/#personal-ownership
async fn enforce_personal_ownership_policy(data: Option<&CipherData>, headers: &Headers, conn: &DbConn) -> EmptyResult {
    if data.is_none_or(|d| d.organization_id.is_none()) {
        let user_id = &headers.user.uuid;
        let policy_type = OrgPolicyType::PersonalOwnership;
        if OrgPolicy::is_applicable_to_user(user_id, policy_type, None, conn).await {
            err!("Due to an Enterprise Policy, you are restricted from saving items to your personal vault.")
        }
    }
    Ok(())
}

/// The checks of saving a cipher, for callers that run them before writing anything else
async fn validate_cipher_update(
    cipher: &Cipher,
    data: &CipherData,
    headers: &Headers,
    conn: &DbConn,
    ut: UpdateType,
) -> EmptyResult {
    // Check that the client isn't updating an existing cipher with stale data.
    // And only perform this check when not importing ciphers, else the date/time check will fail.
    if ut != UpdateType::None
        && let Some(dt) = &data.last_known_revision_date
    {
        match NaiveDateTime::parse_from_str(dt, "%+") {
            // ISO 8601 format
            Err(err) => warn!("Error parsing LastKnownRevisionDate '{}': {err}", dt.escape_debug()),
            Ok(dt) if cipher.updated_at.signed_duration_since(dt).num_seconds() > 1 => {
                err!("The client copy of this cipher is out of date. Resync the client and try again.")
            }
            Ok(_) => (),
        }
    }

    if let Some(note) = &data.notes {
        let max_note_size = CONFIG._max_note_size();
        if note.len() > max_note_size {
            err!(format!("The field Notes exceeds the maximum encrypted value length of {max_note_size} characters."))
        }
    }

    if let Some(folder_id) = &data.folder_id
        && Folder::find_by_uuid_and_user(folder_id, &headers.user.uuid, conn).await.is_none()
    {
        err!("Invalid folder", "Folder does not exist or belongs to another user");
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "Cipher updates need separate access, notification and transaction controls"
)]
pub async fn update_cipher_from_data(
    cipher: &mut Cipher,
    data: CipherData,
    headers: &Headers,
    shared_to_collections: Option<Vec<CollectionId>>,
    conn: &DbConn,
    nt: &Notify<'_>,
    ut: UpdateType,
    emit_side_effects: bool,
    allow_unassigned_org_import: bool,
) -> EmptyResult {
    enforce_personal_ownership_policy(Some(&data), headers, conn).await?;
    save_cipher_data(
        cipher,
        data,
        headers,
        shared_to_collections,
        conn,
        nt,
        ut,
        emit_side_effects,
        allow_unassigned_org_import,
    )
    .await
}

/// [`update_cipher_from_data`] for a rotation: like upstream, the personal ownership policy doesn't apply.
pub async fn rotate_cipher_data(
    cipher: &mut Cipher,
    data: CipherData,
    headers: &Headers,
    conn: &DbConn,
    nt: &Notify<'_>,
) -> EmptyResult {
    save_cipher_data(cipher, data, headers, None, conn, nt, UpdateType::None, false, false).await
}

/// The checks of [`rotate_cipher_data`] that need the database, to run on every cipher before the first is saved
pub async fn validate_rotated_cipher(
    cipher: &Cipher,
    data: &CipherData,
    headers: &Headers,
    conn: &DbConn,
) -> EmptyResult {
    validate_cipher_update(cipher, data, headers, conn, UpdateType::None).await
}

#[expect(
    clippy::too_many_arguments,
    reason = "Cipher updates need separate access, notification and transaction controls"
)]
async fn save_cipher_data(
    cipher: &mut Cipher,
    mut data: CipherData,
    headers: &Headers,
    shared_to_collections: Option<Vec<CollectionId>>,
    conn: &DbConn,
    nt: &Notify<'_>,
    ut: UpdateType,
    emit_side_effects: bool,
    allow_unassigned_org_import: bool,
) -> EmptyResult {
    let is_blob = data.is_blob();
    data.validate_content(is_blob)?;
    data.validate_type_data(is_blob)?;
    validate_cipher_update(cipher, &data, headers, conn, ut).await?;

    if cipher.organization_uuid.is_some() && cipher.organization_uuid != data.organization_id {
        err!("Organization mismatch. Please resync the client before updating the cipher")
    }

    // Check if this cipher is being transferred from a personal to an organization vault
    let transfer_cipher = cipher.organization_uuid.is_none() && data.organization_id.is_some();

    if let Some(org_id) = data.organization_id.take() {
        match Membership::find_confirmed_by_user_and_org(&headers.user.uuid, &org_id, conn).await {
            None => err!("You don't have permission to add item to organization"),
            Some(member) => {
                // A non-empty list of collections implies the caller already validated the user's write
                // access to them, so we can move the cipher into the organization on that basis.
                // Write access to the cipher itself only counts when it already belongs to this organization.
                if shared_to_collections.as_ref().is_some_and(|cols| !cols.is_empty())
                    || member.can_edit_any_collection()
                    || (allow_unassigned_org_import
                        && member.has_custom_permission(CustomPermission::AccessImportExport))
                    || (!transfer_cipher
                        && cipher.is_write_accessible_to_user(&headers.user.uuid, CipherAccessScope::User, conn).await)
                {
                    cipher.organization_uuid = Some(org_id);
                    // After some discussion in PR #1329 re-added the user_uuid = None again.
                    // TODO: Audit/Check the whole save/update cipher chain.
                    // Upstream uses the user_uuid to allow a cipher added by a user to an org to still allow the user to view/edit the cipher
                    // even when the user has hide-passwords configured as there policy.
                    // Removing the line below would fix that, but we have to check which effect this would have on the rest of the code.
                    cipher.user_uuid = None;
                } else {
                    err!("You don't have permission to add cipher directly to organization")
                }
            }
        }
    } else {
        cipher.user_uuid = Some(headers.user.uuid.clone());
    }

    // Modify attachments name and keys when rotating
    if let Some(attachments) = data.attachments2.take() {
        for (id, attachment) in attachments {
            let Some(mut saved_att) = Attachment::find_by_id(&id, conn).await else {
                // Warn and continue here.
                // A missing attachment means it was removed via an other client.
                // Also the Desktop Client supports removing attachments and save an update afterwards.
                // Bitwarden it self ignores these mismatches server side.
                warn!("Attachment {} doesn't exist", id.escape_debug());
                continue;
            };

            if saved_att.cipher_uuid != cipher.uuid {
                // Warn and break here since cloning ciphers provides attachment data but will not be cloned.
                // If we error out here it will break the whole cloning and causes empty ciphers to appear.
                warn!("Attachment is not owned by the cipher");
                break;
            }

            saved_att.akey = Some(attachment.key);
            saved_att.file_name = attachment.file_name;

            saved_att.save(conn).await?;
        }
    }

    set_cipher_content(cipher, &mut data)?;

    cipher.save(conn).await?;
    cipher.move_to_folder(data.folder_id, &headers.user.uuid, conn).await?;
    cipher.set_favorite(data.favorite, &headers.user.uuid, conn).await?;

    match data.archived_date {
        Some(dt_str) => match NaiveDateTime::parse_from_str(&dt_str, "%+") {
            Ok(dt) => cipher.set_archived_at(dt, &headers.user.uuid, conn).await?,
            Err(err) => warn!("Error parsing ArchivedDate '{}': {err}", dt_str.escape_debug()),
        },
        None => cipher.unarchive(&headers.user.uuid, conn).await?,
    }

    if ut != UpdateType::None && emit_side_effects {
        // Only log events for organizational ciphers
        if let Some(org_id) = &cipher.organization_uuid {
            let event_type = match (&ut, transfer_cipher) {
                (UpdateType::SyncCipherCreate, true) => EventType::CipherCreated,
                (UpdateType::SyncCipherUpdate, true) => EventType::CipherShared,
                (_, _) => EventType::CipherUpdated,
            };

            log_event(event_type, &cipher.uuid, org_id, &headers.user.uuid, headers.device.atype, &headers.ip.ip, conn)
                .await;
        }
        nt.send_cipher_update(
            ut,
            cipher,
            &cipher.update_users_revision(conn).await,
            &headers.device,
            shared_to_collections,
            conn,
        )
        .await;
    }
    Ok(())
}

/// The cipher's own content from `data`, which has passed `validate_content` and `validate_type_data`: its type data or
/// blob, name, notes, fields, password history, key and reprompt.
fn set_cipher_content(cipher: &mut Cipher, data: &mut CipherData) -> EmptyResult {
    // Cleanup cipher data, like removing the 'Response' key.
    // This key is somewhere generated during Javascript so no way for us this fix this.
    // Also, upstream only retrieves keys they actually want to store, and thus skip the 'Response' key.
    // We do not mind which data is in it, the keep our model more flexible when there are upstream changes.
    // But, we at least know we do not need to store and return this specific key.
    fn clean_cipher_data(mut json_data: Value) -> Value {
        if let Some(items) = json_data.as_array_mut() {
            for item in items.iter_mut().filter_map(Value::as_object_mut) {
                item.remove("response");
            }
        }
        json_data
    }

    let is_blob = data.is_blob();
    let type_data_opt = match data.r#type {
        1 => data.login.take(),
        2 => data.secure_note.take(),
        3 => data.card.take(),
        4 => data.identity.take(),
        5 => data.ssh_key.take(),
        6 => data.bank_account.take(),
        7 => data.drivers_license.take(),
        8 => data.passport.take(),
        _ => err!("Invalid type"),
    };

    if let Some(blob) = data.data.take().filter(|_| is_blob) {
        // A blob holds everything, the name included; the column can't be null, so it's left empty
        // TODO: Make `ciphers.name` nullable and store `None` here instead.
        cipher.name = String::new();
        cipher.notes = None;
        cipher.fields = None;
        cipher.password_history = None;
        cipher.data = blob;
    } else {
        let Some(mut type_data) = type_data_opt else {
            err!("Data missing")
        };
        // Remove the 'Response' key from the base object.
        if let Some(data_obj) = type_data.as_object_mut() {
            data_obj.remove("response");
        }
        // Remove the 'Response' key from every Uri.
        if type_data["uris"].is_array() {
            type_data["uris"] = clean_cipher_data(type_data["uris"].clone());
        }

        // `validate_content` made sure there is a name
        cipher.name = data.name.take().unwrap_or_default();
        cipher.notes = data.notes.take();
        cipher.fields = data.fields.take().map(|f| clean_cipher_data(f).to_string());
        cipher.password_history = data.password_history.take().map(|f| f.to_string());
        cipher.data = type_data.to_string();
    }

    cipher.key = data.key.take();
    cipher.reprompt = data.reprompt.filter(|r| *r == RepromptType::None as i32 || *r == RepromptType::Password as i32);
    Ok(())
}

/// Stores a personal cipher that is already encrypted, as [`save_cipher_data`] stores it but without its checks, events
/// and pushes, for the test seeder (`unsafe_test_mode`). `folder_ids` maps the cipher's folder to a seeded one, and
/// `attachment_files` holds the encrypted files of its attachments by attachment id.
#[cfg(feature = "unsafe_test_mode")]
pub async fn seed_cipher(
    encrypted: Value,
    user_id: &UserId,
    folder_ids: &HashMap<FolderId, FolderId>,
    mut attachment_files: HashMap<String, Vec<u8>>,
    conn: &DbConn,
) -> api::ApiResult<CipherId> {
    // Not in the request model, but a trashed cipher has to stay trashed
    let deleted_at = encrypted.get("deletedDate").and_then(Value::as_str).map(parse_seed_date).transpose()?;
    let mut data: CipherData = serde_json::from_value(encrypted)?;
    let is_blob = data.is_blob();
    data.validate_content(is_blob)?;
    data.validate_type_data(is_blob)?;

    let mut cipher = Cipher::new(data.r#type);
    cipher.user_uuid = Some(user_id.clone());
    cipher.deleted_at = deleted_at;
    set_cipher_content(&mut cipher, &mut data)?;
    cipher.save(conn).await?;

    let folder_id = data.folder_id.and_then(|id| folder_ids.get(&id).cloned());
    cipher.move_to_folder(folder_id, user_id, conn).await?;
    cipher.set_favorite(data.favorite, user_id, conn).await?;
    if let Some(archived_date) = data.archived_date {
        cipher.set_archived_at(parse_seed_date(&archived_date)?, user_id, conn).await?;
    }

    for attachment in data.attachments.as_ref().and_then(Value::as_array).into_iter().flatten() {
        let (Some(id), Some(file_name)) = (attachment["id"].as_str(), attachment["fileName"].as_str()) else {
            err!("A seeded attachment needs an id and a file name")
        };
        // Clients send the size as a string
        let size = match &attachment["size"] {
            Value::Number(size) => size.as_i64(),
            Value::String(size) => size.parse().ok(),
            _ => None,
        };
        // Saving is an upsert, and destroying the play deletes the attachment: an id that exists isn't the seeding's
        if id.is_empty() || !id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
            err!(format!("Invalid attachment id {}", id.escape_debug()))
        }
        let id = AttachmentId(id.to_owned());
        if Attachment::find_by_id(&id, conn).await.is_some() {
            err!(format!("An attachment with id {id} already exists"))
        }
        let key = attachment["key"].as_str().map(str::to_owned);
        let attachment = Attachment::new(id, cipher.uuid.clone(), file_name.to_owned(), size.unwrap_or(0), key);
        attachment.save(conn).await?;
        if let Some(file) = attachment_files.remove(&attachment.id.0) {
            let operator = CONFIG.opendal_operator_for_path_type(&PathType::Attachments)?;
            operator.write(&attachment.get_file_path(), file).await?;
        }
    }
    Ok(cipher.uuid)
}

#[cfg(feature = "unsafe_test_mode")]
fn parse_seed_date(date: &str) -> api::ApiResult<NaiveDateTime> {
    match chrono::DateTime::parse_from_rfc3339(date) {
        Ok(date) => Ok(date.naive_utc()),
        Err(e) => err!(format!("Invalid date {}: {e}", date.escape_debug())),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ImportData {
    ciphers: Vec<CipherData>,
    folders: Vec<FolderData>,
    folder_relationships: Vec<RelationsData>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RelationsData {
    // Cipher id
    key: usize,
    // Folder id
    value: usize,
}

#[post("/ciphers/import", data = "<data>")]
async fn post_ciphers_import(
    data: Json<ImportData>,
    mut headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    enforce_personal_ownership_policy(None, &headers, &conn).await?;

    let data: ImportData = data.into_inner();

    // Validate the import before continuing
    // Bitwarden does not process the import if there is one item invalid.
    // Since we check for the size of the encrypted note length, we need to do that here to pre-validate it.
    // TODO: See if we can optimize the whole cipher adding/importing and prevent duplicate code and checks.
    Cipher::validate_cipher_data(&data.ciphers)?;

    let relations = data.folder_relationships.into_iter().map(|r| (r.key, r.value));

    // In one transaction: a failure at any cipher must not leave a part of the import behind
    let headers = conn
        .transaction(async || {
            let cipher_folders = import_folders(data.folders, relations, &headers.user.uuid, &conn).await?;

            // Read and create the ciphers
            for (index, mut cipher_data) in data.ciphers.into_iter().enumerate() {
                cipher_data.folder_id = cipher_folders.get(&index).cloned();
                // A personal import always creates personal ciphers, the organization ID is ignored instead of rejected
                // Upstream: https://github.com/bitwarden/server/blob/b06b81c1fb33ce9c9872b96397ba2b4d879b66af/src/Api/Tools/Controllers/ImportCiphersController.cs#L58
                cipher_data.organization_id = None;

                let mut cipher = Cipher::new(cipher_data.r#type);
                update_cipher_from_data(
                    &mut cipher,
                    cipher_data,
                    &headers,
                    None,
                    &conn,
                    &nt,
                    UpdateType::None,
                    true,
                    false,
                )
                .await?;
            }

            headers.user.update_revision(&conn).await?;
            Ok(headers)
        })
        .await?;
    nt.send_user_update(UpdateType::SyncVault, &headers.user, headers.device.push_uuid.as_ref(), &conn).await;

    Ok(())
}

/// Creates the imported folders the user doesn't have yet and returns the folder of each imported cipher, by index.
/// `relations` are the (cipher index, folder index) pairs of the import, a cipher can only be in one folder.
pub async fn import_folders(
    folders: Vec<FolderData>,
    relations: impl Iterator<Item = (usize, usize)>,
    user_id: &UserId,
    conn: &DbConn,
) -> Result<HashMap<usize, FolderId>, crate::Error> {
    let existing_folders: HashSet<Option<FolderId>> =
        Folder::find_by_user(user_id, conn).await.into_iter().map(|f| Some(f.uuid)).collect();
    let mut folder_ids: Vec<FolderId> = Vec::with_capacity(folders.len());
    for folder in folders {
        let folder_id = if existing_folders.contains(&folder.id) {
            folder.id.unwrap()
        } else {
            let mut new_folder = Folder::new(user_id.clone(), folder.name);
            new_folder.save(conn).await?;
            new_folder.uuid
        };

        folder_ids.push(folder_id);
    }

    Ok(relations.filter_map(|(cipher, folder)| Some((cipher, folder_ids.get(folder)?.clone()))).collect())
}

/// Called when an org admin modifies an existing org cipher.
#[put("/ciphers/<cipher_id>/admin", data = "<data>")]
async fn put_cipher_admin(
    cipher_id: CipherId,
    data: Json<CipherData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    // Only organization ciphers can be edited here, put_cipher() rejects an organization ID that isn't the cipher's
    if data.organization_id.is_none() {
        err_code!("Resource not found.", "Cipher is not an organization cipher", Status::NotFound.code);
    }

    put_cipher_impl(cipher_id, data, headers, CipherAccessScope::OrganizationAdmin, conn, nt).await
}

#[post("/ciphers/<cipher_id>/admin", data = "<data>")]
async fn post_cipher_admin(
    cipher_id: CipherId,
    data: Json<CipherData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    put_cipher_admin(cipher_id, data, headers, conn, nt).await
}

#[post("/ciphers/<cipher_id>", data = "<data>")]
async fn post_cipher(
    cipher_id: CipherId,
    data: Json<CipherData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    put_cipher(cipher_id, data, headers, conn, nt).await
}

#[put("/ciphers/<cipher_id>", data = "<data>")]
async fn put_cipher(
    cipher_id: CipherId,
    data: Json<CipherData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    put_cipher_impl(cipher_id, data, headers, CipherAccessScope::User, conn, nt).await
}

async fn put_cipher_impl(
    cipher_id: CipherId,
    data: Json<CipherData>,
    headers: Headers,
    scope: CipherAccessScope,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    let data: CipherData = data.into_inner();

    let Some(mut cipher) = Cipher::find_by_uuid(&cipher_id, &conn).await else {
        err!("Cipher doesn't exist")
    };

    // TODO: Check if only the folder ID or favorite status is being changed.
    // These are per-user properties that technically aren't part of the
    // cipher itself, so the user shouldn't need write access to change these.
    // Interestingly, upstream Bitwarden doesn't properly handle this either.

    if !cipher.is_write_accessible_to_user(&headers.user.uuid, scope, &conn).await {
        err!("Cipher is not write accessible")
    }

    // Against the cipher we hold rather than the organization the client claims, like upstream
    validate_encrypted_by_user(&data, &headers.user, cipher.organization_uuid.is_some())?;

    // Moving a cipher into an organization is only possible through the share endpoints
    if cipher.organization_uuid != data.organization_id {
        err!("Organization mismatch. Please resync the client before updating the cipher")
    }

    update_cipher_from_data(&mut cipher, data, &headers, None, &conn, &nt, UpdateType::SyncCipherUpdate, true, false)
        .await?;

    Ok(Json(cipher_json_for_scope(&cipher, &headers, scope, &conn).await?))
}

#[post("/ciphers/<cipher_id>/partial", data = "<data>")]
async fn post_cipher_partial(
    cipher_id: CipherId,
    data: Json<PartialCipherData>,
    headers: Headers,
    conn: DbConn,
) -> JsonResult {
    put_cipher_partial(cipher_id, data, headers, conn).await
}

// Only update the folder and favorite for the user, since this cipher is read-only
#[put("/ciphers/<cipher_id>/partial", data = "<data>")]
async fn put_cipher_partial(
    cipher_id: CipherId,
    data: Json<PartialCipherData>,
    headers: Headers,
    conn: DbConn,
) -> JsonResult {
    let data: PartialCipherData = data.into_inner();

    let Some(cipher) = Cipher::find_by_uuid(&cipher_id, &conn).await else {
        err!("Cipher does not exist")
    };

    if !cipher.is_accessible_to_user(&headers.user.uuid, CipherAccessScope::User, &conn).await {
        err!("Cipher does not exist", "Cipher is not accessible for the current user")
    }

    if let Some(ref folder_id) = data.folder_id
        && Folder::find_by_uuid_and_user(folder_id, &headers.user.uuid, &conn).await.is_none()
    {
        err!("Invalid folder", "Folder does not exist or belongs to another user");
    }

    // Move cipher
    cipher.move_to_folder(data.folder_id.clone(), &headers.user.uuid, &conn).await?;
    // Update favorite
    cipher.set_favorite(Some(data.favorite), &headers.user.uuid, &conn).await?;

    Ok(Json(cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, &conn).await?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CollectionsAdminData {
    #[serde(alias = "CollectionIds")]
    collection_ids: Vec<CollectionId>,
}

/// Bitwarden renamed collections to shared folders in its API (bitwarden/server#8753)
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SharedFoldersData {
    #[serde(alias = "SharedFolderIds")]
    shared_folder_ids: Vec<CollectionId>,
}

impl From<SharedFoldersData> for CollectionsAdminData {
    fn from(data: SharedFoldersData) -> Self {
        Self {
            collection_ids: data.shared_folder_ids,
        }
    }
}

/// Bitwarden answers the shared folder routes with `sharedFolderIds` instead of `collectionIds`. The SDK that calls
/// these routes still reads `collectionIds` from the answer, so both are sent.
fn add_shared_folder_ids(cipher: &mut Value) {
    if let Some(collection_ids) = cipher.get("collectionIds").cloned() {
        cipher["sharedFolderIds"] = collection_ids;
    }
}

#[put("/ciphers/<cipher_id>/collections_v2", data = "<data>")]
async fn put_collections2_update(
    cipher_id: CipherId,
    data: Json<CollectionsAdminData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    post_collections2_update(cipher_id, data, headers, conn, nt).await
}

#[post("/ciphers/<cipher_id>/collections_v2", data = "<data>")]
async fn post_collections2_update(
    cipher_id: CipherId,
    data: Json<CollectionsAdminData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    let cipher_details =
        update_collections_by_scope(cipher_id, data.into_inner(), headers, CipherAccessScope::User, conn, nt).await?;
    Ok(Json(json!({ // AttachmentUploadDataResponseModel
        "object": "optionalCipherDetails",
        "unavailable": cipher_details.is_null(),
        "cipher": *cipher_details
    })))
}

#[put("/ciphers/<cipher_id>/collections", data = "<data>")]
async fn put_collections_update(
    cipher_id: CipherId,
    data: Json<CollectionsAdminData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    post_collections_update(cipher_id, data, headers, conn, nt).await
}

#[post("/ciphers/<cipher_id>/collections", data = "<data>")]
async fn post_collections_update(
    cipher_id: CipherId,
    data: Json<CollectionsAdminData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    let cipher_details =
        update_collections_by_scope(cipher_id, data.into_inner(), headers, CipherAccessScope::User, conn, nt).await?;
    // Only the v2 routes can tell that the change made the cipher unavailable, upstream fails here as well
    if cipher_details.is_null() {
        err!("The cipher is no longer accessible after changing its collections")
    }
    Ok(cipher_details)
}

#[put("/ciphers/<cipher_id>/collections-admin", data = "<data>")]
async fn put_collections_admin(
    cipher_id: CipherId,
    data: Json<CollectionsAdminData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    post_collections_admin(cipher_id, data, headers, conn, nt).await
}

#[post("/ciphers/<cipher_id>/collections-admin", data = "<data>")]
async fn post_collections_admin(
    cipher_id: CipherId,
    data: Json<CollectionsAdminData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    update_collections_by_scope(cipher_id, data.into_inner(), headers, CipherAccessScope::OrganizationAdmin, conn, nt)
        .await
}

// The shared folder routes run the collection routes above, which stay for older clients.
// Like Bitwarden, they only exist as PUT.
#[put("/ciphers/<cipher_id>/shared-folders_v2", data = "<data>")]
async fn put_shared_folders2_update(
    cipher_id: CipherId,
    data: Json<SharedFoldersData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    let mut response = post_collections2_update(cipher_id, Json(data.into_inner().into()), headers, conn, nt).await?;
    add_shared_folder_ids(&mut response["cipher"]);
    Ok(response)
}

#[put("/ciphers/<cipher_id>/shared-folders", data = "<data>")]
async fn put_shared_folders_update(
    cipher_id: CipherId,
    data: Json<SharedFoldersData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    let mut response = post_collections_update(cipher_id, Json(data.into_inner().into()), headers, conn, nt).await?;
    add_shared_folder_ids(&mut response);
    Ok(response)
}

#[put("/ciphers/<cipher_id>/shared-folders-admin", data = "<data>")]
async fn put_shared_folders_admin(
    cipher_id: CipherId,
    data: Json<SharedFoldersData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    let mut response = post_collections_admin(cipher_id, Json(data.into_inner().into()), headers, conn, nt).await?;
    add_shared_folder_ids(&mut response);
    Ok(response)
}

async fn update_collections_by_scope(
    cipher_id: CipherId,
    data: CollectionsAdminData,
    headers: Headers,
    scope: CipherAccessScope,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    let (cipher, posted_collections, org_uuid, affected_users) = conn
        .transaction(async || {
            let Some(cipher) = Cipher::find_by_uuid(&cipher_id, &conn).await else {
                err!("Cipher doesn't exist")
            };
            if !cipher.is_in_editable_collection_by_user(&headers.user.uuid, scope, &conn).await {
                err!("Collection cannot be changed")
            }
            let Some(org_uuid) = cipher.organization_uuid.clone() else {
                err!("Cipher is not owned by an organization")
            };
            // Like upstream's `SaveCollectionsAsync`, on both routes: another member's personal cipher, one that is
            // only in their My Items collection, may not be shared, even by an admin
            if cipher.is_personal_to_another_member(&headers.user.uuid, &conn).await {
                err_code!("Resource not found", "Cannot share another member's My Items", Status::NotFound.code)
            }
            let posted = HashSet::<CollectionId>::from_iter(data.collection_ids);
            let current = HashSet::<CollectionId>::from_iter(match scope {
                CipherAccessScope::User => cipher.get_collections(headers.user.uuid.clone(), &conn).await,
                CipherAccessScope::OrganizationAdmin => {
                    cipher.get_admin_collections(headers.user.uuid.clone(), scope, &conn).await
                }
            });
            // The admin route accepts Edit Any for all collections of this cipher's organization.
            // The personal route keeps the direct/group write check, even for that same member.
            let admin_edit_any = scope == CipherAccessScope::OrganizationAdmin
                && Membership::find_confirmed_by_user_and_org(&headers.user.uuid, &org_uuid, &conn)
                    .await
                    .is_some_and(|member| member.can_edit_any_collection());
            for id in &posted {
                if Collection::find_by_uuid_and_org(id, &org_uuid, &conn).await.is_none() {
                    err!("Invalid collection ID provided")
                }
            }
            // The My Items rule looks at every collection the user sees the cipher in, not only the writable ones
            let visible = HashSet::<CollectionId>::from_iter(
                cipher.get_accessible_collections(headers.user.uuid.clone(), &conn).await,
            );
            // Only looked up when the cipher is to be added to a My Items collection
            let mut cipher_my_items = None;
            let mut changes = Vec::new();
            let mut adds_my_items = false;
            for id in posted.symmetric_difference(&current) {
                let Some(collection) = Collection::find_by_uuid_and_org(id, &org_uuid, &conn).await else {
                    err!("Invalid collection ID provided")
                };
                // Like upstream, the administrative route never adds to or removes from a My Items collection. The
                // admin console doesn't list them, so it never sends the one of the acting member either.
                if scope == CipherAccessScope::OrganizationAdmin && collection.is_default_user_collection() {
                    continue;
                }
                let add = posted.contains(id);
                if add && collection.is_default_user_collection() {
                    let my_items = match cipher_my_items.take() {
                        Some(my_items) => my_items,
                        None => CollectionCipher::find_my_items_of_cipher(&cipher.uuid, &conn).await,
                    };
                    collection.check_cipher_assignment(&visible, cipher_my_items.insert(my_items))?;
                }
                if !admin_edit_any && !collection.is_writable_by_user(&headers.user.uuid, &conn).await {
                    // Like upstream's CollectionCipher_UpdateCollections, the personal route leaves the collections the
                    // user may not change as they are, after the My Items rule above
                    if scope == CipherAccessScope::User {
                        continue;
                    }
                    err!("No rights to modify the collection")
                }
                adds_my_items |= add && collection.is_default_user_collection();
                changes.push((collection.uuid, add));
            }
            // Moved into a My Items collection, an unassigned cipher is taken away from the members with
            // organization-wide access, which the revisions of the changed collections don't cover, so they sync too
            if adds_my_items {
                cipher.update_users_revision(&conn).await;
            }
            // Every ID and permission has been checked. A database error rolls back links and revisions.
            for (id, add) in changes {
                if add {
                    CollectionCipher::save(&cipher.uuid, &id, &conn).await?;
                } else {
                    CollectionCipher::delete(&cipher.uuid, &id, &conn).await?;
                }
            }
            let affected_users = cipher.update_users_revision(&conn).await;
            Ok((cipher, posted, org_uuid, affected_users))
        })
        .await?;

    nt.send_cipher_update(
        UpdateType::SyncCipherUpdate,
        &cipher,
        &affected_users,
        &headers.device,
        Some(Vec::from_iter(posted_collections)),
        &conn,
    )
    .await;
    log_event(
        EventType::CipherUpdatedCollections,
        &cipher.uuid,
        &org_uuid,
        &headers.user.uuid,
        headers.device.atype,
        &headers.ip.ip,
        &conn,
    )
    .await;
    // Like upstream, the cipher isn't sent back once the change took the member's last access to it away: the v2 routes
    // answer that it is unavailable, the others fail
    if !cipher.is_accessible_to_user(&headers.user.uuid, scope, &conn).await {
        if scope == CipherAccessScope::User {
            return Ok(Json(Value::Null));
        }
        err!("The cipher is no longer accessible after changing its collections")
    }
    let response = match scope {
        CipherAccessScope::User => {
            cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, &conn).await?
        }
        CipherAccessScope::OrganizationAdmin => {
            let mut response = cipher.to_json_org_admin_collections(&headers.host, &headers.user.uuid, &conn).await?;
            add_my_items_collection_ids(&mut response, &cipher, &headers, &conn).await;
            response
        }
    };
    Ok(Json(response))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ShareCipherData {
    #[serde(alias = "Cipher")]
    cipher: CipherData,
    #[serde(alias = "CollectionIds")]
    collection_ids: Vec<CollectionId>,
}

#[post("/ciphers/<cipher_id>/share", data = "<data>")]
async fn post_cipher_share(
    cipher_id: CipherId,
    data: Json<ShareCipherData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    put_cipher_share(cipher_id, data, headers, conn, nt).await
}

#[put("/ciphers/<cipher_id>/share", data = "<data>")]
async fn put_cipher_share(
    cipher_id: CipherId,
    data: Json<ShareCipherData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    let data: ShareCipherData = data.into_inner();

    // Upstream's `PutShare` checks, before anything is written.
    // Ref: <https://github.com/bitwarden/server/blob/9030c42bf7d8f9ac2ff9fee85c39588d5eb81499/src/Api/Vault/Controllers/CiphersController.cs#L899-L912>
    // and <https://github.com/bitwarden/server/blob/9030c42bf7d8f9ac2ff9fee85c39588d5eb81499/src/Api/Vault/Models/Request/CipherRequestModel.cs#L498-L519>
    if data.cipher.organization_id.is_none() {
        err!("Cipher OrganizationId is required.")
    }
    if data.collection_ids.is_empty() {
        err!("You must select at least one collection.")
    }
    if !Cipher::find_by_uuid(&cipher_id, &conn).await.is_some_and(|c| c.user_uuid.as_ref() == Some(&headers.user.uuid))
    {
        err_code!("Cipher doesn't exist", Status::NotFound.code)
    }
    validate_encrypted_for_user(&data.cipher, &headers.user.uuid)?;

    share_cipher_by_uuid(&cipher_id, None, data, &headers, CipherAccessScope::User, &conn, &nt, None).await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ShareSelectedCipherData {
    #[serde(alias = "Ciphers")]
    ciphers: Vec<CipherData>,
    #[serde(alias = "CollectionIds")]
    collection_ids: Vec<CollectionId>,
}

// A bulk share returns cipherMini models, not the cipherDetails models used by
// the single-share route. Keep the encrypted legacy fields and a future v2
// `data` blob, but do not expose details-only fields in this response.
fn cipher_mini_from_json(mut cipher: Value) -> Value {
    const FIELDS: &[&str] = &[
        "id",
        "organizationId",
        "type",
        "data",
        "partialData",
        "name",
        "notes",
        "login",
        "card",
        "identity",
        "secureNote",
        "sshKey",
        "bankAccount",
        "driversLicense",
        "passport",
        "fields",
        "passwordHistory",
        "attachments",
        "organizationUseTotp",
        "revisionDate",
        "creationDate",
        "deletedDate",
        "reprompt",
        "key",
    ];

    let Some(object) = cipher.as_object_mut() else {
        return json!({ "object": "cipherMini" });
    };
    object.retain(|field, _| FIELDS.contains(&field.as_str()));
    object.insert("object".into(), "cipherMini".into());
    cipher
}

#[put("/ciphers/share", data = "<data>")]
async fn put_cipher_share_selected(
    data: Json<ShareSelectedCipherData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    let data: ShareSelectedCipherData = data.into_inner();

    // Upstream's `PutShareMany` checks, before anything is written.
    // Ref: <https://github.com/bitwarden/server/blob/9030c42bf7d8f9ac2ff9fee85c39588d5eb81499/src/Api/Vault/Controllers/CiphersController.cs#L1395-L1421>
    // and <https://github.com/bitwarden/server/blob/9030c42bf7d8f9ac2ff9fee85c39588d5eb81499/src/Api/Vault/Models/Request/CipherRequestModel.cs#L560-L604>
    if data.ciphers.is_empty() {
        err!("You must select at least one cipher.")
    }
    if data.ciphers.iter().any(|c| c.id.is_none() || c.organization_id.is_none()) {
        err!("All Ciphers must have an Id and OrganizationId.")
    }
    if data.ciphers.array_windows::<2>().any(|[a, b]| a.organization_id != b.organization_id) {
        err!("All ciphers must be for the same organization.")
    }
    if data.collection_ids.is_empty() {
        err!("You must select at least one collection.")
    }
    for cipher in &data.ciphers {
        let is_blob = cipher.is_blob();
        cipher.validate_content(is_blob)?;
        cipher.validate_type_data(is_blob)?;
    }
    for cipher in &data.ciphers {
        validate_encrypted_for_user(cipher, &headers.user.uuid)?;
    }
    let owned_ciphers = Cipher::find_owned_by_user(&headers.user.uuid, &conn).await;
    for cipher_data in &data.ciphers {
        let Some(cipher) = owned_ciphers.iter().find(|c| cipher_data.id.as_ref() == Some(&c.uuid)) else {
            err!("Trying to share ciphers that you do not own.")
        };
        validate_cipher_update(cipher, cipher_data, &headers, &conn, UpdateType::None).await?;
    }

    let mut responses = Vec::with_capacity(data.ciphers.len());
    for cipher in data.ciphers {
        let mut shared_cipher_data = ShareCipherData {
            cipher,
            collection_ids: data.collection_ids.clone(),
        };

        if let Some(id) = shared_cipher_data.cipher.id.take() {
            let response = share_cipher_by_uuid(
                &id,
                None,
                shared_cipher_data,
                &headers,
                CipherAccessScope::User,
                &conn,
                &nt,
                Some(UpdateType::None),
            )
            .await?;

            // Like upstream's VisibleToClient, withhold a cipher if sharing it
            // removed the user's access to it. Only then include its encrypted
            // mini response; the full single-share response stays internal.
            if let Some(shared_cipher) = Cipher::find_by_uuid(&id, &conn).await
                && shared_cipher.is_accessible_to_user(&headers.user.uuid, CipherAccessScope::User, &conn).await
            {
                responses.push(cipher_mini_from_json(response.into_inner()));
            }
        } else {
            err!("Request missing ids field")
        }
    }

    // Multi share actions do not send out a push for each cipher, we need to send a general sync here
    nt.send_user_update(UpdateType::SyncCiphers, &headers.user, headers.device.push_uuid.as_ref(), &conn).await;

    Ok(Json(json!({
        "data": responses,
        "object": "list",
        "continuationToken": null,
    })))
}

#[expect(clippy::too_many_arguments, reason = "New and existing ciphers share one atomic validation path")]
async fn share_cipher_by_uuid(
    cipher_id: &CipherId,
    new_cipher: Option<Cipher>,
    data: ShareCipherData,
    headers: &Headers,
    // Only the admin creation route may use organization-wide collection authority.
    response_scope: CipherAccessScope,
    conn: &DbConn,
    nt: &Notify<'_>,
    override_ut: Option<UpdateType>,
) -> JsonResult {
    // When LastKnownRevisionDate is None, it is a new cipher, so send CipherCreate.
    // If there is an override, like when handling multiple items, we want to prevent a push notification for every single item
    let ut = if let Some(ut) = override_ut {
        ut
    } else if data.cipher.last_known_revision_date.is_some() {
        UpdateType::SyncCipherUpdate
    } else {
        UpdateType::SyncCipherCreate
    };
    let (cipher, shared_to_collections, transfer_cipher, affected_users) = conn
        .transaction(async || {
            let is_new = new_cipher.is_some();
            let mut cipher = if let Some(cipher) = new_cipher {
                cipher
            } else if let Some(cipher) = Cipher::find_by_uuid(cipher_id, conn).await {
                cipher
            } else {
                err!("Cipher doesn't exist")
            };
            if !cipher.is_write_accessible_to_user(&headers.user.uuid, CipherAccessScope::User, conn).await {
                err!("Cipher is not write accessible")
            }
            if cipher.organization_uuid.is_some() && cipher.organization_uuid != data.cipher.organization_id {
                err!("Organization mismatch. Please resync the client before updating the cipher")
            }
            let transfer_cipher = cipher.organization_uuid.is_none() && data.cipher.organization_id.is_some();
            let mut shared_to_collections = Vec::new();
            if let Some(organization_id) = &data.cipher.organization_id {
                let admin_edit_any = response_scope == CipherAccessScope::OrganizationAdmin
                    && Membership::find_confirmed_by_user_and_org(&headers.user.uuid, organization_id, conn)
                        .await
                        .is_some_and(|member| member.can_edit_any_collection());
                if response_scope == CipherAccessScope::OrganizationAdmin && !admin_edit_any {
                    err!("Cipher is not write accessible")
                }
                let (current_collections, cipher_my_items) = if cipher.organization_uuid.is_some() {
                    (
                        HashSet::from_iter(cipher.get_accessible_collections(headers.user.uuid.clone(), conn).await),
                        CollectionCipher::find_my_items_of_cipher(&cipher.uuid, conn).await,
                    )
                } else {
                    (HashSet::new(), HashSet::new())
                };
                for col_id in HashSet::<CollectionId>::from_iter(data.collection_ids) {
                    let Some(collection) = Collection::find_by_uuid_and_org(&col_id, organization_id, conn).await
                    else {
                        err!("Invalid collection ID provided")
                    };
                    if !admin_edit_any && !collection.is_writable_by_user(&headers.user.uuid, conn).await {
                        err!("No rights to modify the collection")
                    }
                    // "Edit any collection" doesn't reach into another member's My Items
                    if collection.default_user_uuid.as_ref().is_some_and(|owner| owner != &headers.user.uuid) {
                        err!("You do not have permissions to edit this.")
                    }
                    collection.check_cipher_assignment(&current_collections, &cipher_my_items)?;
                    shared_to_collections.push(collection.uuid);
                }
            }
            if is_new {
                cipher.save(conn).await?;
            }
            // Keep the cipher, collection links and affected revisions in one transaction.
            // The helper still validates stale writes, ownership, folders and cipher data.
            update_cipher_from_data(
                &mut cipher,
                data.cipher,
                headers,
                Some(shared_to_collections.clone()),
                conn,
                nt,
                ut,
                false,
                false,
            )
            .await?;
            // The moved attachments now count against the organization's limit
            if transfer_cipher {
                let moved: i64 = Attachment::find_by_cipher(&cipher.uuid, conn).await.iter().map(|a| a.file_size).sum();
                if moved > 0 {
                    check_attachment_space(&cipher, moved, moved, conn).await?;
                }
            }
            for col_id in &shared_to_collections {
                CollectionCipher::save(&cipher.uuid, col_id, conn).await?;
            }
            // Bulk sharing skips per-cipher pushes, but new group-derived recipients still need a revision update.
            let affected_users = cipher.update_users_revision(conn).await;
            Ok((cipher, shared_to_collections, transfer_cipher, affected_users))
        })
        .await?;

    // Bulk sharing skips the push for every single cipher, but like upstream it still logs an event for each of them
    if let Some(org_id) = &cipher.organization_uuid {
        let event_type = match (&ut, transfer_cipher) {
            (UpdateType::SyncCipherCreate, true) => EventType::CipherCreated,
            (_, true) => EventType::CipherShared,
            (_, false) => EventType::CipherUpdated,
        };
        log_event(event_type, &cipher.uuid, org_id, &headers.user.uuid, headers.device.atype, &headers.ip.ip, conn)
            .await;
    }
    if ut != UpdateType::None {
        nt.send_cipher_update(ut, &cipher, &affected_users, &headers.device, Some(shared_to_collections), conn).await;
    }
    Ok(Json(cipher_json_for_scope(&cipher, headers, response_scope, conn).await?))
}

/// v2 API for downloading an attachment. This just redirects the client to
/// the actual location of an attachment.
///
/// Upstream added this v2 API to support direct download of attachments from
/// their object storage service. For self-hosted instances, it basically just
/// redirects to the same location as before the v2 API.
#[get("/ciphers/<cipher_id>/attachment/<attachment_id>")]
async fn get_attachment(
    cipher_id: CipherId,
    attachment_id: AttachmentId,
    headers: Headers,
    conn: DbConn,
) -> JsonResult {
    get_attachment_data(cipher_id, attachment_id, headers, CipherAccessScope::User, conn).await
}

#[get("/ciphers/<cipher_id>/attachment/<attachment_id>/admin")]
async fn get_attachment_admin(
    cipher_id: CipherId,
    attachment_id: AttachmentId,
    headers: Headers,
    conn: DbConn,
) -> JsonResult {
    get_attachment_data(cipher_id, attachment_id, headers, CipherAccessScope::OrganizationAdmin, conn).await
}

async fn get_attachment_data(
    cipher_id: CipherId,
    attachment_id: AttachmentId,
    headers: Headers,
    scope: CipherAccessScope,
    conn: DbConn,
) -> JsonResult {
    let Some(cipher) = Cipher::find_by_uuid(&cipher_id, &conn).await else {
        err!("Cipher doesn't exist")
    };

    if scope == CipherAccessScope::OrganizationAdmin {
        // NotFound as in Bitwarden. Its web vault then falls back to the attachment's URL from the listing, which isn't
        // served here without a token, so a member who can open the item themselves gets the signed URL instead.
        let Some(org_id) = cipher.organization_uuid.as_ref() else {
            err_code!("Cipher is not owned by an organization", Status::NotFound.code)
        };
        let is_admin = Membership::find_confirmed_by_user_and_org(&headers.user.uuid, org_id, &conn)
            .await
            .is_some_and(|member| member.can_edit_any_collection())
            && cipher.is_write_accessible_to_user(&headers.user.uuid, scope, &conn).await;
        if !is_admin && !cipher.is_accessible_to_user(&headers.user.uuid, CipherAccessScope::User, &conn).await {
            err_code!("Cipher is not accessible", Status::NotFound.code)
        }
    } else if !cipher.is_accessible_to_user(&headers.user.uuid, scope, &conn).await {
        err!("Cipher is not accessible")
    }

    match Attachment::find_by_id(&attachment_id, &conn).await {
        Some(attachment) if cipher_id == attachment.cipher_uuid => {
            Ok(Json(attachment.to_json_for_download(&headers.host).await?))
        }
        Some(_) => err!("Attachment doesn't belong to cipher"),
        None => err!("Attachment doesn't exist"),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AttachmentRequestData {
    key: String,
    file_name: String,
    file_size: NumberOrString,
    admin_request: Option<bool>, // true when attaching from an org vault view
}

enum FileUploadType {
    Direct = 0,
    // Azure = 1, // only used upstream
}

/// Fails when `size` more bytes don't fit in the attachment storage of the cipher's owner.
/// `size_adjust` credits bytes already counted as used, such as a v2 attachment's reserved record.
async fn check_attachment_space(cipher: &Cipher, size: i64, size_adjust: i64, conn: &DbConn) -> EmptyResult {
    let (limit_kb, already_used) = if let Some(ref user_id) = cipher.user_uuid {
        let Some(limit_kb) = CONFIG.user_attachment_limit() else {
            return Ok(());
        };
        (limit_kb, Attachment::size_by_user(user_id, conn).await)
    } else if let Some(ref org_id) = cipher.organization_uuid {
        let Some(limit_kb) = CONFIG.org_attachment_limit() else {
            return Ok(());
        };
        (limit_kb, Attachment::size_by_org(org_id, conn).await)
    } else {
        err!("Cipher is neither owned by a user nor an organization");
    };

    if limit_kb == 0 {
        err!("Attachments are disabled")
    }

    let Some(left) =
        limit_kb.checked_mul(1024).and_then(|l| l.checked_sub(already_used)).and_then(|l| l.checked_add(size_adjust))
    else {
        err!("Attachment size overflow");
    };

    if left <= 0 {
        err!("Attachment storage limit reached! Delete some attachments to free up space")
    }
    if size > left {
        err!("Attachment storage limit exceeded with this file");
    }

    Ok(())
}

/// v2 API for creating an attachment associated with a cipher.
/// This redirects the client to the API it should use to upload the attachment.
/// For upstream's cloud-hosted service, it's an Azure object storage API.
/// For self-hosted instances, it's another API on the local instance.
#[post("/ciphers/<cipher_id>/attachment/v2", data = "<data>")]
async fn post_attachment_v2(
    cipher_id: CipherId,
    data: Json<AttachmentRequestData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    let data: AttachmentRequestData = data.into_inner();

    let scope = CipherAccessScope::requested(data.admin_request);

    let Some(cipher) = Cipher::find_by_uuid(&cipher_id, &conn).await else {
        err!("Cipher doesn't exist")
    };

    if !cipher.is_write_accessible_to_user(&headers.user.uuid, scope, &conn).await {
        err!("Cipher is not write accessible")
    }

    let file_size = data.file_size.into_i64()?;

    if file_size < 0 {
        err!("Attachment size can't be negative")
    }
    // Matches the "file" upload limit in main.rs, nothing larger can be uploaded
    if file_size > SIZE_525_MB {
        err!("Max file size is 525 MB.")
    }

    check_attachment_space(&cipher, file_size, 0, &conn).await?;

    let attachment_id = crypto::generate_attachment_id();
    let attachment =
        Attachment::new(attachment_id.clone(), cipher.uuid.clone(), data.file_name, file_size, Some(data.key));
    attachment.save(&conn).await?;
    notify_attachment_created(&cipher, &headers, &conn, &nt).await;

    let url = format!("/ciphers/{}/attachment/{attachment_id}", cipher.uuid);
    let response_key = match scope {
        CipherAccessScope::OrganizationAdmin => "cipherMiniResponse",
        CipherAccessScope::User => "cipherResponse",
    };

    Ok(Json(json!({ // AttachmentUploadDataResponseModel
        "object": "attachment-fileUpload",
        "attachmentId": attachment_id,
        "url": url,
        "fileUploadType": FileUploadType::Direct as i32,
        response_key: cipher_json_for_scope(&cipher, &headers, scope, &conn).await?,
    })))
}

#[derive(FromForm)]
struct UploadData<'f> {
    key: Option<String>,
    data: TempFile<'f>,
}

/// Saves the data content of an attachment to a file. This is common code
/// shared between the v2 and legacy attachment APIs.
///
/// When used with the legacy API, this function is responsible for creating
/// the attachment database record, so `attachment` is None.
///
/// When used with the v2 API, post_attachment_v2() has already created the
/// database record, which is passed in as `attachment`.
async fn save_attachment(
    mut attachment: Option<Attachment>,
    cipher_id: CipherId,
    data: Form<UploadData<'_>>,
    headers: &Headers,
    scope: CipherAccessScope,
    conn: DbConn,
    nt: Notify<'_>,
) -> Result<(Cipher, DbConn), crate::error::Error> {
    let data = data.into_inner();

    let Ok(size) = i64::try_from(data.data.len()) else {
        err!("Attachment data size overflow");
    };
    if size < 0 {
        err!("Attachment size can't be negative")
    }

    let Some(cipher) = Cipher::find_by_uuid(&cipher_id, &conn).await else {
        err!("Cipher doesn't exist")
    };

    if !cipher.is_write_accessible_to_user(&headers.user.uuid, scope, &conn).await {
        err!("Cipher is not write accessible")
    }

    // In the v2 API, the attachment record has already been created,
    // so the size limit needs to be adjusted to account for that.
    let size_adjust = match &attachment {
        None => 0,              // Legacy API
        Some(a) => a.file_size, // v2 API
    };

    check_attachment_space(&cipher, size, size_adjust, &conn).await?;

    let file_id = match &attachment {
        Some(attachment) => attachment.id.clone(), // v2 API
        None => crypto::generate_attachment_id(),  // Legacy API
    };

    if let Some(attachment) = &mut attachment {
        // v2 API

        // Check the actual size against the size initially provided by
        // the client. Upstream allows +/- 1 MiB deviation from this
        // size, but it's not clear when or why this is needed.
        const LEEWAY: i64 = 1024 * 1024; // 1 MiB
        let Some(max_size) = attachment.file_size.checked_add(LEEWAY) else {
            err!("Invalid attachment size max")
        };
        let Some(min_size) = attachment.file_size.checked_sub(LEEWAY) else {
            err!("Invalid attachment size min")
        };

        if (min_size..=max_size).contains(&size) {
            if size != attachment.file_size {
                // Update the attachment with the actual file size.
                attachment.file_size = size;
                attachment.save(&conn).await?;
            }
        } else {
            attachment.delete(&conn).await.ok();
            err!(format!("Attachment size mismatch (expected within [{min_size}, {max_size}], got {size})"));
        }
    } else {
        // Legacy API

        // SAFETY: This value is only stored in the database and is not used to access the file system.
        // As a result, the conditions specified by Rocket [0] are met and this is safe to use.
        // [0]: https://docs.rs/rocket/latest/rocket/fs/struct.FileName.html#-danger-
        let encrypted_filename = data.data.raw_name().map(|s| s.dangerous_unsafe_unsanitized_raw().to_string());

        if encrypted_filename.is_none() {
            err!("No filename provided")
        }
        if data.key.is_none() {
            err!("No attachment key provided")
        }
        let attachment =
            Attachment::new(file_id.clone(), cipher_id.clone(), encrypted_filename.unwrap(), size, data.key);
        attachment.save(&conn).await?;
    }

    save_temp_file(&PathType::Attachments, &format!("{cipher_id}/{file_id}"), data.data, true).await?;

    // With the v2 API, post_attachment_v2() already did this when it created the attachment record
    if attachment.is_none() {
        notify_attachment_created(&cipher, headers, &conn, &nt).await;
    }

    Ok((cipher, conn))
}

/// Sends the cipher update to the clients and logs the attachment event
async fn notify_attachment_created(cipher: &Cipher, headers: &Headers, conn: &DbConn, nt: &Notify<'_>) {
    nt.send_cipher_update(
        UpdateType::SyncCipherUpdate,
        cipher,
        &cipher.update_users_revision(conn).await,
        &headers.device,
        None,
        conn,
    )
    .await;

    if let Some(org_id) = &cipher.organization_uuid {
        log_event(
            EventType::CipherAttachmentCreated,
            &cipher.uuid,
            org_id,
            &headers.user.uuid,
            headers.device.atype,
            &headers.ip.ip,
            conn,
        )
        .await;
    }
}

/// v2 API for uploading the actual data content of an attachment.
/// This route needs a rank specified so that Rocket prioritizes the
/// /ciphers/<cipher_id>/attachment/v2 route, which would otherwise conflict
/// with this one.
#[post("/ciphers/<cipher_id>/attachment/<attachment_id>", format = "multipart/form-data", data = "<data>", rank = 1)]
async fn post_attachment_v2_data(
    cipher_id: CipherId,
    attachment_id: AttachmentId,
    data: Form<UploadData<'_>>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    let attachment = match Attachment::find_by_id(&attachment_id, &conn).await {
        Some(attachment) if cipher_id == attachment.cipher_uuid => Some(attachment),
        Some(_) => err!("Attachment doesn't belong to cipher"),
        None => err!("Attachment doesn't exist"),
    };

    // This request does not tell whether it is administrative, the member's own membership decides
    let Some(cipher) = Cipher::find_by_uuid(&cipher_id, &conn).await else {
        err!("Cipher doesn't exist")
    };
    let scope = cipher_scope_for_member(&cipher, &headers.user.uuid, &conn).await;

    save_attachment(attachment, cipher_id, data, &headers, scope, conn, nt).await?;

    Ok(())
}

/// The access for a route on `cipher` which does not tell which one it is.
async fn cipher_scope_for_member(cipher: &Cipher, user_id: &UserId, conn: &DbConn) -> CipherAccessScope {
    let Some(org_id) = cipher.organization_uuid.as_ref() else {
        return CipherAccessScope::User;
    };

    CipherAccessScope::for_member(Membership::find_confirmed_by_user_and_org(user_id, org_id, conn).await.as_ref())
}

/// Legacy API for creating an attachment associated with a cipher.
#[post("/ciphers/<cipher_id>/attachment", format = "multipart/form-data", data = "<data>")]
async fn post_attachment(
    cipher_id: CipherId,
    data: Form<UploadData<'_>>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    post_attachment_impl(cipher_id, data, headers, CipherAccessScope::User, conn, nt).await
}

#[post("/ciphers/<cipher_id>/attachment-admin", format = "multipart/form-data", data = "<data>")]
async fn post_attachment_admin(
    cipher_id: CipherId,
    data: Form<UploadData<'_>>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    post_attachment_impl(cipher_id, data, headers, CipherAccessScope::OrganizationAdmin, conn, nt).await
}

async fn post_attachment_impl(
    cipher_id: CipherId,
    data: Form<UploadData<'_>>,
    headers: Headers,
    scope: CipherAccessScope,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    // Setting this as None signifies to save_attachment() that it should create
    // the attachment database record as well as saving the data to disk.
    let attachment = None;

    let (cipher, conn) = save_attachment(attachment, cipher_id, data, &headers, scope, conn, nt).await?;

    Ok(Json(cipher_json_for_scope(&cipher, &headers, scope, &conn).await?))
}

#[post("/ciphers/<cipher_id>/attachment/<attachment_id>/share", format = "multipart/form-data", data = "<data>")]
async fn post_attachment_share(
    cipher_id: CipherId,
    attachment_id: AttachmentId,
    data: Form<UploadData<'_>>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    delete_cipher_attachment_by_id(&cipher_id, &attachment_id, &headers, CipherAccessScope::User, &conn, &nt).await?;
    post_attachment(cipher_id, data, headers, conn, nt).await
}

#[post("/ciphers/<cipher_id>/attachment/<attachment_id>/delete-admin")]
async fn delete_attachment_post_admin(
    cipher_id: CipherId,
    attachment_id: AttachmentId,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    delete_cipher_attachment_by_id(
        &cipher_id,
        &attachment_id,
        &headers,
        CipherAccessScope::OrganizationAdmin,
        &conn,
        &nt,
    )
    .await
}

#[post("/ciphers/<cipher_id>/attachment/<attachment_id>/delete")]
async fn delete_attachment_post(
    cipher_id: CipherId,
    attachment_id: AttachmentId,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    delete_attachment(cipher_id, attachment_id, headers, conn, nt).await
}

#[delete("/ciphers/<cipher_id>/attachment/<attachment_id>")]
async fn delete_attachment(
    cipher_id: CipherId,
    attachment_id: AttachmentId,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    delete_cipher_attachment_by_id(&cipher_id, &attachment_id, &headers, CipherAccessScope::User, &conn, &nt).await
}

#[delete("/ciphers/<cipher_id>/attachment/<attachment_id>/admin")]
async fn delete_attachment_admin(
    cipher_id: CipherId,
    attachment_id: AttachmentId,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    delete_cipher_attachment_by_id(
        &cipher_id,
        &attachment_id,
        &headers,
        CipherAccessScope::OrganizationAdmin,
        &conn,
        &nt,
    )
    .await
}

#[post("/ciphers/<cipher_id>/delete")]
async fn delete_cipher_post(cipher_id: CipherId, headers: Headers, conn: DbConn, nt: Notify<'_>) -> EmptyResult {
    delete_cipher_by_uuid(&cipher_id, &headers, CipherAccessScope::User, &conn, &CipherDeleteOptions::HardSingle, &nt)
        .await
    // permanent delete
}

#[post("/ciphers/<cipher_id>/delete-admin")]
async fn delete_cipher_post_admin(cipher_id: CipherId, headers: Headers, conn: DbConn, nt: Notify<'_>) -> EmptyResult {
    delete_cipher_by_uuid(
        &cipher_id,
        &headers,
        CipherAccessScope::OrganizationAdmin,
        &conn,
        &CipherDeleteOptions::HardSingle,
        &nt,
    )
    .await
    // permanent delete
}

#[put("/ciphers/<cipher_id>/delete")]
async fn delete_cipher_put(cipher_id: CipherId, headers: Headers, conn: DbConn, nt: Notify<'_>) -> EmptyResult {
    delete_cipher_by_uuid(&cipher_id, &headers, CipherAccessScope::User, &conn, &CipherDeleteOptions::SoftSingle, &nt)
        .await
    // soft delete
}

#[put("/ciphers/<cipher_id>/delete-admin")]
async fn delete_cipher_put_admin(cipher_id: CipherId, headers: Headers, conn: DbConn, nt: Notify<'_>) -> EmptyResult {
    delete_cipher_by_uuid(
        &cipher_id,
        &headers,
        CipherAccessScope::OrganizationAdmin,
        &conn,
        &CipherDeleteOptions::SoftSingle,
        &nt,
    )
    .await
    // soft delete
}

#[delete("/ciphers/<cipher_id>")]
async fn delete_cipher(cipher_id: CipherId, headers: Headers, conn: DbConn, nt: Notify<'_>) -> EmptyResult {
    delete_cipher_by_uuid(&cipher_id, &headers, CipherAccessScope::User, &conn, &CipherDeleteOptions::HardSingle, &nt)
        .await
    // permanent delete
}

#[delete("/ciphers/<cipher_id>/admin")]
async fn delete_cipher_admin(cipher_id: CipherId, headers: Headers, conn: DbConn, nt: Notify<'_>) -> EmptyResult {
    delete_cipher_by_uuid(
        &cipher_id,
        &headers,
        CipherAccessScope::OrganizationAdmin,
        &conn,
        &CipherDeleteOptions::HardSingle,
        &nt,
    )
    .await
    // permanent delete
}

#[delete("/ciphers", data = "<data>")]
async fn delete_cipher_selected(
    data: Json<CipherIdsData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    delete_multiple_ciphers(data, headers, CipherAccessScope::User, conn, CipherDeleteOptions::HardMulti, nt).await
    // permanent delete
}

#[post("/ciphers/delete", data = "<data>")]
async fn delete_cipher_selected_post(
    data: Json<CipherIdsData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    delete_multiple_ciphers(data, headers, CipherAccessScope::User, conn, CipherDeleteOptions::HardMulti, nt).await
    // permanent delete
}

#[put("/ciphers/delete", data = "<data>")]
async fn delete_cipher_selected_put(
    data: Json<CipherIdsData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    delete_multiple_ciphers(data, headers, CipherAccessScope::User, conn, CipherDeleteOptions::SoftMulti, nt).await
    // soft delete
}

#[delete("/ciphers/admin", data = "<data>")]
async fn delete_cipher_selected_admin(
    data: Json<CipherIdsData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    delete_multiple_ciphers(
        data,
        headers,
        CipherAccessScope::OrganizationAdmin,
        conn,
        CipherDeleteOptions::HardMulti,
        nt,
    )
    .await
    // permanent delete
}

#[post("/ciphers/delete-admin", data = "<data>")]
async fn delete_cipher_selected_post_admin(
    data: Json<CipherIdsData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    delete_multiple_ciphers(
        data,
        headers,
        CipherAccessScope::OrganizationAdmin,
        conn,
        CipherDeleteOptions::HardMulti,
        nt,
    )
    .await
    // permanent delete
}

#[put("/ciphers/delete-admin", data = "<data>")]
async fn delete_cipher_selected_put_admin(
    data: Json<CipherIdsData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    delete_multiple_ciphers(
        data,
        headers,
        CipherAccessScope::OrganizationAdmin,
        conn,
        CipherDeleteOptions::SoftMulti,
        nt,
    )
    .await
    // soft delete
}

#[put("/ciphers/<cipher_id>/restore")]
async fn restore_cipher_put(cipher_id: CipherId, headers: Headers, conn: DbConn, nt: Notify<'_>) -> JsonResult {
    restore_cipher_by_uuid(&cipher_id, &headers, false, CipherAccessScope::User, &conn, &nt).await
}

#[put("/ciphers/<cipher_id>/restore-admin")]
async fn restore_cipher_put_admin(cipher_id: CipherId, headers: Headers, conn: DbConn, nt: Notify<'_>) -> JsonResult {
    restore_cipher_by_uuid(&cipher_id, &headers, false, CipherAccessScope::OrganizationAdmin, &conn, &nt).await
}

#[put("/ciphers/restore-admin", data = "<data>")]
async fn restore_cipher_selected_admin(
    data: Json<CipherIdsData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    restore_multiple_ciphers(data, &headers, CipherAccessScope::OrganizationAdmin, &conn, &nt).await
}

#[put("/ciphers/restore", data = "<data>")]
async fn restore_cipher_selected(
    data: Json<CipherIdsData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    restore_multiple_ciphers(data, &headers, CipherAccessScope::User, &conn, &nt).await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MoveCipherData {
    #[serde(default, deserialize_with = "deser_opt_nonempty_str")]
    folder_id: Option<FolderId>,
    ids: Vec<CipherId>,
}

#[post("/ciphers/move", data = "<data>")]
async fn move_cipher_selected(
    data: Json<MoveCipherData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    let data = data.into_inner();
    let user_id = &headers.user.uuid;

    // Validate the cipher IDs are well-formed before they reach the query.
    // Unlike path parameters (UuidFromParam), IDs deserialized from a JSON body
    // are not checked, so a malformed value (e.g. one containing a NUL byte)
    // would otherwise reach the database and error out.
    for cipher_id in &data.ids {
        if uuid::Uuid::parse_str(cipher_id.as_ref()).is_err() {
            err!("Invalid cipher ID provided")
        }
    }

    if let Some(ref folder_id) = data.folder_id
        && Folder::find_by_uuid_and_user(folder_id, user_id, &conn).await.is_none()
    {
        err!("Invalid folder", "Folder does not exist or belongs to another user");
    }

    let cipher_count = data.ids.len();
    let mut single_cipher: Option<Cipher> = None;

    // TODO: Convert this to use a single query (or at least less) to update all items
    // Find all ciphers a user has access to, all others will be ignored
    let accessible_ciphers = Cipher::find_by_user_and_ciphers(user_id, &data.ids, &conn).await;
    let accessible_ciphers_count = accessible_ciphers.len();
    let mut move_result = Ok(());
    for cipher in accessible_ciphers {
        move_result = cipher.move_to_folder_without_revision_update(data.folder_id.clone(), user_id, &conn).await;
        if move_result.is_err() {
            break;
        }
        if cipher_count == 1 {
            single_cipher = Some(cipher);
        }
    }
    // Update the revision once for the whole batch. Also when a move failed halfway,
    // since the ciphers moved before it are already changed.
    if accessible_ciphers_count > 0 {
        User::update_uuid_revision(user_id, &conn).await;
    }
    move_result?;

    if let Some(cipher) = single_cipher {
        nt.send_cipher_update(
            UpdateType::SyncCipherUpdate,
            &cipher,
            std::slice::from_ref(user_id),
            &headers.device,
            None,
            &conn,
        )
        .await;
    } else {
        // Multi move actions do not send out a push for each cipher, we need to send a general sync here
        nt.send_user_update(UpdateType::SyncCiphers, &headers.user, headers.device.push_uuid.as_ref(), &conn).await;
    }

    if cipher_count != accessible_ciphers_count {
        err!(format!(
            "Not all ciphers are moved! {accessible_ciphers_count} of the selected {cipher_count} were moved."
        ))
    }

    Ok(())
}

#[put("/ciphers/move", data = "<data>")]
async fn move_cipher_selected_put(
    data: Json<MoveCipherData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    move_cipher_selected(data, headers, conn, nt).await
}

#[derive(FromForm)]
struct OrganizationIdData {
    #[field(name = "organizationId")]
    org_id: OrganizationId,
}

// Use the OrgIdGuard here, to ensure there an organization id present.
// If there is no organization id present, it should be forwarded to purge_personal_vault.
// This guard needs to be the first argument, else OwnerHeaders will be triggered which will logout the user.
#[post("/ciphers/purge?<organization..>", data = "<data>")]
async fn purge_org_vault(
    _org_id_guard: OrgIdGuard,
    organization: OrganizationIdData,
    data: Json<PasswordOrOtpData>,
    headers: OwnerHeaders,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    if organization.org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }

    let data: PasswordOrOtpData = data.into_inner();
    let mut user = headers.user;

    data.validate(&mut user, &conn).await?;

    match Membership::find_confirmed_by_user_and_org(&user.uuid, &organization.org_id, &conn).await {
        Some(member) if member.atype == MembershipType::Owner => {
            Cipher::purge_organization(&organization.org_id, &conn).await?;
            nt.send_user_update(UpdateType::SyncVault, &user, headers.device.push_uuid.as_ref(), &conn).await;

            log_event(
                EventType::OrganizationPurgedVault,
                &organization.org_id,
                &organization.org_id,
                &user.uuid,
                headers.device.atype,
                &headers.ip.ip,
                &conn,
            )
            .await;

            Ok(())
        }
        _ => err!("You don't have permission to purge the organization vault"),
    }
}

#[post("/ciphers/purge", data = "<data>")]
async fn purge_personal_vault(
    data: Json<PasswordOrOtpData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    let data: PasswordOrOtpData = data.into_inner();
    let mut user = headers.user;

    data.validate(&mut user, &conn).await?;

    for cipher in Cipher::find_owned_by_user(&user.uuid, &conn).await {
        cipher.delete(&conn).await?;
    }

    for f in Folder::find_by_user(&user.uuid, &conn).await {
        f.delete(&conn).await?;
    }

    user.update_revision(&conn).await?;
    nt.send_user_update(UpdateType::SyncVault, &user, headers.device.push_uuid.as_ref(), &conn).await;

    Ok(())
}

#[put("/ciphers/<cipher_id>/archive")]
async fn archive_cipher_put(cipher_id: CipherId, headers: Headers, conn: DbConn, nt: Notify<'_>) -> JsonResult {
    archive_cipher(&cipher_id, &headers, false, &conn, &nt).await
}

#[put("/ciphers/archive", data = "<data>")]
async fn archive_cipher_selected(
    data: Json<CipherIdsData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    archive_multiple_ciphers(data, &headers, &conn, &nt).await
}

#[put("/ciphers/<cipher_id>/unarchive")]
async fn unarchive_cipher_put(cipher_id: CipherId, headers: Headers, conn: DbConn, nt: Notify<'_>) -> JsonResult {
    unarchive_cipher(&cipher_id, &headers, false, &conn, &nt).await
}

#[put("/ciphers/unarchive", data = "<data>")]
async fn unarchive_cipher_selected(
    data: Json<CipherIdsData>,
    headers: Headers,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    unarchive_multiple_ciphers(data, &headers, &conn, &nt).await
}

#[derive(PartialEq)]
pub enum CipherDeleteOptions {
    SoftSingle,
    SoftMulti,
    HardSingle,
    HardMulti,
}

async fn delete_cipher_by_uuid(
    cipher_id: &CipherId,
    headers: &Headers,
    scope: CipherAccessScope,
    conn: &DbConn,
    delete_options: &CipherDeleteOptions,
    nt: &Notify<'_>,
) -> EmptyResult {
    let Some(mut cipher) = Cipher::find_by_uuid(cipher_id, conn).await else {
        err!("Cipher doesn't exist")
    };

    if !cipher.is_deletable_by_user(&headers.user.uuid, scope, conn).await {
        err!("Cipher can't be deleted by user")
    }

    if *delete_options == CipherDeleteOptions::SoftSingle || *delete_options == CipherDeleteOptions::SoftMulti {
        cipher.deleted_at = Some(Utc::now().naive_utc());
        cipher.save(conn).await?;
        if *delete_options == CipherDeleteOptions::SoftSingle {
            nt.send_cipher_update(
                UpdateType::SyncCipherUpdate,
                &cipher,
                &cipher.update_users_revision(conn).await,
                &headers.device,
                None,
                conn,
            )
            .await;
        }
    } else if *delete_options == CipherDeleteOptions::HardSingle {
        // Before the deletion removes the collections that decide who has to sync: without them, the cipher would
        // count as unassigned and reach everybody with organization-wide access, also for My Items.
        let user_ids = cipher.update_users_revision(conn).await;
        cipher.delete(conn).await?;
        nt.send_cipher_update(UpdateType::SyncLoginDelete, &cipher, &user_ids, &headers.device, None, conn).await;
    } else {
        cipher.delete(conn).await?;
    }

    if let Some(org_id) = cipher.organization_uuid {
        let event_type = if *delete_options == CipherDeleteOptions::SoftSingle
            || *delete_options == CipherDeleteOptions::SoftMulti
        {
            EventType::CipherSoftDeleted
        } else {
            EventType::CipherDeleted
        };

        log_event(event_type, &cipher.uuid, &org_id, &headers.user.uuid, headers.device.atype, &headers.ip.ip, conn)
            .await;
    }

    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CipherIdsData {
    ids: HashSet<CipherId>,
}

/// Like upstream, the administrative routes delete or restore all the ciphers or none
async fn check_multiple_ciphers(
    ids: &HashSet<CipherId>,
    headers: &Headers,
    scope: CipherAccessScope,
    conn: &DbConn,
) -> EmptyResult {
    if scope == CipherAccessScope::OrganizationAdmin {
        for id in ids {
            let Some(cipher) = Cipher::find_by_uuid(id, conn).await else {
                err!("Cipher doesn't exist")
            };
            if !cipher.is_deletable_by_user(&headers.user.uuid, scope, conn).await {
                err!("Cipher can't be deleted or restored by user")
            }
        }
    }
    Ok(())
}

async fn delete_multiple_ciphers(
    data: Json<CipherIdsData>,
    headers: Headers,
    scope: CipherAccessScope,
    conn: DbConn,
    delete_options: CipherDeleteOptions,
    nt: Notify<'_>,
) -> EmptyResult {
    let data = data.into_inner();
    check_multiple_ciphers(&data.ids, &headers, scope, &conn).await?;

    for cipher_id in data.ids {
        if let error @ Err(_) = delete_cipher_by_uuid(&cipher_id, &headers, scope, &conn, &delete_options, &nt).await {
            return error;
        }
    }

    // Multi delete actions do not send out a push for each cipher, we need to send a general sync here
    nt.send_user_update(UpdateType::SyncCiphers, &headers.user, headers.device.push_uuid.as_ref(), &conn).await;

    Ok(())
}

async fn restore_cipher_by_uuid(
    cipher_id: &CipherId,
    headers: &Headers,
    multi_restore: bool,
    scope: CipherAccessScope,
    conn: &DbConn,
    nt: &Notify<'_>,
) -> JsonResult {
    let Some(mut cipher) = Cipher::find_by_uuid(cipher_id, conn).await else {
        err!("Cipher doesn't exist")
    };

    if !cipher.is_deletable_by_user(&headers.user.uuid, scope, conn).await {
        err!("Cipher can't be restored by user")
    }

    cipher.deleted_at = None;
    cipher.save(conn).await?;

    if !multi_restore {
        nt.send_cipher_update(
            UpdateType::SyncCipherUpdate,
            &cipher,
            &cipher.update_users_revision(conn).await,
            &headers.device,
            None,
            conn,
        )
        .await;
    }

    if let Some(org_id) = &cipher.organization_uuid {
        log_event(
            EventType::CipherRestored,
            &cipher.uuid.clone(),
            org_id,
            &headers.user.uuid,
            headers.device.atype,
            &headers.ip.ip,
            conn,
        )
        .await;
    }

    Ok(Json(cipher_json_for_scope(&cipher, headers, scope, conn).await?))
}

async fn restore_multiple_ciphers(
    data: Json<CipherIdsData>,
    headers: &Headers,
    scope: CipherAccessScope,
    conn: &DbConn,
    nt: &Notify<'_>,
) -> JsonResult {
    let data = data.into_inner();
    check_multiple_ciphers(&data.ids, headers, scope, conn).await?;

    let mut ciphers: Vec<Value> = Vec::new();
    for cipher_id in data.ids {
        match restore_cipher_by_uuid(&cipher_id, headers, true, scope, conn, nt).await {
            Ok(json) => ciphers.push(json.into_inner()),
            err => return err,
        }
    }

    // Multi move actions do not send out a push for each cipher, we need to send a general sync here
    nt.send_user_update(UpdateType::SyncCiphers, &headers.user, headers.device.push_uuid.as_ref(), conn).await;

    Ok(Json(json!({
      "data": ciphers,
      "object": "list",
      "continuationToken": null
    })))
}

async fn delete_cipher_attachment_by_id(
    cipher_id: &CipherId,
    attachment_id: &AttachmentId,
    headers: &Headers,
    scope: CipherAccessScope,
    conn: &DbConn,
    nt: &Notify<'_>,
) -> JsonResult {
    let Some(attachment) = Attachment::find_by_id(attachment_id, conn).await else {
        err!("Attachment doesn't exist")
    };

    if &attachment.cipher_uuid != cipher_id {
        err!("Attachment from other cipher")
    }

    let Some(cipher) = Cipher::find_by_uuid(cipher_id, conn).await else {
        err!("Cipher doesn't exist")
    };

    if !cipher.is_deletable_by_user(&headers.user.uuid, scope, conn).await {
        err!("Cipher cannot be deleted by user")
    }

    // Delete attachment
    attachment.delete(conn).await?;
    nt.send_cipher_update(
        UpdateType::SyncCipherUpdate,
        &cipher,
        &cipher.update_users_revision(conn).await,
        &headers.device,
        None,
        conn,
    )
    .await;

    if let Some(ref org_id) = cipher.organization_uuid {
        log_event(
            EventType::CipherAttachmentDeleted,
            &cipher.uuid,
            org_id,
            &headers.user.uuid,
            headers.device.atype,
            &headers.ip.ip,
            conn,
        )
        .await;
    }
    let cipher_json = cipher_json_for_scope(&cipher, headers, scope, conn).await?;
    Ok(Json(json!({"cipher":cipher_json})))
}

async fn archive_cipher(
    cipher_id: &CipherId,
    headers: &Headers,
    multi_archive: bool,
    conn: &DbConn,
    nt: &Notify<'_>,
) -> JsonResult {
    let Some(cipher) = Cipher::find_by_uuid(cipher_id, conn).await else {
        err!("Cipher doesn't exist")
    };

    if !cipher.is_accessible_to_user(&headers.user.uuid, CipherAccessScope::User, conn).await {
        err!("Cipher is not accessible for the current user")
    }

    cipher.set_archived_at(Utc::now().naive_utc(), &headers.user.uuid, conn).await?;

    if !multi_archive {
        nt.send_cipher_update(
            UpdateType::SyncCipherUpdate,
            &cipher,
            &cipher.update_users_revision(conn).await,
            &headers.device,
            None,
            conn,
        )
        .await;
    }

    Ok(Json(cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, conn).await?))
}

async fn unarchive_cipher(
    cipher_id: &CipherId,
    headers: &Headers,
    multi_unarchive: bool,
    conn: &DbConn,
    nt: &Notify<'_>,
) -> JsonResult {
    let Some(cipher) = Cipher::find_by_uuid(cipher_id, conn).await else {
        err!("Cipher doesn't exist")
    };

    if !cipher.is_accessible_to_user(&headers.user.uuid, CipherAccessScope::User, conn).await {
        err!("Cipher is not accessible for the current user")
    }

    cipher.unarchive(&headers.user.uuid, conn).await?;

    if !multi_unarchive {
        nt.send_cipher_update(
            UpdateType::SyncCipherUpdate,
            &cipher,
            &cipher.update_users_revision(conn).await,
            &headers.device,
            None,
            conn,
        )
        .await;
    }

    Ok(Json(cipher.to_json(&headers.host, &headers.user.uuid, None, CipherSyncType::User, conn).await?))
}

async fn archive_multiple_ciphers(
    data: Json<CipherIdsData>,
    headers: &Headers,
    conn: &DbConn,
    nt: &Notify<'_>,
) -> JsonResult {
    let data = data.into_inner();

    let mut ciphers: Vec<Value> = Vec::new();
    for cipher_id in data.ids {
        match archive_cipher(&cipher_id, headers, true, conn, nt).await {
            Ok(json) => ciphers.push(json.into_inner()),
            err => return err,
        }
    }

    // Multi archive does not send out a push for each cipher, we need to send a general sync here
    nt.send_user_update(UpdateType::SyncCiphers, &headers.user, headers.device.push_uuid.as_ref(), conn).await;

    Ok(Json(json!({
      "data": ciphers,
      "object": "list",
      "continuationToken": null
    })))
}

async fn unarchive_multiple_ciphers(
    data: Json<CipherIdsData>,
    headers: &Headers,
    conn: &DbConn,
    nt: &Notify<'_>,
) -> JsonResult {
    let data = data.into_inner();

    let mut ciphers: Vec<Value> = Vec::new();
    for cipher_id in data.ids {
        match unarchive_cipher(&cipher_id, headers, true, conn, nt).await {
            Ok(json) => ciphers.push(json.into_inner()),
            err => return err,
        }
    }

    // Multi unarchive does not send out a push for each cipher, we need to send a general sync here
    nt.send_user_update(UpdateType::SyncCiphers, &headers.user, headers.device.push_uuid.as_ref(), conn).await;

    Ok(Json(json!({
      "data": ciphers,
      "object": "list",
      "continuationToken": null
    })))
}

/// This will hold all the necessary data to improve a full sync of all the ciphers
/// It can be used during the `Cipher::to_json()` call.
/// It will prevent the so called N+1 SQL issue by running just a few queries which will hold all the data needed.
/// This will not improve the speed of a single cipher.to_json() call that much, so better not to use it for those calls.
pub struct CipherSyncData {
    pub cipher_attachments: HashMap<CipherId, Vec<Attachment>>,
    pub cipher_folders: HashMap<CipherId, FolderId>,
    pub cipher_favorites: HashSet<CipherId>,
    pub cipher_collections: HashMap<CipherId, Vec<CollectionId>>,
    pub cipher_archives: HashMap<CipherId, NaiveDateTime>,
    pub members: HashMap<OrganizationId, Membership>,
    pub user_collections: HashMap<CollectionId, CollectionUser>,
    pub user_collections_groups: HashMap<CollectionId, CollectionGroup>,
    pub user_group_full_access_for_organizations: HashSet<OrganizationId>,
    pub my_items_only_ciphers: HashSet<CipherId>,
}

#[derive(Eq, PartialEq)]
pub enum CipherSyncType {
    User,
    Organization,
}

impl CipherSyncData {
    pub async fn new(user_id: &UserId, sync_type: CipherSyncType, conn: &DbConn) -> Self {
        let cipher_folders: HashMap<CipherId, FolderId>;
        let cipher_favorites: HashSet<CipherId>;
        let cipher_archives: HashMap<CipherId, NaiveDateTime>;
        match sync_type {
            // User Sync supports Folders, Favorites, and Archives
            CipherSyncType::User => {
                // Generate a HashMap with the Cipher UUID as key and the Folder UUID as value
                cipher_folders = FolderCipher::find_by_user(user_id, conn).await.into_iter().collect();

                // Generate a HashSet of all the Cipher UUID's which are marked as favorite
                cipher_favorites = Favorite::get_all_cipher_uuid_by_user(user_id, conn).await.into_iter().collect();

                // Generate a HashMap with the Cipher UUID as key and the archived date time as value
                cipher_archives = Archive::find_by_user(user_id, conn).await.into_iter().collect();
            }
            // Organization Sync does not support Folders, Favorites, or Archives.
            // If these are set, it will cause issues in the web-vault.
            CipherSyncType::Organization => {
                cipher_folders = HashMap::new();
                cipher_favorites = HashSet::new();
                cipher_archives = HashMap::new();
            }
        }

        // Generate a HashMap with the Organization UUID as key and the Membership record
        let members: HashMap<OrganizationId, Membership> = Membership::find_confirmed_by_user(user_id, conn)
            .await
            .into_iter()
            .map(|m| (m.org_uuid.clone(), m))
            .collect();

        // Generate a list of Cipher UUID's containing a Vec with one or more Attachment records
        let orgs: Vec<OrganizationId> = members.keys().cloned().collect();
        let attachments = Attachment::find_all_by_user_and_orgs(user_id, &orgs, conn).await;
        let mut cipher_attachments: HashMap<CipherId, Vec<Attachment>> = HashMap::with_capacity(attachments.len());
        for attachment in attachments {
            cipher_attachments.entry(attachment.cipher_uuid.clone()).or_default().push(attachment);
        }

        // Generate a HashMap with the Cipher UUID as key and one or more Collection UUID's. The organization vault
        // lists every collection of its ciphers instead, so it fills this map itself.
        let mut cipher_collections: HashMap<CipherId, Vec<CollectionId>> = HashMap::new();
        if sync_type == CipherSyncType::User {
            for (cipher, collection) in Cipher::get_collections_with_cipher_by_user(user_id.clone(), None, conn).await {
                cipher_collections.entry(cipher).or_default().push(collection);
            }
        }

        // Generate a HashMap with the User_Collections UUID as key and the CollectionUser record
        let user_collections: HashMap<CollectionId, CollectionUser> = CollectionUser::find_by_user(user_id, conn)
            .await
            .into_iter()
            .map(|uc| (uc.collection_uuid.clone(), uc))
            .collect();

        // Generate a HashMap with the collections_uuid as key and the CollectionGroup record
        let user_collections_groups: HashMap<CollectionId, CollectionGroup> = if CONFIG.org_groups_enabled() {
            CollectionGroup::find_by_user(user_id, None, conn).await.into_iter().fold(
                HashMap::new(),
                |mut combined_permissions, cg| {
                    combined_permissions
                        .entry(cg.collections_uuid.clone())
                        .and_modify(|existing| {
                            // Like upstream, the highest ranked assignment of the groups, not the flags of several
                            let access = (cg.read_only, cg.hide_passwords, cg.manage);
                            if access_rank(access)
                                > access_rank((existing.read_only, existing.hide_passwords, existing.manage))
                            {
                                (existing.read_only, existing.hide_passwords, existing.manage) = access;
                            }
                        })
                        .or_insert(cg);
                    combined_permissions
                },
            )
        } else {
            HashMap::new()
        };

        // Get all organizations that the given user has full access to via group assignment
        let user_group_full_access_for_organizations: HashSet<OrganizationId> = if CONFIG.org_groups_enabled() {
            Group::get_orgs_by_user_with_full_access(user_id, conn).await.into_iter().collect()
        } else {
            HashSet::new()
        };

        // Only organization-wide access has to leave out the items stored only in a member's My Items, and only
        // the user's vault checks the access restrictions at all
        let my_items_only_ciphers = match sync_type {
            CipherSyncType::User => {
                let full_access_orgs = members
                    .values()
                    .filter(|m| m.has_full_access() || user_group_full_access_for_organizations.contains(&m.org_uuid))
                    .map(|m| m.org_uuid.clone())
                    .collect();
                CollectionCipher::find_my_items_only_by_orgs(full_access_orgs, conn).await
            }
            CipherSyncType::Organization => HashSet::new(),
        };

        Self {
            cipher_attachments,
            cipher_folders,
            cipher_favorites,
            cipher_collections,
            cipher_archives,
            members,
            user_collections,
            user_collections_groups,
            user_group_full_access_for_organizations,
            my_items_only_ciphers,
        }
    }
}

#[cfg(all(test, sqlite))]
mod custom_role_tests {
    use super::*;
    use crate::{
        api::notifications::{WS_USERS, WebSocketUsers},
        auth::ClientIp,
        db::{models::Device, test_db},
    };
    use chrono::Datelike;
    use diesel::connection::SimpleConnection;
    use std::sync::Arc;

    #[test]
    fn personal_import_is_all_or_nothing() {
        test_db::run(async |db| {
            let conn = db.conn();
            let mut user = User::new("import@example.com", None);
            user.save(&conn).await.unwrap();
            let rocket = rocket::build().manage(Arc::clone(&WS_USERS));
            let notify = rocket.state::<Arc<WebSocketUsers>>().unwrap();
            for valid in [false, true] {
                conn.run(|db| db.batch_execute("UPDATE users SET updated_at='2000-01-01 00:00:00'")).await.unwrap();
                if !valid {
                    // The second cipher fails once the folder and the first cipher are written
                    conn.run(|db| {
                        db.batch_execute(
                            "CREATE TRIGGER reject_cipher BEFORE INSERT ON ciphers WHEN (SELECT COUNT(*) FROM ciphers) = 1
                            BEGIN SELECT RAISE(ABORT, 'test failure'); END",
                        )
                    })
                    .await
                    .unwrap();
                }
                let payload = json!({
                    "ciphers": [
                        {"name": "First", "type": 2, "encryptedFor": user.uuid, "secureNote": {"type": 0}},
                        {"name": "Second", "type": 2, "encryptedFor": user.uuid, "secureNote": {"type": 0}},
                    ],
                    "folders": [{"name": "Folder"}],
                    "folderRelationships": [{"key": 0, "value": 0}],
                });
                let headers = Headers {
                    host: "http://localhost".into(),
                    device: Device::new("test".to_owned().into(), user.uuid.clone(), "test".into(), 1),
                    user: User::find_by_uuid(&user.uuid, &conn).await.unwrap(),
                    ip: ClientIp {
                        ip: "127.0.0.1".parse().unwrap(),
                    },
                };
                let result = post_ciphers_import(
                    Json(serde_json::from_value(payload).unwrap()),
                    headers,
                    db.conn(),
                    notify.into(),
                )
                .await;
                conn.run(|db| db.batch_execute("DROP TRIGGER IF EXISTS reject_cipher")).await.unwrap();
                assert_eq!(result.is_ok(), valid);
                assert_eq!(
                    Cipher::find_owned_by_user(&user.uuid, &conn).await.len(),
                    if valid {
                        2
                    } else {
                        0
                    }
                );
                assert_eq!(Folder::find_by_user(&user.uuid, &conn).await.len(), usize::from(valid));
                assert_eq!(FolderCipher::find_by_user(&user.uuid, &conn).await.len(), usize::from(valid));
                let revision = User::find_by_uuid(&user.uuid, &conn).await.unwrap().updated_at;
                assert_eq!(revision.year() > 2000, valid);
            }
        });
    }

    #[test]
    fn bulk_share_preserves_vault_scope_collection_ids_and_user_revisions() {
        test_db::run(async |db| {
            let conn = db.conn();
            let (org, user, mut member) = test_db::custom_member(&conn, CustomPermission::EditAnyCollection).await;
            let (reader, _) = test_db::member(&conn, &org.uuid, MembershipType::User, &[]).await;
            let collection = test_db::collection(&conn, &org.uuid).await;
            let hidden = test_db::collection(&conn, &org.uuid).await;
            CollectionUser::save(&reader.uuid, &collection.uuid, false, false, false, &conn).await.unwrap();
            let mut ids = Vec::new();
            for _ in 0..2 {
                let mut cipher = Cipher::new(2);
                cipher.name = "Personal".into();
                cipher.user_uuid = Some(user.uuid.clone());
                cipher.save(&conn).await.unwrap();
                ids.push(cipher.uuid);
            }
            let rocket = rocket::build().manage(Arc::clone(&WS_USERS));
            let notify = rocket.state::<Arc<WebSocketUsers>>().unwrap();
            for assigned in [false, true] {
                if assigned {
                    CollectionUser::save(&user.uuid, &collection.uuid, false, false, true, &conn).await.unwrap();
                }
                conn.run(|db| db.batch_execute("UPDATE users SET updated_at='2000-01-01 00:00:00'")).await.unwrap();
                let ciphers = ids
                    .iter()
                    .map(|id| {
                        serde_json::from_value(json!({
                            "id": id, "name": "Shared", "type": 2, "organizationId": org.uuid,
                            "encryptedFor": user.uuid, "secureNote": {"type": 0}
                        }))
                        .unwrap()
                    })
                    .collect();
                let headers = Headers {
                    host: "http://localhost".into(),
                    device: Device::new("test".to_owned().into(), user.uuid.clone(), "test".into(), 1),
                    user: User::find_by_uuid(&user.uuid, &conn).await.unwrap(),
                    ip: ClientIp {
                        ip: "127.0.0.1".parse().unwrap(),
                    },
                };
                let result = put_cipher_share_selected(
                    Json(ShareSelectedCipherData {
                        ciphers,
                        collection_ids: vec![collection.uuid.clone()],
                    }),
                    headers,
                    db.conn(),
                    notify.into(),
                )
                .await;
                assert_eq!(result.is_ok(), assigned);
                if assigned {
                    let response = result.unwrap().into_inner();
                    assert_eq!(response["object"], "list");
                    let ciphers = response["data"].as_array().unwrap();
                    assert_eq!(ciphers.len(), ids.len());
                    for cipher in ciphers {
                        assert_eq!(cipher["object"], "cipherMini");
                        assert_eq!(cipher["organizationId"], json!(org.uuid));
                        assert!(cipher.get("collectionIds").is_none());
                        assert!(cipher.get("edit").is_none());
                    }
                }
                for id in &ids {
                    let cipher = Cipher::find_by_uuid(id, &conn).await.unwrap();
                    assert_eq!(cipher.organization_uuid.as_ref(), assigned.then_some(&org.uuid));
                    assert_eq!(cipher.user_uuid.as_ref(), (!assigned).then_some(&user.uuid));
                }
                let revision = User::find_by_uuid(&reader.uuid, &conn).await.unwrap().updated_at;
                assert_eq!(revision.year() > 2000, assigned);
            }
            let mut cipher = Cipher::find_by_uuid(&ids[0], &conn).await.unwrap();
            CollectionCipher::save(&cipher.uuid, &hidden.uuid, &conn).await.unwrap();
            let personal =
                cipher.to_json("http://localhost", &user.uuid, None, CipherSyncType::User, &conn).await.unwrap();
            let admin = cipher.to_json_org_admin("http://localhost", &member.user_uuid, &conn).await.unwrap();
            assert_eq!(personal["collectionIds"], json!([collection.uuid]));
            let admin_ids = admin["collectionIds"].as_array().unwrap();
            assert_eq!(admin_ids.len(), 2);
            assert!(admin_ids.contains(&json!(collection.uuid)));
            assert!(admin_ids.contains(&json!(hidden.uuid)));
            // Exercise PR2's SQL authorization independently of Custom permission support added in PR3.
            let sql = format!("DELETE FROM users_collections WHERE user_uuid='{}'", user.uuid);
            conn.run(move |c| c.batch_execute(&sql)).await.unwrap();
            let foreign = test_db::organization(&conn).await;
            let admin_scope = CipherAccessScope::requested(Some(true));
            assert_eq!(admin_scope, CipherAccessScope::OrganizationAdmin);
            assert_eq!(CipherAccessScope::for_member(None), CipherAccessScope::User);
            for request in [None, Some(false)] {
                assert_eq!(CipherAccessScope::requested(request), CipherAccessScope::User);
            }
            for (role, status, all, allowed) in [
                (MembershipType::User, 2, false, false),
                (MembershipType::Custom, 2, false, false),
                (MembershipType::Manager, 2, false, false),
                (MembershipType::Manager, 2, true, true),
                (MembershipType::Owner, 2, false, true),
                (MembershipType::Admin, 2, false, true),
                (MembershipType::Admin, 1, false, false),
                (MembershipType::Admin, -126, false, false),
            ] {
                member.set_type(role);
                member.status = status;
                member.access_all = all;
                member.save(&conn).await.unwrap();
                assert_eq!(
                    CipherAccessScope::for_member(Some(&member)),
                    if allowed {
                        admin_scope
                    } else {
                        CipherAccessScope::User
                    }
                );
                for org_id in [&org.uuid, &foreign.uuid] {
                    cipher.organization_uuid = Some(org_id.clone());
                    for scope in [CipherAccessScope::User, admin_scope] {
                        assert_eq!(
                            cipher.is_write_accessible_to_user(&user.uuid, scope, &conn).await,
                            allowed && org_id == &org.uuid
                        );
                    }
                }
            }
        });
    }
}
