use std::{borrow::Cow, collections::HashSet};

use chrono::{NaiveDateTime, TimeDelta, Utc};
use derive_more::{AsRef, Deref, Display, From};
use diesel::prelude::*;
use serde_json::Value;

use crate::{
    CONFIG,
    api::{
        EmptyResult,
        core::{CipherData, CipherSyncData, CipherSyncType},
    },
    db::{
        DbConn, DbConnInner,
        schema::{
            ciphers, ciphers_collections, collections, collections_groups, folders, folders_ciphers, groups,
            groups_users, users_collections, users_organizations,
        },
    },
    error::MapResult,
    util::{LowerCase, convert_json_key_lcase_first},
};
use macros::UuidFromParam;

use super::{
    Archive, Attachment, CollectionCipher, CollectionId, Favorite, FolderCipher, FolderId, Group, Membership,
    MembershipStatus, OrganizationId, User, UserId, access_rank,
    organization::{ORG_ADMIN_ATYPES, custom_edit_any_collection},
};

#[derive(Identifiable, Queryable, Insertable, AsChangeset)]
#[diesel(table_name = ciphers)]
#[diesel(treat_none_as_null = true)]
#[diesel(primary_key(uuid))]
pub struct Cipher {
    pub uuid: CipherId,
    pub created_at: NaiveDateTime,
    pub updated_at: NaiveDateTime,

    pub user_uuid: Option<UserId>,
    pub organization_uuid: Option<OrganizationId>,

    pub key: Option<String>,

    // See (v2026.7.0): https://github.com/bitwarden/server/blob/5d4461aa42cadbacfef8fe2166c5453a5c52773a/src/Core/Vault/Enums/CipherType.cs
    // Login = 1,
    // SecureNote = 2,
    // Card = 3,
    // Identity = 4,
    // SSHKey = 5
    // BankAccount = 6,
    // DriversLicense = 7,
    // Passport = 8,
    pub atype: i32,
    pub name: String,
    pub notes: Option<String>,
    pub fields: Option<String>,

    pub data: String,

    pub password_history: Option<String>,
    pub deleted_at: Option<NaiveDateTime>,
    pub reprompt: Option<i32>,
}

/// Whether `data` is a v2 cipher blob, recognized like upstream by a top-level `format_version` key.
///
/// Ref: <https://github.com/bitwarden/server/blob/9030c42bf7d8f9ac2ff9fee85c39588d5eb81499/src/Core/Vault/Entities/Cipher.cs#L36-L41>
pub fn is_data_blob_encrypted(data: &str) -> bool {
    serde_json::from_str::<Value>(data).is_ok_and(|d| is_blob_value(&d))
}

/// [`is_data_blob_encrypted`] for `data` that was already parsed.
fn is_blob_value(data: &Value) -> bool {
    data.get("format_version").is_some()
}

pub enum RepromptType {
    None = 0,
    Password = 1,
}

/// Which access a cipher operation is authorized with.
///
/// The administrative cipher routes (`/ciphers/<id>/admin` and friends) are served by the same handlers as the
/// regular vault routes, so the handlers state which one applies. They only differ for a Custom member with Edit
/// any collection, who reaches every cipher of the organization on the administrative routes, but keeps their
/// own vault limited to the collections they are assigned to.
///
/// They also differ for the items stored only in a member's My Items collection: like upstream, members with
/// organization-wide cipher authority reach those through the administrative routes, never in their vault.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CipherAccessScope {
    User,
    OrganizationAdmin,
}

impl CipherAccessScope {
    /// Whether `member` reaches every cipher of their organization with this access.
    fn reaches_all_ciphers(self, member: &Membership) -> bool {
        match self {
            Self::User => member.has_full_access(),
            Self::OrganizationAdmin => member.can_edit_any_collection(),
        }
    }

    /// The access the v2 attachment upload asks for with `adminRequest`. The client picks it, so it grants nothing by
    /// itself: only a member who may edit any collection reaches more with the administrative one.
    pub fn requested(admin_request: Option<bool>) -> Self {
        if admin_request == Some(true) {
            Self::OrganizationAdmin
        } else {
            Self::User
        }
    }

    /// The access for a route that does not tell which one it is, from the member's own membership.
    pub fn for_member(member: Option<&Membership>) -> Self {
        if member.is_some_and(Membership::can_edit_any_collection) {
            Self::OrganizationAdmin
        } else {
            Self::User
        }
    }
}

/// Local methods
impl Cipher {
    /// The name is set when the data is saved, since a blob-encrypted cipher has it inside `data`
    pub fn new(atype: i32) -> Self {
        let now = Utc::now().naive_utc();

        Self {
            uuid: CipherId(crate::util::get_uuid()),
            created_at: now,
            updated_at: now,

            user_uuid: None,
            organization_uuid: None,

            key: None,

            atype,
            name: String::new(),

            notes: None,
            fields: None,

            data: String::new(),
            password_history: None,
            deleted_at: None,
            reprompt: None,
        }
    }

    pub fn validate_cipher_data(cipher_data: &[CipherData]) -> EmptyResult {
        let mut validation_errors = serde_json::Map::new();
        let max_note_size = CONFIG._max_note_size();
        let max_note_size_msg =
            format!("The field Notes exceeds the maximum encrypted value length of {max_note_size} characters.");
        for (index, cipher) in cipher_data.iter().enumerate() {
            // Validate the note size and if it is exceeded return a warning
            if let Some(note) = &cipher.notes
                && note.len() > max_note_size
            {
                validation_errors
                    .insert(format!("Ciphers[{index}].Notes"), serde_json::to_value([&max_note_size_msg]).unwrap());
            }

            let is_blob = cipher.is_blob();
            if let Err(e) = cipher.validate_content(is_blob) {
                validation_errors
                    .insert(format!("Ciphers[{index}].{}", e.field), serde_json::to_value([e.message]).unwrap());
            }
            if let Err(e) = cipher.validate_type_data(is_blob) {
                validation_errors
                    .insert(format!("Ciphers[{index}].Type"), serde_json::to_value([e.message()]).unwrap());
            }

            // Validate the password history if it contains `null` values and if so, return a warning
            if let Some(Value::Array(password_history)) = &cipher.password_history {
                for pwh in password_history {
                    if let Value::Object(pwo) = pwh
                        && pwo.get("password").is_some_and(|p| !p.is_string())
                    {
                        validation_errors.insert(
                            format!("Ciphers[{index}].Notes"),
                            serde_json::to_value([
                                "The password history contains a `null` value. Only strings are allowed.",
                            ])
                            .unwrap(),
                        );
                        break;
                    }
                }
            }
        }

        if !validation_errors.is_empty() {
            let err_json = json!({
                "message": "The model state is invalid.",
                "validationErrors" : validation_errors,
                "object": "error"
            });
            err_json!(err_json, "Import validation errors")
        }

        Ok(())
    }
}

/// Database methods
impl Cipher {
    pub async fn to_json(
        &self,
        host: &str,
        user_uuid: &UserId,
        cipher_sync_data: Option<&CipherSyncData>,
        sync_type: CipherSyncType,
        conn: &DbConn,
    ) -> Result<Value, crate::Error> {
        self.to_json_scoped(host, user_uuid, cipher_sync_data, sync_type, CipherAccessScope::User, conn).await
    }

    /// [`Cipher::to_json`] for an administrative route, telling what the member may do with the cipher there.
    pub async fn to_json_org_admin(
        &self,
        host: &str,
        user_uuid: &UserId,
        conn: &DbConn,
    ) -> Result<Value, crate::Error> {
        self.to_json_scoped(host, user_uuid, None, CipherSyncType::User, CipherAccessScope::OrganizationAdmin, conn)
            .await
    }

    pub async fn to_json_org_admin_collections(
        &self,
        host: &str,
        user_uuid: &UserId,
        conn: &DbConn,
    ) -> Result<Value, crate::Error> {
        self.to_json_scoped(
            host,
            user_uuid,
            None,
            CipherSyncType::Organization,
            CipherAccessScope::OrganizationAdmin,
            conn,
        )
        .await
    }

    async fn to_json_scoped(
        &self,
        host: &str,
        user_uuid: &UserId,
        cipher_sync_data: Option<&CipherSyncData>,
        sync_type: CipherSyncType,
        scope: CipherAccessScope,
        conn: &DbConn,
    ) -> Result<Value, crate::Error> {
        use crate::util::{format_date, validate_and_format_date};

        // Parsed once, since `data` can be large and this runs for every cipher in a sync
        let type_data = serde_json::from_str::<Value>(&self.data);
        let is_blob_encrypted = type_data.as_ref().is_ok_and(is_blob_value);

        let mut attachments_json: Value = Value::Null;
        if let Some(cipher_sync_data) = cipher_sync_data {
            if let Some(attachments) = cipher_sync_data.cipher_attachments.get(&self.uuid)
                && !attachments.is_empty()
            {
                let mut attachments_json_vec = vec![];
                for attachment in attachments {
                    attachments_json_vec.push(attachment.to_json(host));
                }
                attachments_json = Value::Array(attachments_json_vec);
            }
        } else {
            let attachments = Attachment::find_by_cipher(&self.uuid, conn).await;
            if !attachments.is_empty() {
                let mut attachments_json_vec = vec![];
                for attachment in attachments {
                    attachments_json_vec.push(attachment.to_json(host));
                }
                attachments_json = Value::Array(attachments_json_vec);
            }
        }

        // We don't need these values at all for Organizational syncs
        // Skip any other database calls if this is the case and just return false.
        let (read_only, hide_passwords, manage) = if sync_type == CipherSyncType::User {
            if let Some((ro, hp, mn)) = self.get_access_restrictions(user_uuid, scope, cipher_sync_data, conn).await {
                (ro, hp, mn)
            } else {
                error!("Cipher ownership assertion failure");
                (true, true, false)
            }
        } else {
            (false, false, false)
        };

        let fields_json: Vec<_> = self
            .fields
            .as_ref()
            .and_then(|s| {
                serde_json::from_str::<Vec<LowerCase<Value>>>(s)
                    .inspect_err(|e| warn!("Error parsing fields {e:?} for {}", self.uuid))
                    .ok()
            })
            .map_or_default(|d| {
                d.into_iter()
                    .map(|mut f| {
                        // Check if the `type` key is a number, strings break some clients
                        // The fallback type is the hidden type `1`. this should prevent accidental data disclosure
                        // If not try to convert the string value to a number and fallback to `1`
                        // If it is both not a number and not a string, fallback to `1`
                        match f.data.get("type") {
                            Some(t) if t.is_number() => {}
                            Some(t) if t.is_string() => {
                                let type_num = &t.as_str().unwrap_or("1").parse::<u8>().unwrap_or(1);
                                f.data["type"] = json!(type_num);
                            }
                            _ => {
                                f.data["type"] = json!(1);
                            }
                        }
                        f.data
                    })
                    .collect()
            });

        let password_history_json: Vec<_> = self
            .password_history
            .as_ref()
            .and_then(|s| {
                serde_json::from_str::<Vec<LowerCase<Value>>>(s)
                    .inspect_err(|e| warn!("Error parsing password history {e:?} for {}", self.uuid))
                    .ok()
            })
            .map_or_default(|d| {
                // Check every password history item if they are valid and return it.
                // If a password field has the type `null` skip it, it breaks newer Bitwarden clients
                // A second check is done to verify the lastUsedDate exists and is a valid DateTime string, if not the epoch start time will be used
                d.into_iter()
                    .filter_map(|d| match d.data.get("password") {
                        Some(p) if p.is_string() => Some(d.data),
                        _ => None,
                    })
                    .map(|mut d| {
                        let lud = if let Some(l) = d.get("lastUsedDate").and_then(|l| l.as_str()) {
                            validate_and_format_date(l)
                        } else {
                            "1970-01-01T00:00:00.000000Z".to_owned()
                        };
                        d["lastUsedDate"] = json!(lud);
                        d
                    })
                    .collect()
            });

        // Like upstream, fields and password history stored as NULL are sent as null, not `[]`
        let fields_json = self.fields.is_some().then_some(fields_json);
        let password_history_json = self.password_history.is_some().then_some(password_history_json);

        let collection_ids = if let Some(cipher_sync_data) = cipher_sync_data {
            cipher_sync_data.cipher_collections.get(&self.uuid).map_or_default(Cow::from)
        } else if scope == CipherAccessScope::User {
            // Like the sync and upstream's CollectionCipher_ReadByUserIdCipherId, the read only ones as well
            Cow::from(self.get_accessible_collections(user_uuid.clone(), conn).await)
        } else {
            Cow::from(self.get_admin_collections(user_uuid.clone(), scope, conn).await)
        };

        // There are three types of cipher response models in upstream
        // Bitwarden: "cipherMini", "cipher", and "cipherDetails" (in order
        // of increasing level of detail). vaultwarden currently only
        // supports the "cipherDetails" type, though it seems like the
        // Bitwarden clients will ignore extra fields.
        //
        // Ref: https://github.com/bitwarden/server/blob/9ebe16587175b1c0e9208f84397bb75d0d595510/src/Api/Vault/Models/Response/CipherResponseModel.cs#L14
        let mut json_object = json!({
            "object": "cipherDetails",
            "id": self.uuid,
            "type": self.atype,
            "creationDate": format_date(&self.created_at),
            "revisionDate": format_date(&self.updated_at),
            "deletedDate": self.deleted_at.map_or(Value::Null, |d| Value::String(format_date(&d))),
            "reprompt": self.reprompt.filter(|r| *r == RepromptType::None as i32 || *r == RepromptType::Password as i32).unwrap_or(RepromptType::None as i32),
            "organizationId": self.organization_uuid,
            "key": self.key,
            "attachments": attachments_json,
            // We have UseTotp set to true by default within the Organization model.
            // This variable together with UsersGetPremium is used to show or hide the TOTP counter.
            "organizationUseTotp": true,

            // This field is specific to the cipherDetails type.
            "collectionIds": collection_ids,

            "name": self.name,
            "notes": self.notes,
            "fields": fields_json,

            "passwordHistory": password_history_json,

            // All Cipher types are included by default as null, but only the matching one will be populated
            "login": null,
            "secureNote": null,
            "card": null,
            "identity": null,
            "sshKey": null,
            "bankAccount": null,
            "driversLicense": null,
            "passport": null,
        });

        // These values are only needed for user/default syncs
        // Not during an organizational sync like `get_org_details`
        // Skip adding these fields in that case
        if sync_type == CipherSyncType::User {
            json_object["folderId"] = json!(if let Some(cipher_sync_data) = cipher_sync_data {
                cipher_sync_data.cipher_folders.get(&self.uuid).cloned()
            } else {
                self.get_folder_uuid(user_uuid, conn).await
            });
            json_object["favorite"] = json!(if let Some(cipher_sync_data) = cipher_sync_data {
                cipher_sync_data.cipher_favorites.contains(&self.uuid)
            } else {
                self.is_favorite(user_uuid, conn).await
            });
            json_object["archivedDate"] = json!(if let Some(cipher_sync_data) = cipher_sync_data {
                cipher_sync_data.cipher_archives.get(&self.uuid).map_or(Value::Null, |d| Value::String(format_date(d)))
            } else {
                self.get_archived_at(user_uuid, conn).await.map_or(Value::Null, |d| Value::String(format_date(&d)))
            });
            // These values are true by default, but can be false if the
            // cipher belongs to a collection or group where the org owner has enabled
            // the "Read Only" or "Hide Passwords" restrictions for the user.
            json_object["edit"] = json!(!read_only);
            json_object["viewPassword"] = json!(!hide_passwords);
            // The new key used by clients since v2025.6.0, like upstream's NormalCipherPermissions.CanDelete
            json_object["permissions"] = json!({
                "delete": !read_only || manage,
                "restore": !read_only || manage,
            });
        }

        let key = match self.atype {
            1 => "login",
            2 => "secureNote",
            3 => "card",
            4 => "identity",
            5 => "sshKey",
            6 => "bankAccount",
            7 => "driversLicense",
            8 => "passport",
            _ => err!(format!("Cipher {} has an invalid type {}", self.uuid, self.atype)),
        };

        if is_blob_encrypted {
            // Like upstream, sent as-is with the structured fields null
            json_object["data"] = json!(self.data);
            json_object["name"] = Value::Null;
        } else {
            json_object[key] = self.legacy_type_data_json(type_data);
        }
        Ok(json_object)
    }

    /// The per-type data of a legacy cipher, with fixups for values known to break clients.
    fn legacy_type_data_json(&self, type_data: Result<Value, serde_json::Error>) -> Value {
        use crate::util::validate_and_format_date;

        // Get the type_data or a default to an empty json object '{}'.
        // If not passing an empty object, mobile clients will crash.
        let mut type_data_json = if let Ok(data @ Value::Object(_)) = type_data {
            convert_json_key_lcase_first(data)
        } else {
            warn!("Error parsing data field for {}", self.uuid);
            Value::Object(serde_json::Map::new())
        };

        // NOTE: This was marked as *Backwards Compatibility Code*, but as of January 2021 this is still being used by upstream
        // Set the first element of the Uris array as Uri, this is needed several (mobile) clients.
        if self.atype == 1 {
            // Upstream always has an `uri` key/value
            type_data_json["uri"] = Value::Null;
            if let Some(uris) = type_data_json["uris"].as_array_mut()
                && !uris.is_empty()
            {
                // Fix uri match values first, they are only allowed to be a number or null
                // If it is a string, convert it to an int or null if that fails
                for uri in &mut *uris {
                    if uri["match"].is_string() {
                        let match_value = match uri["match"].as_str().unwrap_or_default().parse::<u8>() {
                            Ok(n) => json!(n),
                            _ => Value::Null,
                        };
                        uri["match"] = match_value;
                    }
                }
                type_data_json["uri"] = uris[0]["uri"].clone();
            }

            // Check if `passwordRevisionDate` is a valid date, else convert it
            if let Some(pw_revision) = type_data_json["passwordRevisionDate"].as_str() {
                type_data_json["passwordRevisionDate"] = json!(validate_and_format_date(pw_revision));
            }
        }

        // Fix secure note issues when data is invalid
        // This breaks at least the native mobile clients
        if self.atype == 2 {
            match type_data_json {
                Value::Object(ref t) if t.get("type").is_some_and(Value::is_number) => {}
                _ => {
                    type_data_json = json!({"type": 0});
                }
            }
        }

        // Fix invalid SSH Entries
        // This breaks at least the native mobile client if invalid
        // The only way to fix this is by setting type_data_json to `null`
        // Opening this ssh-key in the mobile client will probably crash the client, but you can edit, save and afterwards delete it
        if self.atype == 5
            && (type_data_json["keyFingerprint"].as_str().is_none_or(str::is_empty)
                || type_data_json["privateKey"].as_str().is_none_or(str::is_empty)
                || type_data_json["publicKey"].as_str().is_none_or(str::is_empty))
        {
            warn!("Error parsing ssh-key, mandatory fields are invalid for {}", self.uuid);
            type_data_json = Value::Null;
        }

        type_data_json
    }

    pub async fn update_users_revision(&self, conn: &DbConn) -> Vec<UserId> {
        let mut user_uuids = Vec::new();
        match self.user_uuid {
            Some(ref user_uuid) => {
                User::update_uuid_revision(user_uuid, conn).await;
                user_uuids.push(user_uuid.clone());
            }
            None => {
                // Belongs to Organization, need to update affected users
                if let Some(ref org_uuid) = self.organization_uuid {
                    // My Items-only ciphers belong in the owner's vault, not in the vault/revision stream of
                    // members that merely have organization- or group-wide access.
                    if let Some(owners) = CollectionCipher::find_my_items_owners_if_only(&self.uuid, conn).await {
                        for owner in owners {
                            if Membership::find_confirmed_by_user_and_org(&owner, org_uuid, conn).await.is_some() {
                                User::update_uuid_revision(&owner, conn).await;
                                user_uuids.push(owner);
                            }
                        }
                        return user_uuids;
                    }

                    // users having access to the collection
                    let mut collection_users = Membership::find_by_cipher_and_org(&self.uuid, org_uuid, conn).await;
                    if CONFIG.org_groups_enabled() {
                        // members of a group having access to the collection
                        let group_users =
                            Membership::find_by_cipher_and_org_with_group(&self.uuid, org_uuid, conn).await;
                        collection_users.extend(group_users);
                    }
                    for member in collection_users {
                        User::update_uuid_revision(&member.user_uuid, conn).await;
                        user_uuids.push(member.user_uuid.clone());
                    }
                }
            }
        }
        user_uuids
    }

    pub async fn save(&mut self, conn: &DbConn) -> EmptyResult {
        self.update_users_revision(conn).await;
        self.updated_at = Utc::now().naive_utc();

        db_run! { conn:
            mysql {
                diesel::insert_into(ciphers::table)
                    .values(&*self)
                    .on_conflict(diesel::dsl::DuplicatedKeys)
                    .do_update()
                    .set(&*self)
                    .execute(conn)
                    .map_res("Error saving cipher")
            }
            postgresql, sqlite {
                diesel::insert_into(ciphers::table)
                    .values(&*self)
                    .on_conflict(ciphers::uuid)
                    .do_update()
                    .set(&*self)
                    .execute(conn)
                    .map_res("Error saving cipher")
            }
        }
    }

    pub async fn delete(&self, conn: &DbConn) -> EmptyResult {
        self.update_users_revision(conn).await;

        FolderCipher::delete_all_by_cipher(&self.uuid, conn).await?;
        CollectionCipher::delete_all_by_cipher(&self.uuid, conn).await?;
        Attachment::delete_all_by_cipher(&self.uuid, conn).await?;
        Favorite::delete_all_by_cipher(&self.uuid, conn).await?;

        conn.run(move |conn| {
            diesel::delete(ciphers::table.filter(ciphers::uuid.eq(&self.uuid)))
                .execute(conn)
                .map_res("Error deleting cipher")
        })
        .await
    }

    pub async fn delete_all_by_organization(org_uuid: &OrganizationId, conn: &DbConn) -> EmptyResult {
        // TODO: Optimize this by executing a DELETE directly on the database, instead of first fetching.
        for cipher in Self::find_by_org(org_uuid, conn).await {
            cipher.delete(conn).await?;
        }
        Ok(())
    }

    /// Purges the organization vault like upstream's `Cipher_DeleteByOrganizationId`: the items stored in a
    /// member's My Items collection are kept, they are only removed from the shared collections. In one transaction
    /// like there; as there, the attachment files are removed along with their items.
    pub async fn purge_organization(org_uuid: &OrganizationId, conn: &DbConn) -> EmptyResult {
        conn.transaction(async || {
            let my_items = CollectionCipher::find_my_items_by_org(org_uuid, conn).await;
            for cipher in Self::find_by_org(org_uuid, conn).await {
                if !my_items.contains_key(&cipher.uuid) {
                    cipher.delete(conn).await?;
                }
            }

            if !my_items.is_empty() {
                CollectionCipher::delete_all_shared_by_organization(org_uuid, conn).await?;
                let members = Membership::find_by_org(org_uuid, conn).await;
                User::try_update_uuid_revisions(members.into_iter().map(|m| m.user_uuid).collect(), conn).await?;
            }
            Ok(())
        })
        .await
    }

    pub async fn delete_all_by_user(user_uuid: &UserId, conn: &DbConn) -> EmptyResult {
        for cipher in Self::find_owned_by_user(user_uuid, conn).await {
            cipher.delete(conn).await?;
        }
        Ok(())
    }

    /// Purge all ciphers that are old enough to be auto-deleted.
    pub async fn purge_trash(conn: &DbConn) {
        let Some(auto_delete_days) = CONFIG.trash_auto_delete_days().filter(|&d| d != 0) else {
            debug!("trash_auto_delete_days is not configured or set to 0, skipping");
            return;
        };

        let Some(days) = TimeDelta::try_days(i64::from(auto_delete_days)) else {
            error!("Unable to calculate auto delete days!");
            return;
        };
        let now = Utc::now().naive_utc();
        let Some(dt) = now.checked_sub_signed(days) else {
            error!("Unable to calculate trash purge date!");
            return;
        };
        for cipher in Self::find_deleted_before(&dt, conn).await {
            cipher.delete(conn).await.ok();
        }
    }

    pub async fn move_to_folder(
        &self,
        folder_uuid: Option<FolderId>,
        user_uuid: &UserId,
        conn: &DbConn,
    ) -> EmptyResult {
        User::update_uuid_revision(user_uuid, conn).await;
        self.move_to_folder_without_revision_update(folder_uuid, user_uuid, conn).await
    }

    /// Same as `move_to_folder`, but the caller is responsible for updating the user's revision.
    pub async fn move_to_folder_without_revision_update(
        &self,
        folder_uuid: Option<FolderId>,
        user_uuid: &UserId,
        conn: &DbConn,
    ) -> EmptyResult {
        match (self.get_folder_uuid(user_uuid, conn).await, folder_uuid) {
            // No changes
            (None, None) => Ok(()),
            (Some(ref old_folder), Some(ref new_folder)) if old_folder == new_folder => Ok(()),

            // Add to folder
            (None, Some(new_folder)) => FolderCipher::new(new_folder, self.uuid.clone()).save(conn).await,

            // Remove from folder
            (Some(old_folder), None) => {
                if let Some(old_folder) = FolderCipher::find_by_folder_and_cipher(&old_folder, &self.uuid, conn).await {
                    old_folder.delete(conn).await
                } else {
                    err!("Couldn't move from previous folder")
                }
            }

            // Move to another folder
            (Some(old_folder), Some(new_folder)) => {
                if let Some(old_folder) = FolderCipher::find_by_folder_and_cipher(&old_folder, &self.uuid, conn).await {
                    old_folder.delete(conn).await?;
                }
                FolderCipher::new(new_folder, self.uuid.clone()).save(conn).await
            }
        }
    }

    /// Returns whether this cipher is directly owned by the user.
    pub fn is_owned_by_user(&self, user_uuid: &UserId) -> bool {
        self.user_uuid.as_ref().is_some_and(|u| u == user_uuid)
    }

    /// Returns whether this cipher is owned by an org in which the user reaches every cipher with `scope`.
    async fn is_in_full_access_org(
        &self,
        user_uuid: &UserId,
        scope: CipherAccessScope,
        cipher_sync_data: Option<&CipherSyncData>,
        conn: &DbConn,
    ) -> bool {
        if let Some(ref org_uuid) = self.organization_uuid {
            if let Some(cipher_sync_data) = cipher_sync_data {
                if let Some(cached_member) = cipher_sync_data.members.get(org_uuid) {
                    return scope.reaches_all_ciphers(cached_member);
                }
            } else if let Some(member) = Membership::find_confirmed_by_user_and_org(user_uuid, org_uuid, conn).await {
                return scope.reaches_all_ciphers(&member);
            }
        }
        false
    }

    /// Whether the cipher is assigned to My Items collections only.
    async fn is_my_items_only(&self, cipher_sync_data: Option<&CipherSyncData>, conn: &DbConn) -> bool {
        if let Some(cipher_sync_data) = cipher_sync_data {
            cipher_sync_data.my_items_only_ciphers.contains(&self.uuid)
        } else {
            CollectionCipher::find_my_items_owners_if_only(&self.uuid, conn).await.is_some()
        }
    }

    /// Returns whether this cipher is owned by an group in which the user has full access.
    async fn is_in_full_access_group(
        &self,
        user_uuid: &UserId,
        cipher_sync_data: Option<&CipherSyncData>,
        conn: &DbConn,
    ) -> bool {
        if !CONFIG.org_groups_enabled() {
            return false;
        }
        if let Some(ref org_uuid) = self.organization_uuid {
            if let Some(cipher_sync_data) = cipher_sync_data {
                return cipher_sync_data.user_group_full_access_for_organizations.contains(org_uuid);
            }
            return Group::is_in_full_access_group(user_uuid, org_uuid, conn).await;
        }
        false
    }

    /// Returns the user's access restrictions to this cipher. A return value
    /// of None means that this cipher does not belong to the user, and is
    /// not in any collection the user has access to. Otherwise, the user has
    /// access to this cipher, and Some(read_only, hide_passwords, manage) represents
    /// the access restrictions.
    ///
    /// A cipher can be in multiple collections, and each can give access through several assignments. Like upstream's
    /// CipherDetails_ReadByUserId and CipherDetails_ReadByIdUserId, the highest ranked of them decides as a whole.
    pub async fn get_access_restrictions(
        &self,
        user_uuid: &UserId,
        scope: CipherAccessScope,
        cipher_sync_data: Option<&CipherSyncData>,
        conn: &DbConn,
    ) -> Option<(bool, bool, bool)> {
        self.get_access_grants(user_uuid, scope, cipher_sync_data, conn)
            .await?
            .into_iter()
            .max_by_key(|&access| access_rank(access))
    }

    /// The assignments that give the user access to this cipher, as (read_only, hide_passwords, manage): per collection
    /// their own, or else their groups'. `None` if they have no access.
    async fn get_access_grants(
        &self,
        user_uuid: &UserId,
        scope: CipherAccessScope,
        cipher_sync_data: Option<&CipherSyncData>,
        conn: &DbConn,
    ) -> Option<Vec<(bool, bool, bool)>> {
        if let Some(org_uuid) = self.organization_uuid.as_ref()
            && let Some(cipher_sync_data) = cipher_sync_data
            && !cipher_sync_data.members.contains_key(org_uuid)
        {
            // Cached collection rows can outlive a revoked membership. They are not effective without a confirmed
            // membership in the same organization.
            return None;
        }

        // Check whether this cipher is directly owned by the user, or is in
        // a collection that the user has full access to. If so, there are no
        // access restrictions.
        if self.is_owned_by_user(user_uuid) {
            return Some(vec![(false, false, true)]);
        }
        // Organization-wide access doesn't reach the items stored only in a member's My Items collection. Like
        // upstream, only the administrative routes open those, for members with organization-wide cipher authority,
        // which is what reaching every cipher with `CipherAccessScope::OrganizationAdmin` means.
        let reaches_org = self.is_in_full_access_org(user_uuid, scope, cipher_sync_data, conn).await;
        if (reaches_org && scope == CipherAccessScope::OrganizationAdmin)
            || ((reaches_org || self.is_in_full_access_group(user_uuid, cipher_sync_data, conn).await)
                && !self.is_my_items_only(cipher_sync_data, conn).await)
        {
            return Some(vec![(false, false, true)]);
        }

        let rows = if let Some(cipher_sync_data) = cipher_sync_data {
            let mut rows: Vec<(bool, bool, bool)> = Vec::new();
            if let Some(collections) = cipher_sync_data.cipher_collections.get(&self.uuid) {
                for collection in collections {
                    // User permissions
                    if let Some(cu) = cipher_sync_data.user_collections.get(collection) {
                        rows.push((cu.read_only, cu.hide_passwords, cu.manage));
                    // Group permissions
                    } else if let Some(cg) = cipher_sync_data.user_collections_groups.get(collection) {
                        rows.push((cg.read_only, cg.hide_passwords, cg.manage));
                    }
                }
            }
            rows
        } else {
            // Like the sync above and upstream's UserCipherDetails, per collection: the user's own assignment, or else
            // their groups' assignments
            let mut rows = self.get_user_collections_access_flags(user_uuid, conn).await;
            rows.extend(self.get_group_collections_access_flags(user_uuid, conn).await);
            rows
        };

        if rows.is_empty() {
            // This cipher isn't in any collections accessible to the user.
            return None;
        }

        Some(rows)
    }

    async fn get_user_collections_access_flags(&self, user_uuid: &UserId, conn: &DbConn) -> Vec<(bool, bool, bool)> {
        let user_uuid = user_uuid.to_string();
        conn.run(move |conn| {
            // Check whether this cipher is in any collections accessible to the
            // user. If so, retrieve the access flags for each collection.
            // The user must have a confirmed membership in the cipher's
            // organization, since users_collections rows are kept when a
            // membership is revoked or not confirmed yet.
            ciphers::table
                .filter(ciphers::uuid.eq(&self.uuid))
                .inner_join(ciphers_collections::table.on(ciphers::uuid.eq(ciphers_collections::cipher_uuid)))
                .inner_join(
                    users_organizations::table.on(ciphers::organization_uuid
                        .eq(users_organizations::org_uuid.nullable())
                        .and(users_organizations::user_uuid.eq(user_uuid))
                        .and(users_organizations::status.eq(MembershipStatus::Confirmed as i32))),
                )
                .inner_join(
                    users_collections::table.on(ciphers_collections::collection_uuid
                        .eq(users_collections::collection_uuid)
                        // Only allow collection access via the confirmed membership.
                        .and(users_organizations::user_uuid.eq(users_collections::user_uuid))),
                )
                .select((users_collections::read_only, users_collections::hide_passwords, users_collections::manage))
                .load::<(bool, bool, bool)>(conn)
                .expect("Error getting user access restrictions")
        })
        .await
    }

    async fn get_group_collections_access_flags(&self, user_uuid: &UserId, conn: &DbConn) -> Vec<(bool, bool, bool)> {
        if !CONFIG.org_groups_enabled() {
            return Vec::new();
        }
        conn.run(move |conn| {
            ciphers::table
                .filter(ciphers::uuid.eq(&self.uuid))
                .inner_join(ciphers_collections::table.on(ciphers::uuid.eq(ciphers_collections::cipher_uuid)))
                .inner_join(
                    collections_groups::table
                        .on(collections_groups::collections_uuid.eq(ciphers_collections::collection_uuid)),
                )
                .inner_join(groups_users::table.on(groups_users::groups_uuid.eq(collections_groups::groups_uuid)))
                .inner_join(
                    users_organizations::table.on(users_organizations::uuid.eq(groups_users::users_organizations_uuid)),
                )
                .inner_join(
                    groups::table.on(groups::uuid
                        .eq(collections_groups::groups_uuid)
                        .and(groups::organizations_uuid.eq(users_organizations::org_uuid))),
                )
                // Only the collections the user isn't assigned to themselves
                .left_join(
                    users_collections::table.on(users_collections::collection_uuid
                        .eq(ciphers_collections::collection_uuid)
                        .and(users_collections::user_uuid.eq(users_organizations::user_uuid))),
                )
                .filter(users_collections::user_uuid.is_null())
                .filter(users_organizations::user_uuid.eq(user_uuid))
                // Only allow group access via a confirmed membership, since
                // groups_users rows are kept when a membership is revoked.
                .filter(users_organizations::status.eq(MembershipStatus::Confirmed as i32))
                .filter(ciphers::organization_uuid.eq(users_organizations::org_uuid.nullable()))
                .select((collections_groups::read_only, collections_groups::hide_passwords, collections_groups::manage))
                .load::<(bool, bool, bool)>(conn)
                .expect("Error getting group access restrictions")
        })
        .await
    }

    /// Whether the user may edit the cipher. Like upstream's Cipher_ReadCanEditByIdUserId, any of their assignments
    /// that may write counts, not only the highest ranked one, and the manage option doesn't by itself.
    pub async fn is_write_accessible_to_user(
        &self,
        user_uuid: &UserId,
        scope: CipherAccessScope,
        conn: &DbConn,
    ) -> bool {
        self.get_access_grants(user_uuid, scope, None, conn)
            .await
            .is_some_and(|grants| grants.iter().any(|&(read_only, _, _)| !read_only))
    }

    /// Whether the user may delete or restore the cipher, like upstream's NormalCipherPermissions.CanDelete with Limit
    /// item deletion off, as the clients are told: the highest ranked assignment may manage or edit it.
    pub async fn is_deletable_by_user(&self, user_uuid: &UserId, scope: CipherAccessScope, conn: &DbConn) -> bool {
        self.get_access_restrictions(user_uuid, scope, None, conn)
            .await
            .is_some_and(|(read_only, _hide_passwords, manage)| !read_only || manage)
    }

    // used for checking if collection can be edited (only if user has access to a collection they
    // can write to and also passwords are not hidden to prevent privilege escalation), like upstream's
    // `/ciphers/{id}/shared-folders_v2`: one assignment writes, and the highest ranked one shows the passwords
    pub async fn is_in_editable_collection_by_user(
        &self,
        user_uuid: &UserId,
        scope: CipherAccessScope,
        conn: &DbConn,
    ) -> bool {
        self.get_access_grants(user_uuid, scope, None, conn).await.is_some_and(|grants| {
            grants.iter().any(|&(read_only, _, _)| !read_only)
                && grants
                    .iter()
                    .max_by_key(|&&access| access_rank(access))
                    .is_some_and(|&(_read_only, hide_passwords, _manage)| !hide_passwords)
        })
    }

    pub async fn is_accessible_to_user(&self, user_uuid: &UserId, scope: CipherAccessScope, conn: &DbConn) -> bool {
        self.get_access_restrictions(user_uuid, scope, None, conn).await.is_some()
    }

    // Returns whether this cipher is a favorite of the specified user.
    pub async fn is_favorite(&self, user_uuid: &UserId, conn: &DbConn) -> bool {
        Favorite::is_favorite(&self.uuid, user_uuid, conn).await
    }

    // Sets whether this cipher is a favorite of the specified user.
    pub async fn set_favorite(&self, favorite: Option<bool>, user_uuid: &UserId, conn: &DbConn) -> EmptyResult {
        match favorite {
            None => Ok(()), // No change requested.
            Some(status) => Favorite::set_favorite(status, &self.uuid, user_uuid, conn).await,
        }
    }

    pub async fn get_archived_at(&self, user_uuid: &UserId, conn: &DbConn) -> Option<NaiveDateTime> {
        Archive::get_archived_at(&self.uuid, user_uuid, conn).await
    }

    pub async fn set_archived_at(&self, archived_at: NaiveDateTime, user_uuid: &UserId, conn: &DbConn) -> EmptyResult {
        Archive::save(user_uuid, &self.uuid, archived_at, conn).await
    }

    pub async fn unarchive(&self, user_uuid: &UserId, conn: &DbConn) -> EmptyResult {
        Archive::delete_by_cipher(user_uuid, &self.uuid, conn).await
    }

    pub async fn get_folder_uuid(&self, user_uuid: &UserId, conn: &DbConn) -> Option<FolderId> {
        conn.run(move |conn| {
            folders_ciphers::table
                .inner_join(folders::table)
                .filter(folders::user_uuid.eq(&user_uuid))
                .filter(folders_ciphers::cipher_uuid.eq(&self.uuid))
                .select(folders_ciphers::folder_uuid)
                .first::<FolderId>(conn)
                .ok()
        })
        .await
    }

    pub async fn find_by_uuid(uuid: &CipherId, conn: &DbConn) -> Option<Self> {
        conn.run(move |conn| ciphers::table.filter(ciphers::uuid.eq(uuid)).first::<Self>(conn).ok()).await
    }

    pub async fn find_by_uuid_and_org(
        cipher_uuid: &CipherId,
        org_uuid: &OrganizationId,
        conn: &DbConn,
    ) -> Option<Self> {
        conn.run(move |conn| {
            ciphers::table
                .filter(ciphers::uuid.eq(cipher_uuid))
                .filter(ciphers::organization_uuid.eq(org_uuid))
                .first::<Self>(conn)
                .ok()
        })
        .await
    }

    // Find all ciphers accessible or visible to the specified user.
    //
    // "Accessible" means the user has read access to the cipher, either via
    // direct ownership, collection or via group access.
    //
    // "Visible" usually means the same as accessible, except when an org
    // owner/admin sets their account or group to have access to only selected
    // collections in the org (presumably because they aren't interested in
    // the other collections in the org). In this case, if `visible_only` is
    // true, then the non-interesting ciphers will not be returned. As a
    // result, those ciphers will not appear in "My Vault" for the org
    // owner/admin, but they can still be accessed via the org vault view.
    pub async fn find_by_user(
        user_uuid: &UserId,
        visible_only: bool,
        cipher_uuids: &[CipherId],
        conn: &DbConn,
    ) -> Vec<Self> {
        let groups_enabled = CONFIG.org_groups_enabled();
        conn.run(move |conn| Self::find_by_user_with(conn, user_uuid, visible_only, cipher_uuids, groups_enabled)).await
    }

    /// `find_by_user()`, with the groups setting passed in.
    ///
    /// Each way the user may reach a cipher is its own query, starting from the user, so that the database can use its
    /// indexes. One query joining all of them with OR has to read the whole ciphers table: on every sync, that takes
    /// seconds per user once the table holds millions of ciphers, even when the user sees only a few thousand.
    fn find_by_user_with(
        conn: &mut DbConnInner,
        user_uuid: &UserId,
        visible_only: bool,
        cipher_uuids: &[CipherId],
        groups_enabled: bool,
    ) -> Vec<Self> {
        let only_these = !cipher_uuids.is_empty();
        let mut found: Vec<Self> = Vec::new();

        // The user's own ciphers
        let mut query = ciphers::table.filter(ciphers::user_uuid.eq(user_uuid)).into_boxed();
        if only_these {
            query = query.filter(ciphers::uuid.eq_any(cipher_uuids));
        }
        found.extend(query.load::<Self>(conn).expect("Error loading ciphers"));

        let memberships = users_organizations::table
            .filter(users_organizations::user_uuid.eq(user_uuid))
            .filter(users_organizations::status.eq(MembershipStatus::Confirmed as i32))
            .select((users_organizations::org_uuid, users_organizations::access_all, users_organizations::atype))
            .load::<(OrganizationId, bool, i32)>(conn)
            .expect("Error loading memberships");
        if memberships.is_empty() {
            return found;
        }

        // The organizations the user reaches in full: access_all, or the admin and owner rights unless `visible_only`
        let mut full_orgs: HashSet<OrganizationId> = memberships
            .iter()
            .filter(|(_, access_all, atype)| *access_all || (!visible_only && ORG_ADMIN_ATYPES.contains(atype)))
            .map(|(org_uuid, _, _)| org_uuid.clone())
            .collect();
        if groups_enabled {
            // Or through a group of the same organization with access to all its collections
            full_orgs.extend(
                groups::table
                    .inner_join(groups_users::table.on(groups_users::groups_uuid.eq(groups::uuid)))
                    .inner_join(
                        users_organizations::table.on(users_organizations::uuid
                            .eq(groups_users::users_organizations_uuid)
                            .and(users_organizations::org_uuid.eq(groups::organizations_uuid))),
                    )
                    .filter(users_organizations::user_uuid.eq(user_uuid))
                    .filter(users_organizations::status.eq(MembershipStatus::Confirmed as i32))
                    .filter(groups::access_all.eq(true))
                    .select(users_organizations::org_uuid)
                    .distinct()
                    .load::<OrganizationId>(conn)
                    .expect("Error loading group access"),
            );
        }
        if !full_orgs.is_empty() {
            let full_orgs: Vec<OrganizationId> = full_orgs.into_iter().collect();
            // Access to a whole organization doesn't reach the items stored only in another member's My Items
            let my_items_only = Self::find_my_items_only_in_orgs(conn, &full_orgs);
            let mut query = ciphers::table.filter(ciphers::organization_uuid.eq_any(full_orgs)).into_boxed();
            if only_these {
                query = query.filter(ciphers::uuid.eq_any(cipher_uuids));
            }
            found.extend(
                query
                    .load::<Self>(conn)
                    .expect("Error loading ciphers")
                    .into_iter()
                    .filter(|cipher| !my_items_only.contains(&cipher.uuid)),
            );
        }

        // The collections the user is assigned to, in an organization where their membership is confirmed
        let mut query = ciphers::table
            .inner_join(ciphers_collections::table.on(ciphers_collections::cipher_uuid.eq(ciphers::uuid)))
            .inner_join(
                users_collections::table
                    .on(users_collections::collection_uuid.eq(ciphers_collections::collection_uuid)),
            )
            .inner_join(
                users_organizations::table.on(users_organizations::user_uuid
                    .eq(users_collections::user_uuid)
                    .and(ciphers::organization_uuid.eq(users_organizations::org_uuid.nullable()))),
            )
            .filter(users_collections::user_uuid.eq(user_uuid))
            .filter(users_organizations::status.eq(MembershipStatus::Confirmed as i32))
            .select(ciphers::all_columns)
            .into_boxed();
        if only_these {
            query = query.filter(ciphers::uuid.eq_any(cipher_uuids));
        }
        found.extend(query.load::<Self>(conn).expect("Error loading ciphers"));

        if groups_enabled {
            // The collections of the user's groups, each group of the organization of the confirmed membership in it
            let mut query = ciphers::table
                .inner_join(ciphers_collections::table.on(ciphers_collections::cipher_uuid.eq(ciphers::uuid)))
                .inner_join(
                    collections_groups::table
                        .on(collections_groups::collections_uuid.eq(ciphers_collections::collection_uuid)),
                )
                .inner_join(groups::table.on(groups::uuid.eq(collections_groups::groups_uuid)))
                .inner_join(groups_users::table.on(groups_users::groups_uuid.eq(groups::uuid)))
                .inner_join(
                    users_organizations::table.on(users_organizations::uuid
                        .eq(groups_users::users_organizations_uuid)
                        .and(users_organizations::org_uuid.eq(groups::organizations_uuid))
                        .and(ciphers::organization_uuid.eq(users_organizations::org_uuid.nullable()))),
                )
                .filter(users_organizations::user_uuid.eq(user_uuid))
                .filter(users_organizations::status.eq(MembershipStatus::Confirmed as i32))
                .select(ciphers::all_columns)
                .into_boxed();
            if only_these {
                query = query.filter(ciphers::uuid.eq_any(cipher_uuids));
            }
            found.extend(query.load::<Self>(conn).expect("Error loading ciphers"));
        }

        // A cipher reached in more than one way is listed once
        let mut seen = HashSet::new();
        found.retain(|cipher| seen.insert(cipher.uuid.clone()));
        found
    }

    /// The ciphers that are only in My Items collections, among those in a My Items collection of these
    /// organizations. A link to a collection that no longer exists counts as a shared collection, as it did for the
    /// LEFT JOIN `find_by_user()` used before.
    fn find_my_items_only_in_orgs(conn: &mut DbConnInner, org_uuids: &[OrganizationId]) -> HashSet<CipherId> {
        let candidates = ciphers_collections::table
            .inner_join(collections::table.on(collections::uuid.eq(ciphers_collections::collection_uuid)))
            .filter(collections::org_uuid.eq_any(org_uuids))
            .filter(collections::default_user_uuid.is_not_null())
            .select(ciphers_collections::cipher_uuid)
            .distinct()
            .load::<CipherId>(conn)
            .expect("Error loading My Items ciphers");

        let mut my_items_only = HashSet::new();
        // In chunks, to stay well below every database's limit of bound parameters
        for chunk in candidates.chunks(1000) {
            let shared: HashSet<CipherId> = ciphers_collections::table
                .left_join(collections::table.on(collections::uuid.eq(ciphers_collections::collection_uuid)))
                .filter(ciphers_collections::cipher_uuid.eq_any(chunk))
                .select((ciphers_collections::cipher_uuid, collections::default_user_uuid.nullable()))
                .load::<(CipherId, Option<UserId>)>(conn)
                .expect("Error loading the collections of My Items ciphers")
                .into_iter()
                .filter(|(_, owner)| owner.is_none())
                .map(|(cipher_uuid, _)| cipher_uuid)
                .collect();
            my_items_only.extend(chunk.iter().filter(|cipher_uuid| !shared.contains(*cipher_uuid)).cloned());
        }
        my_items_only
    }

    // Find all ciphers visible to the specified user.
    pub async fn find_by_user_visible(user_uuid: &UserId, conn: &DbConn) -> Vec<Self> {
        Self::find_by_user(user_uuid, true, &[], conn).await
    }

    pub async fn find_by_user_and_ciphers(user_uuid: &UserId, cipher_uuids: &[CipherId], conn: &DbConn) -> Vec<Self> {
        Self::find_by_user(user_uuid, true, cipher_uuids, conn).await
    }

    pub async fn find_by_user_and_cipher(user_uuid: &UserId, cipher_uuid: &CipherId, conn: &DbConn) -> Option<Self> {
        Self::find_by_user(user_uuid, true, std::slice::from_ref(cipher_uuid), conn).await.pop()
    }

    // Find all ciphers directly owned by the specified user.
    pub async fn find_owned_by_user(user_uuid: &UserId, conn: &DbConn) -> Vec<Self> {
        conn.run(move |conn| {
            ciphers::table
                .filter(ciphers::user_uuid.eq(user_uuid).and(ciphers::organization_uuid.is_null()))
                .load::<Self>(conn)
                .expect("Error loading ciphers")
        })
        .await
    }

    pub async fn count_owned_by_user(user_uuid: &UserId, conn: &DbConn) -> i64 {
        conn.run(move |conn| {
            ciphers::table.filter(ciphers::user_uuid.eq(user_uuid)).count().first::<i64>(conn).ok().unwrap_or(0)
        })
        .await
    }

    pub async fn count_owned_by_all_users(conn: &DbConn) -> Vec<(UserId, i64)> {
        conn.run(move |conn| {
            ciphers::table
                .filter(ciphers::user_uuid.is_not_null())
                .group_by(ciphers::user_uuid)
                .select((ciphers::user_uuid.assume_not_null(), diesel::dsl::count_star()))
                .load::<(UserId, i64)>(conn)
                .unwrap_or_default()
        })
        .await
    }

    pub async fn find_by_org(org_uuid: &OrganizationId, conn: &DbConn) -> Vec<Self> {
        conn.run(move |conn| {
            ciphers::table
                .filter(ciphers::organization_uuid.eq(org_uuid))
                .load::<Self>(conn)
                .expect("Error loading ciphers")
        })
        .await
    }

    pub async fn count_by_org(org_uuid: &OrganizationId, conn: &DbConn) -> i64 {
        conn.run(move |conn| {
            ciphers::table.filter(ciphers::organization_uuid.eq(org_uuid)).count().first::<i64>(conn).ok().unwrap_or(0)
        })
        .await
    }

    pub async fn find_by_folder(folder_uuid: &FolderId, conn: &DbConn) -> Vec<Self> {
        conn.run(move |conn| {
            folders_ciphers::table
                .inner_join(ciphers::table)
                .filter(folders_ciphers::folder_uuid.eq(folder_uuid))
                .select(ciphers::all_columns)
                .load::<Self>(conn)
                .expect("Error loading ciphers")
        })
        .await
    }

    /// Find all ciphers that were deleted before the specified datetime.
    pub async fn find_deleted_before(dt: &NaiveDateTime, conn: &DbConn) -> Vec<Self> {
        conn.run(move |conn| {
            ciphers::table.filter(ciphers::deleted_at.lt(dt)).load::<Self>(conn).expect("Error loading ciphers")
        })
        .await
    }

    pub async fn get_collections(&self, user_uuid: UserId, conn: &DbConn) -> Vec<CollectionId> {
        if CONFIG.org_groups_enabled() {
            conn.run(move |conn| {
                ciphers_collections::table
                    .filter(ciphers_collections::cipher_uuid.eq(&self.uuid))
                    .inner_join(collections::table.on(collections::uuid.eq(ciphers_collections::collection_uuid)))
                    .left_join(
                        users_organizations::table.on(users_organizations::org_uuid
                            .eq(collections::org_uuid)
                            .and(users_organizations::user_uuid.eq(user_uuid.clone()))),
                    )
                    .left_join(
                        users_collections::table.on(users_collections::collection_uuid
                            .eq(ciphers_collections::collection_uuid)
                            .and(users_collections::user_uuid.eq(user_uuid.clone()))),
                    )
                    .left_join(
                        groups_users::table.on(groups_users::users_organizations_uuid.eq(users_organizations::uuid)),
                    )
                    .left_join(
                        groups::table.on(groups::uuid
                            .eq(groups_users::groups_uuid)
                            .and(groups::organizations_uuid.eq(users_organizations::org_uuid))),
                    )
                    .left_join(
                        collections_groups::table.on(collections_groups::collections_uuid
                            .eq(ciphers_collections::collection_uuid)
                            .and(collections_groups::groups_uuid.eq(groups::uuid))),
                    )
                    .filter(users_organizations::status.eq(MembershipStatus::Confirmed as i32))
                    .filter(
                        users_organizations::access_all
                            .eq(true) // User has access all
                            .and(collections::default_user_uuid.is_null())
                            .or(users_collections::user_uuid
                                .eq(user_uuid) // User has access to collection
                                .and(users_collections::read_only.eq(false)))
                            .or(groups::access_all.eq(true).and(collections::default_user_uuid.is_null())) // Access via groups
                            .or(collections_groups::collections_uuid
                                .is_not_null() // Access via groups
                                .and(collections_groups::read_only.eq(false))
                                // Like upstream's CollectionCipher_UpdateCollections, only without an own assignment
                                .and(users_collections::user_uuid.is_null())),
                    )
                    .select(ciphers_collections::collection_uuid)
                    .load::<CollectionId>(conn)
                    .unwrap_or_default()
            })
            .await
        } else {
            conn.run(move |conn| {
                ciphers_collections::table
                    .filter(ciphers_collections::cipher_uuid.eq(&self.uuid))
                    .inner_join(collections::table.on(collections::uuid.eq(ciphers_collections::collection_uuid)))
                    .inner_join(
                        users_organizations::table.on(users_organizations::org_uuid
                            .eq(collections::org_uuid)
                            .and(users_organizations::user_uuid.eq(user_uuid.clone()))),
                    )
                    .left_join(
                        users_collections::table.on(users_collections::collection_uuid
                            .eq(ciphers_collections::collection_uuid)
                            .and(users_collections::user_uuid.eq(user_uuid.clone()))),
                    )
                    .filter(users_organizations::status.eq(MembershipStatus::Confirmed as i32))
                    .filter(
                        users_organizations::access_all
                            .eq(true) // User has access all
                            .and(collections::default_user_uuid.is_null())
                            .or(users_collections::user_uuid
                                .eq(user_uuid) // User has access to collection
                                .and(users_collections::read_only.eq(false))),
                    )
                    .select(ciphers_collections::collection_uuid)
                    .load::<CollectionId>(conn)
                    .unwrap_or_default()
            })
            .await
        }
    }

    /// The cipher's collections the user sees it in, whatever they may do there: its `collectionIds` in the user's
    /// sync, and upstream's `GetManyByUserIdCipherIdAsync`. Unlike `get_collections()`, whose callers need the
    /// writable assignments.
    pub async fn get_accessible_collections(&self, user_uuid: UserId, conn: &DbConn) -> Vec<CollectionId> {
        Self::get_collections_with_cipher_by_user(&user_uuid, std::slice::from_ref(&self.uuid), conn)
            .await
            .into_iter()
            .map(|(_, collection_uuid)| collection_uuid)
            .collect()
    }

    pub async fn get_admin_collections(
        &self,
        user_uuid: UserId,
        scope: CipherAccessScope,
        conn: &DbConn,
    ) -> Vec<CollectionId> {
        if CONFIG.org_groups_enabled() {
            conn.run(move |conn| {
                ciphers_collections::table
                    .filter(ciphers_collections::cipher_uuid.eq(&self.uuid))
                    .inner_join(collections::table.on(collections::uuid.eq(ciphers_collections::collection_uuid)))
                    .left_join(
                        users_organizations::table.on(users_organizations::org_uuid
                            .eq(collections::org_uuid)
                            .and(users_organizations::user_uuid.eq(user_uuid.clone()))),
                    )
                    .left_join(
                        users_collections::table.on(users_collections::collection_uuid
                            .eq(ciphers_collections::collection_uuid)
                            .and(users_collections::user_uuid.eq(user_uuid.clone()))),
                    )
                    .left_join(
                        groups_users::table.on(groups_users::users_organizations_uuid.eq(users_organizations::uuid)),
                    )
                    .left_join(
                        groups::table.on(groups::uuid
                            .eq(groups_users::groups_uuid)
                            .and(groups::organizations_uuid.eq(users_organizations::org_uuid))),
                    )
                    .left_join(
                        collections_groups::table.on(collections_groups::collections_uuid
                            .eq(ciphers_collections::collection_uuid)
                            .and(collections_groups::groups_uuid.eq(groups::uuid))),
                    )
                    .filter(users_organizations::status.eq(MembershipStatus::Confirmed as i32))
                    .filter(
                        users_organizations::access_all
                            .eq(true) // User has access all
                            .and(collections::default_user_uuid.is_null())
                            .or(users_collections::user_uuid
                                .eq(user_uuid) // User has access to collection
                                .and(users_collections::read_only.eq(false)))
                            .or(groups::access_all.eq(true).and(collections::default_user_uuid.is_null())) // Access via groups
                            .or(collections_groups::collections_uuid
                                .is_not_null() // Access via groups
                                .and(collections_groups::read_only.eq(false))
                                // Only without an own assignment, like in get_collections()
                                .and(users_collections::user_uuid.is_null()))
                            .or(users_organizations::atype
                                .eq_any(ORG_ADMIN_ATYPES) // User is admin or owner
                                .and(collections::default_user_uuid.is_null()))
                            .or(custom_edit_any_collection()
                                .and(collections::default_user_uuid.is_null())
                                .and::<_, diesel::sql_types::Bool>(scope == CipherAccessScope::OrganizationAdmin)),
                    )
                    .select(ciphers_collections::collection_uuid)
                    .load::<CollectionId>(conn)
                    .unwrap_or_default()
            })
            .await
        } else {
            conn.run(move |conn| {
                ciphers_collections::table
                    .filter(ciphers_collections::cipher_uuid.eq(&self.uuid))
                    .inner_join(collections::table.on(collections::uuid.eq(ciphers_collections::collection_uuid)))
                    .inner_join(
                        users_organizations::table.on(users_organizations::org_uuid
                            .eq(collections::org_uuid)
                            .and(users_organizations::user_uuid.eq(user_uuid.clone()))),
                    )
                    .left_join(
                        users_collections::table.on(users_collections::collection_uuid
                            .eq(ciphers_collections::collection_uuid)
                            .and(users_collections::user_uuid.eq(user_uuid.clone()))),
                    )
                    .filter(users_organizations::status.eq(MembershipStatus::Confirmed as i32))
                    .filter(
                        users_organizations::access_all
                            .eq(true) // User has access all
                            .and(collections::default_user_uuid.is_null())
                            .or(users_collections::user_uuid
                                .eq(user_uuid) // User has access to collection
                                .and(users_collections::read_only.eq(false)))
                            .or(users_organizations::atype
                                .eq_any(ORG_ADMIN_ATYPES) // User is admin or owner
                                .and(collections::default_user_uuid.is_null()))
                            .or(custom_edit_any_collection()
                                .and(collections::default_user_uuid.is_null())
                                .and::<_, diesel::sql_types::Bool>(scope == CipherAccessScope::OrganizationAdmin)),
                    )
                    .select(ciphers_collections::collection_uuid)
                    .load::<CollectionId>(conn)
                    .unwrap_or_default()
            })
            .await
        }
    }

    /// Return a Vec with (cipher_uuid, collection_uuid)
    /// This is used during a full sync so we only need one query for all collections accessible.
    /// With `cipher_uuid`, only the ones of that cipher.
    /// The collections the user sees these ciphers in, as (cipher, collection) pairs. Only for the ciphers given:
    /// for all of them, the query would load every link of the user's organizations, millions for an owner of a large
    /// one, to list a few thousand.
    pub async fn get_collections_with_cipher_by_user(
        user_uuid: &UserId,
        cipher_uuids: &[CipherId],
        conn: &DbConn,
    ) -> Vec<(CipherId, CollectionId)> {
        if cipher_uuids.is_empty() {
            return Vec::new();
        }
        let groups_enabled = CONFIG.org_groups_enabled();
        conn.run(move |conn| {
            Self::get_collections_with_cipher_by_user_with(conn, user_uuid, cipher_uuids, groups_enabled)
        })
        .await
    }

    fn get_collections_with_cipher_by_user_with(
        conn: &mut DbConnInner,
        user_uuid: &UserId,
        cipher_uuids: &[CipherId],
        groups_enabled: bool,
    ) -> Vec<(CipherId, CollectionId)> {
        let mut found = Vec::new();
        // In chunks, to stay well below every database's limit of bound parameters. A cipher is in one chunk only,
        // so the pairs of the chunks don't overlap.
        for chunk in cipher_uuids.chunks(1000) {
            let query = ciphers_collections::table
                .inner_join(collections::table.on(collections::uuid.eq(ciphers_collections::collection_uuid)))
                .inner_join(
                    users_organizations::table.on(users_organizations::org_uuid
                        .eq(collections::org_uuid)
                        .and(users_organizations::user_uuid.eq(user_uuid.clone()))),
                )
                .left_join(
                    users_collections::table.on(users_collections::collection_uuid
                        .eq(ciphers_collections::collection_uuid)
                        .and(users_collections::user_uuid.eq(user_uuid.clone()))),
                )
                .left_join(groups_users::table.on(groups_users::users_organizations_uuid.eq(users_organizations::uuid)))
                .left_join(
                    groups::table.on(groups::uuid
                        .eq(groups_users::groups_uuid)
                        .and(groups::organizations_uuid.eq(users_organizations::org_uuid))),
                )
                .left_join(
                    collections_groups::table.on(collections_groups::collections_uuid
                        .eq(ciphers_collections::collection_uuid)
                        .and(collections_groups::groups_uuid.eq(groups::uuid))),
                )
                // access_all and admin rights don't reach another member's My Items collection
                .or_filter(users_collections::user_uuid.eq(user_uuid)) // User has access to collection
                .or_filter(users_organizations::access_all.eq(true).and(collections::default_user_uuid.is_null())) // User has access all
                .or_filter(
                    users_organizations::atype
                        .eq_any(ORG_ADMIN_ATYPES) // User is admin or owner
                        .and(collections::default_user_uuid.is_null()),
                )
                // Groups only give access while they are enabled
                .or_filter(
                    groups::access_all
                        .eq(true)
                        .and(collections::default_user_uuid.is_null())
                        .and::<_, diesel::sql_types::Bool>(groups_enabled),
                ) //Access via group
                .or_filter(
                    collections_groups::collections_uuid
                        .is_not_null()
                        .and::<_, diesel::sql_types::Bool>(groups_enabled),
                ) //Access via group
                .filter(users_organizations::status.eq(MembershipStatus::Confirmed as i32))
                // After the alternatives above, so it narrows all of them
                .filter(ciphers_collections::cipher_uuid.eq_any(chunk));
            found.extend(
                query
                    .select(ciphers_collections::all_columns)
                    .distinct()
                    .load::<(CipherId, CollectionId)>(conn)
                    .unwrap_or_default(),
            );
        }
        found
    }

    /// Every collection of every cipher of the organization, for the members who may see all of them.
    pub async fn get_collections_with_cipher_by_organization(
        org_uuid: &OrganizationId,
        conn: &DbConn,
    ) -> Vec<(CipherId, CollectionId)> {
        conn.run(move |conn| {
            ciphers_collections::table
                .inner_join(collections::table.on(collections::uuid.eq(ciphers_collections::collection_uuid)))
                .filter(collections::org_uuid.eq(org_uuid))
                .select(ciphers_collections::all_columns)
                .load::<(CipherId, CollectionId)>(conn)
                .unwrap_or_default()
        })
        .await
    }

    /// The ciphers of the organization of `member` the Admin Console lists when they may not edit every cipher, like
    /// Bitwarden does: the ones in the member's own vault, then, for a member who may edit any collection, the ones in
    /// no collection at all.
    pub async fn find_assigned_to_member(member: &Membership, conn: &DbConn) -> (Vec<Self>, Vec<Self>) {
        let assigned: Vec<Self> = Self::find_by_user_visible(&member.user_uuid, conn)
            .await
            .into_iter()
            .filter(|cipher| cipher.organization_uuid.as_ref() == Some(&member.org_uuid))
            .collect();
        if !member.can_edit_any_collection() {
            return (assigned, Vec::new());
        }

        let listed: HashSet<&CipherId> = assigned.iter().map(|cipher| &cipher.uuid).collect();
        let in_collections: HashSet<CipherId> =
            Self::get_collections_with_cipher_by_organization(&member.org_uuid, conn)
                .await
                .into_iter()
                .map(|(cipher, _)| cipher)
                .collect();
        let unassigned = Self::find_by_org(&member.org_uuid, conn)
            .await
            .into_iter()
            .filter(|cipher| !in_collections.contains(&cipher.uuid) && !listed.contains(&cipher.uuid))
            .collect();
        (assigned, unassigned)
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
pub struct CipherId(String);

#[cfg(all(test, sqlite))]
mod tests {
    use std::collections::BTreeSet;

    use diesel::connection::SimpleConnection;

    use super::*;
    use crate::db::{models::MembershipType, test_db};

    /// The single query `find_by_user()` ran before, kept to check that the split queries find the same ciphers.
    async fn find_by_user_single_query(
        user_uuid: &UserId,
        visible_only: bool,
        cipher_uuids: &[CipherId],
        groups_enabled: bool,
        conn: &DbConn,
    ) -> Vec<Cipher> {
        // access_all and admin rights don't reach the items stored only in another member's My Items collection
        if groups_enabled {
            conn.run(move |conn| {
                let mut query = ciphers::table
                    .left_join(ciphers_collections::table.on(ciphers::uuid.eq(ciphers_collections::cipher_uuid)))
                    .left_join(collections::table.on(collections::uuid.eq(ciphers_collections::collection_uuid)))
                    .left_join(
                        users_organizations::table.on(ciphers::organization_uuid
                            .eq(users_organizations::org_uuid.nullable())
                            .and(users_organizations::user_uuid.eq(user_uuid))
                            .and(users_organizations::status.eq(MembershipStatus::Confirmed as i32))),
                    )
                    .left_join(
                        users_collections::table.on(ciphers_collections::collection_uuid
                            .eq(users_collections::collection_uuid)
                            // Ensure that users_collections::user_uuid is NULL for unconfirmed users.
                            .and(users_organizations::user_uuid.eq(users_collections::user_uuid))),
                    )
                    .left_join(
                        groups_users::table.on(groups_users::users_organizations_uuid.eq(users_organizations::uuid)),
                    )
                    .left_join(
                        groups::table.on(groups::uuid
                            .eq(groups_users::groups_uuid)
                            // Ensure that group and membership belong to the same org
                            .and(groups::organizations_uuid.eq(users_organizations::org_uuid))),
                    )
                    .left_join(
                        collections_groups::table.on(collections_groups::collections_uuid
                            .eq(ciphers_collections::collection_uuid)
                            .and(collections_groups::groups_uuid.eq(groups::uuid))),
                    )
                    .filter(ciphers::user_uuid.eq(user_uuid)) // Cipher owner
                    .or_filter(users_organizations::access_all.eq(true).and(collections::default_user_uuid.is_null())) // access_all in org
                    .or_filter(users_collections::user_uuid.eq(user_uuid)) // Access to collection
                    .or_filter(groups::access_all.eq(true).and(collections::default_user_uuid.is_null())) // Access via groups
                    .or_filter(collections_groups::collections_uuid.is_not_null()) // Access via groups
                    .into_boxed();

                if !visible_only {
                    query = query.or_filter(
                        users_organizations::atype
                            .eq_any(ORG_ADMIN_ATYPES) // Org admin/owner
                            .and(collections::default_user_uuid.is_null()),
                    );
                }

                // Only filter for one specific cipher
                if !cipher_uuids.is_empty() {
                    query = query.filter(ciphers::uuid.eq_any(cipher_uuids));
                }

                query.select(ciphers::all_columns).distinct().load::<Cipher>(conn).expect("Error loading ciphers")
            })
            .await
        } else {
            conn.run(move |conn| {
                let mut query = ciphers::table
                    .left_join(ciphers_collections::table.on(ciphers::uuid.eq(ciphers_collections::cipher_uuid)))
                    .left_join(collections::table.on(collections::uuid.eq(ciphers_collections::collection_uuid)))
                    .left_join(
                        users_organizations::table.on(ciphers::organization_uuid
                            .eq(users_organizations::org_uuid.nullable())
                            .and(users_organizations::user_uuid.eq(user_uuid))
                            .and(users_organizations::status.eq(MembershipStatus::Confirmed as i32))),
                    )
                    .left_join(
                        users_collections::table.on(ciphers_collections::collection_uuid
                            .eq(users_collections::collection_uuid)
                            // Ensure that users_collections::user_uuid is NULL for unconfirmed users.
                            .and(users_organizations::user_uuid.eq(users_collections::user_uuid))),
                    )
                    .filter(ciphers::user_uuid.eq(user_uuid)) // Cipher owner
                    .or_filter(users_organizations::access_all.eq(true).and(collections::default_user_uuid.is_null())) // access_all in org
                    .or_filter(users_collections::user_uuid.eq(user_uuid)) // Access to collection
                    .into_boxed();

                if !visible_only {
                    query = query.or_filter(
                        users_organizations::atype
                            .eq_any(ORG_ADMIN_ATYPES) // Org admin/owner
                            .and(collections::default_user_uuid.is_null()),
                    );
                }

                // Only filter for one specific cipher
                if !cipher_uuids.is_empty() {
                    query = query.filter(ciphers::uuid.eq_any(cipher_uuids));
                }

                query.select(ciphers::all_columns).distinct().load::<Cipher>(conn).expect("Error loading ciphers")
            })
            .await
        }
    }

    /// `Cipher::get_collections_with_cipher_by_user()` before it took the ciphers, for every cipher of the user.
    async fn collections_with_cipher_single_query(
        user_uuid: &UserId,
        groups_enabled: bool,
        conn: &DbConn,
    ) -> Vec<(CipherId, CollectionId)> {
        conn.run(move |conn| {
            ciphers_collections::table
                .inner_join(collections::table.on(collections::uuid.eq(ciphers_collections::collection_uuid)))
                .inner_join(
                    users_organizations::table.on(users_organizations::org_uuid
                        .eq(collections::org_uuid)
                        .and(users_organizations::user_uuid.eq(user_uuid.clone()))),
                )
                .left_join(
                    users_collections::table.on(users_collections::collection_uuid
                        .eq(ciphers_collections::collection_uuid)
                        .and(users_collections::user_uuid.eq(user_uuid.clone()))),
                )
                .left_join(groups_users::table.on(groups_users::users_organizations_uuid.eq(users_organizations::uuid)))
                .left_join(
                    groups::table.on(groups::uuid
                        .eq(groups_users::groups_uuid)
                        .and(groups::organizations_uuid.eq(users_organizations::org_uuid))),
                )
                .left_join(
                    collections_groups::table.on(collections_groups::collections_uuid
                        .eq(ciphers_collections::collection_uuid)
                        .and(collections_groups::groups_uuid.eq(groups::uuid))),
                )
                .or_filter(users_collections::user_uuid.eq(user_uuid))
                .or_filter(users_organizations::access_all.eq(true).and(collections::default_user_uuid.is_null()))
                .or_filter(
                    users_organizations::atype.eq_any(ORG_ADMIN_ATYPES).and(collections::default_user_uuid.is_null()),
                )
                .or_filter(
                    groups::access_all
                        .eq(true)
                        .and(collections::default_user_uuid.is_null())
                        .and::<_, diesel::sql_types::Bool>(groups_enabled),
                )
                .or_filter(
                    collections_groups::collections_uuid
                        .is_not_null()
                        .and::<_, diesel::sql_types::Bool>(groups_enabled),
                )
                .filter(users_organizations::status.eq(MembershipStatus::Confirmed as i32))
                .select(ciphers_collections::all_columns)
                .distinct()
                .load::<(CipherId, CollectionId)>(conn)
                .unwrap()
        })
        .await
    }

    /// `CollectionCipher::find_my_items_only_by_orgs()` before it looked up the My Items ciphers first.
    async fn my_items_only_single_query(org_uuids: Vec<OrganizationId>, conn: &DbConn) -> HashSet<CipherId> {
        use diesel::dsl::{count, count_star};
        conn.run(move |conn| {
            ciphers_collections::table
                .inner_join(collections::table.on(collections::uuid.eq(ciphers_collections::collection_uuid)))
                .filter(collections::org_uuid.eq_any(org_uuids))
                .group_by(ciphers_collections::cipher_uuid)
                .select((ciphers_collections::cipher_uuid, count(collections::default_user_uuid), count_star()))
                .load::<(CipherId, i64, i64)>(conn)
                .unwrap()
                .into_iter()
                .filter(|(_, in_my_items, in_total)| in_my_items == in_total)
                .map(|(cipher_uuid, _, _)| cipher_uuid)
                .collect()
        })
        .await
    }

    fn pairs(pairs: &[(CipherId, CollectionId)]) -> BTreeSet<(String, String)> {
        pairs.iter().map(|(cipher, collection)| (cipher.to_string(), collection.to_string())).collect()
    }

    async fn new_user(conn: &DbConn) -> UserId {
        let mut user = User::new(&format!("{}@example.com", crate::util::get_uuid()), None);
        user.password_hash = b"existing-account".to_vec();
        user.save(conn).await.unwrap();
        user.uuid
    }

    async fn join(
        conn: &DbConn,
        user: &UserId,
        org: &OrganizationId,
        role: MembershipType,
        status: i32,
        access_all: bool,
    ) -> Membership {
        let mut member = Membership::new(user.clone(), org.clone(), None);
        member.set_type(role);
        member.status = status;
        member.access_all = access_all;
        member.save(conn).await.unwrap();
        member
    }

    async fn new_cipher(conn: &DbConn, org: Option<&OrganizationId>, owner: Option<&UserId>) -> CipherId {
        let mut cipher = Cipher::new(1);
        cipher.name = "2.name".into();
        cipher.organization_uuid = org.cloned();
        cipher.user_uuid = owner.cloned();
        cipher.save(conn).await.unwrap();
        cipher.uuid
    }

    async fn sql(conn: &DbConn, sql: String) {
        conn.run(move |c| c.batch_execute(&sql)).await.unwrap();
    }

    fn uuids(ciphers: &[Cipher]) -> BTreeSet<String> {
        ciphers.iter().map(|cipher| cipher.uuid.to_string()).collect()
    }

    #[test]
    fn find_by_user_matches_the_single_query() {
        test_db::run(async |db| {
            let conn = db.conn();
            let user = new_user(&conn).await;
            let other_user = new_user(&conn).await;
            let new_org = async || test_db::organization(&conn).await.uuid;
            let plain_org = new_org().await;
            let admin_org = new_org().await;
            let full_org = new_org().await;
            let unconfirmed_org = new_org().await;
            let group_org = new_org().await;
            let new_collection = async |org: &OrganizationId| test_db::collection(&conn, org).await.uuid.to_string();

            let confirmed = MembershipStatus::Confirmed as i32;
            let plain_member = join(&conn, &user, &plain_org, MembershipType::User, confirmed, false).await;
            join(&conn, &user, &admin_org, MembershipType::Admin, confirmed, false).await;
            join(&conn, &user, &full_org, MembershipType::User, confirmed, true).await;
            join(&conn, &user, &unconfirmed_org, MembershipType::User, MembershipStatus::Accepted as i32, true).await;
            let group_org_member = join(&conn, &user, &group_org, MembershipType::User, confirmed, false).await;
            join(&conn, &other_user, &plain_org, MembershipType::Owner, confirmed, true).await;

            let assigned_coll = new_collection(&plain_org).await;
            let group_coll = new_collection(&plain_org).await;
            let unassigned_coll = new_collection(&plain_org).await;
            let admin_coll = new_collection(&admin_org).await;
            let admin_others_my_items_coll = new_collection(&admin_org).await;
            let shared_coll = new_collection(&full_org).await;
            let others_my_items_coll = new_collection(&full_org).await;
            let own_my_items_coll = new_collection(&full_org).await;
            let unconfirmed_coll = new_collection(&unconfirmed_org).await;
            let group_org_coll = new_collection(&group_org).await;
            let group_org_others_my_items_coll = new_collection(&group_org).await;
            let missing_coll = crate::util::get_uuid();

            let own_cipher = new_cipher(&conn, None, Some(&user)).await;
            let other_users_cipher = new_cipher(&conn, None, Some(&other_user)).await;
            let mut links = vec![];
            let mut cipher_in = async |org: &OrganizationId, collections: &[&String]| {
                let cipher = new_cipher(&conn, Some(org), None).await;
                links.extend(collections.iter().map(|collection| (cipher.to_string(), (*collection).clone())));
                cipher
            };
            let assigned = cipher_in(&plain_org, &[&assigned_coll]).await;
            let assigned_and_grouped = cipher_in(&plain_org, &[&assigned_coll, &group_coll]).await;
            let grouped = cipher_in(&plain_org, &[&group_coll]).await;
            let unassigned = cipher_in(&plain_org, &[&unassigned_coll]).await;
            let plain_org_loose = cipher_in(&plain_org, &[]).await;
            let admin_reached = cipher_in(&admin_org, &[&admin_coll]).await;
            let admin_org_loose = cipher_in(&admin_org, &[]).await;
            let admin_org_others_my_items = cipher_in(&admin_org, &[&admin_others_my_items_coll]).await;
            let shared = cipher_in(&full_org, &[&shared_coll]).await;
            let full_org_loose = cipher_in(&full_org, &[]).await;
            let others_my_items = cipher_in(&full_org, &[&others_my_items_coll]).await;
            let others_my_items_shared = cipher_in(&full_org, &[&others_my_items_coll, &shared_coll]).await;
            let dangling = cipher_in(&full_org, &[&missing_coll]).await;
            let others_my_items_dangling = cipher_in(&full_org, &[&others_my_items_coll, &missing_coll]).await;
            let own_my_items = cipher_in(&full_org, &[&own_my_items_coll]).await;
            let not_yet_confirmed = cipher_in(&unconfirmed_org, &[&unconfirmed_coll]).await;
            let group_access_all = cipher_in(&group_org, &[&group_org_coll]).await;
            let group_org_others_my_items = cipher_in(&group_org, &[&group_org_others_my_items_coll]).await;
            // Ciphers of another organization in a collection the user is assigned to
            let foreign_assigned = cipher_in(&group_org, &[&assigned_coll]).await;
            let foreign_unconfirmed = cipher_in(&unconfirmed_org, &[&assigned_coll]).await;

            let mut statements: Vec<String> = links
                .iter()
                .map(|(cipher, collection)| {
                    format!(
                        "INSERT INTO ciphers_collections (cipher_uuid, collection_uuid) VALUES ('{cipher}', '{collection}');"
                    )
                })
                .collect();
            for (collection, owner) in [
                (&admin_others_my_items_coll, &other_user),
                (&others_my_items_coll, &other_user),
                (&own_my_items_coll, &user),
                (&group_org_others_my_items_coll, &other_user),
            ] {
                statements
                    .push(format!("UPDATE collections SET default_user_uuid = '{owner}' WHERE uuid = '{collection}';"));
            }
            for collection in [&assigned_coll, &unconfirmed_coll, &own_my_items_coll] {
                statements.push(format!(
                    "INSERT INTO users_collections (user_uuid, collection_uuid, read_only, hide_passwords, manage)
                    VALUES ('{user}', '{collection}', FALSE, FALSE, FALSE);"
                ));
            }
            // A group with one collection, a group with access to all, and a group of the plain organization that the
            // membership of another organization is put in
            let get_uuid = crate::util::get_uuid;
            let (collection_group, access_all_group, mismatched_group) = (get_uuid(), get_uuid(), get_uuid());
            for (group, org, access_all, member) in [
                (&collection_group, &plain_org, false, &plain_member.uuid),
                (&access_all_group, &group_org, true, &group_org_member.uuid),
                (&mismatched_group, &plain_org, true, &group_org_member.uuid),
            ] {
                statements.push(format!(
                    "INSERT INTO groups (uuid, organizations_uuid, name, access_all, creation_date, revision_date)
                    VALUES ('{group}', '{org}', 'Group', {access_all}, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP);
                    INSERT INTO groups_users (groups_uuid, users_organizations_uuid) VALUES ('{group}', '{member}');"
                ));
            }
            statements.push(format!(
                "INSERT INTO collections_groups (collections_uuid, groups_uuid, read_only, hide_passwords, manage)
                VALUES ('{group_coll}', '{collection_group}', FALSE, FALSE, FALSE);"
            ));
            // Off while inserting, for the link to a collection that doesn't exist
            sql(&conn, format!("PRAGMA foreign_keys = OFF;\n{}\nPRAGMA foreign_keys = ON;", statements.join("\n")))
                .await;

            let some = [
                assigned.clone(),
                unassigned.clone(),
                admin_reached.clone(),
                full_org_loose.clone(),
                others_my_items.clone(),
                own_cipher.clone(),
            ];
            for groups_enabled in [false, true] {
                for visible_only in [true, false] {
                    for only in [&[][..], &some[..]] {
                        for someone in [&user, &other_user] {
                            let before =
                                find_by_user_single_query(someone, visible_only, only, groups_enabled, &conn).await;
                            let after = conn
                                .run(|c| Cipher::find_by_user_with(c, someone, visible_only, only, groups_enabled))
                                .await;
                            assert_eq!(uuids(&after).len(), after.len(), "a cipher was listed twice");
                            assert_eq!(
                                uuids(&after),
                                uuids(&before),
                                "groups {groups_enabled}, visible_only {visible_only}, only {}, user {someone}",
                                only.len()
                            );
                        }
                    }
                }
            }

            // And the comparison covers what it should: each way in, and each way that isn't
            let found = async |visible_only: bool, groups_enabled: bool| {
                uuids(&conn.run(|c| Cipher::find_by_user_with(c, &user, visible_only, &[], groups_enabled)).await)
            };
            let has = |set: &BTreeSet<String>, id: &CipherId| set.contains(&id.to_string());
            let everything = found(false, true).await;
            for id in [
                &own_cipher,
                &assigned,
                &assigned_and_grouped,
                &grouped,
                &admin_reached,
                &admin_org_loose,
                &shared,
                &full_org_loose,
                &others_my_items_shared,
                &dangling,
                &others_my_items_dangling,
                &own_my_items,
                &group_access_all,
                &foreign_assigned,
            ] {
                assert!(has(&everything, id), "{id} should be found");
            }
            for id in [
                &other_users_cipher,
                &unassigned,
                &plain_org_loose,
                &admin_org_others_my_items,
                &others_my_items,
                &not_yet_confirmed,
                &group_org_others_my_items,
                &foreign_unconfirmed,
            ] {
                assert!(!has(&everything, id), "{id} shouldn't be found");
            }
            let visible = found(true, true).await;
            assert!(
                !has(&visible, &admin_reached) && !has(&visible, &admin_org_loose),
                "admin rights are left out of visible_only"
            );
            let without_groups = found(true, false).await;
            assert!(!has(&without_groups, &grouped) && !has(&without_groups, &group_access_all), "groups are off");

            // The collections of the ciphers: the pairs of the query before, for the ciphers asked for only
            let all_ciphers = conn.run(|c| ciphers::table.select(ciphers::uuid).load::<CipherId>(c).unwrap()).await;
            for groups_enabled in [false, true] {
                for someone in [&user, &other_user] {
                    let before = collections_with_cipher_single_query(someone, groups_enabled, &conn).await;
                    assert!(!before.is_empty(), "the comparison has pairs to compare");
                    for only in [&all_ciphers[..], &some[..], &[][..]] {
                        let after = conn
                            .run(|c| Cipher::get_collections_with_cipher_by_user_with(c, someone, only, groups_enabled))
                            .await;
                        let expected: Vec<_> =
                            before.iter().filter(|(cipher, _)| only.contains(cipher)).cloned().collect();
                        assert_eq!(pairs(&after).len(), after.len(), "a pair was listed twice");
                        assert_eq!(
                            pairs(&after),
                            pairs(&expected),
                            "groups {groups_enabled}, only {}, user {someone}",
                            only.len()
                        );
                    }
                }
            }

            // The ciphers only in My Items collections, for one organization, some, all of them and none
            let orgs =
                [plain_org.clone(), admin_org.clone(), full_org.clone(), unconfirmed_org.clone(), group_org.clone()];
            for chosen in [&orgs[2..3], &orgs[1..3], &orgs[..], &[][..]] {
                let before = my_items_only_single_query(chosen.to_vec(), &conn).await;
                let after = CollectionCipher::find_my_items_only_by_orgs(chosen.to_vec(), &conn).await;
                assert_eq!(after, before, "organizations {chosen:?}");
            }
            let full_org_my_items = CollectionCipher::find_my_items_only_by_orgs(vec![full_org.clone()], &conn).await;
            for id in [&others_my_items, &own_my_items, &others_my_items_dangling] {
                assert!(full_org_my_items.contains(id), "{id} is in My Items only");
            }
            for id in [&others_my_items_shared, &shared, &dangling, &full_org_loose] {
                assert!(!full_org_my_items.contains(id), "{id} isn't in My Items only");
            }
        });
    }
}
