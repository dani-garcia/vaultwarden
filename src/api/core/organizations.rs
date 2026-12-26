use std::{
    collections::{HashMap, HashSet},
    hash::Hash,
};

use num_traits::FromPrimitive;
use rocket::{Route, http::Status, serde::json::Json};
use serde_json::Value;

use crate::{
    CONFIG,
    api::admin::FAKE_ADMIN_UUID,
    api::{
        ApiResult, EmptyResult, JsonResult, Notify, PasswordOrOtpData, UpdateType,
        core::{CipherSyncData, CipherSyncType, accept_org_invite, log_event, two_factor},
    },
    auth::{
        AccessImportExportHeaders, AdminHeaders, CollectionAction, CollectionDeleteHeaders, CollectionReadHeaders,
        CollectionUsersReadHeaders, Headers, ManageGroupsHeaders, ManagePoliciesHeaders, ManageResetPasswordHeaders,
        ManageUsersHeaders, ManagerHeaders, ManagerHeadersLoose, OrgMemberHeaders, OwnerHeaders, decode_invite,
        member_may,
    },
    crypto::{rsa_private_key, rsa_spki_der},
    db::{
        DbConn,
        models::{
            Cipher, CipherAccessScope, CipherId, Collection, CollectionCipher, CollectionGroup, CollectionId,
            CollectionUser, CustomPermission, Device, EventType, FillAssistPolicyData, Group, GroupId, GroupUser,
            Invitation, KeyId, MasterPasswordPolicyData, Membership, MembershipId, MembershipStatus, MembershipType,
            OrgPolicy, OrgPolicyType, Organization, OrganizationApiKey, OrganizationId, ResetPasswordDataModel,
            SendOptionsPolicyData, TwoFactor, TwoFactorType, User, UserId, custom_roles_enabled,
        },
    },
    mail,
    sso::FAKE_SSO_IDENTIFIER,
    util::{NumberOrString, convert_json_key_lcase_first, is_valid_enc_string},
};

use super::accounts::{AuthenticationData, UnlockData, V2UpgradeTokenData};

pub fn routes() -> Vec<Route> {
    routes![
        get_organization,
        create_organization,
        delete_organization,
        leave_organization,
        get_user_collections,
        get_org_collections,
        get_org_collections_details,
        get_org_collection_detail,
        get_collection_users,
        put_organization,
        post_organization_collections,
        post_bulk_access_collections,
        put_organization_collection_update,
        delete_organization_collection,
        bulk_delete_organization_collections,
        post_bulk_collections,
        post_bulk_shared_folders,
        get_org_details,
        get_assigned_org_details,
        get_org_domain_sso_verified,
        get_members,
        send_invite,
        reinvite_member,
        bulk_reinvite_members,
        confirm_invite,
        bulk_confirm_invite,
        accept_invite,
        get_org_user_mini_details,
        get_user,
        edit_member,
        delete_member,
        bulk_delete_member,
        post_org_import,
        list_policies,
        list_policies_token,
        get_dummy_master_password_policy,
        get_master_password_policy,
        get_policy,
        put_policy,
        get_plans,
        post_org_keys,
        get_organization_keys,
        get_organization_public_key,
        bulk_public_keys,
        revoke_member,
        revoke_self,
        bulk_revoke_members,
        restore_member,
        restore_member_vnext,
        bulk_restore_members,
        get_groups,
        get_groups_details,
        post_groups,
        get_group,
        put_group,
        get_group_details,
        delete_group,
        bulk_delete_groups,
        delete_group_user,
        get_group_members,
        put_reset_password_enrollment,
        get_reset_password_details,
        get_pending_v2_upgrades,
        post_v2_upgrades,
        get_organization_private_key,
        post_organization_key_id,
        put_recover_account,
        get_org_export,
        post_api_key,
        rotate_api_key,
        get_billing_warnings,
        get_auto_enroll_status,
        get_self_host_billing_metadata,
    ]
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OrgData {
    billing_email: String,
    collection_name: String,
    key: String,
    name: String,
    keys: Option<OrgKeyData>,
    #[expect(unused, reason = "Ignored, always use the same plan")]
    plan_type: NumberOrString,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OrganizationUpdateData {
    billing_email: String,
    name: String,
    keys: Option<OrgKeyData>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FullCollectionData {
    // Optional on updates only: the clients send none for a former My Items collection, like upstream
    name: Option<String>,
    // An update without them keeps the current ones, like upstream
    groups: Option<Vec<CollectionGroupData>>,
    users: Option<Vec<CollectionMembershipData>>,
    external_id: Option<String>,
}

/// Validates the groups and members that are given access to collections, like upstream's `CollectionAccessValidator`.
///
/// Returns the users to store the access for, without those who have access to all collections anyway. They are ordered
/// by their id: on MariaDB an entry locks the user it refers to, and this is the order in which other requests lock them
/// to bump their revision.
async fn validate_collection_access<'a>(
    groups: &[CollectionGroupData],
    users: &'a [CollectionMembershipData],
    org_id: &OrganizationId,
    conn: &DbConn,
) -> ApiResult<Vec<(UserId, &'a CollectionMembershipData)>> {
    check_manage_access(groups)?;
    check_manage_access(users)?;
    check_duplicate_access(groups, "group")?;
    check_duplicate_access(users, "member")?;

    let org_groups = Group::find_by_organization(org_id, conn).await;
    let org_group_ids: HashSet<&GroupId> = org_groups.iter().map(|c| &c.uuid).collect();
    if let Some(e) = groups.iter().find(|g| !org_group_ids.contains(&g.id)) {
        err!("Invalid group", format!("Group {} does not belong to organization {}!", e.id.escape_debug(), org_id))
    }

    let org_memberships: HashMap<MembershipId, Membership> =
        Membership::find_by_org(org_id, conn).await.into_iter().map(|m| (m.uuid.clone(), m)).collect();
    let mut user_access = Vec::with_capacity(users.len());
    for user in users {
        let Some(member) = org_memberships.get(&user.id) else {
            err!(
                "Invalid member",
                format!("Member {} does not belong to organization {}!", user.id.escape_debug(), org_id)
            )
        };
        if !member.access_all {
            user_access.push((member.user_uuid.clone(), user));
        }
    }
    user_access.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));

    Ok(user_access)
}

/// Access to a collection, like upstream's `SelectionReadOnlyRequestModel`. The `id` is that of the group or member it's
/// given to, or of the collection.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AccessSelection<T> {
    id: T,
    #[serde(default)]
    read_only: bool,
    #[serde(default)]
    hide_passwords: bool,
    #[serde(default)]
    manage: bool,
}

type CollectionData = AccessSelection<CollectionId>;
type CollectionGroupData = AccessSelection<GroupId>;
type CollectionMembershipData = AccessSelection<MembershipId>;

/// As in Bitwarden, Manage can't be combined with the other two
fn check_manage_access<T>(selections: &[AccessSelection<T>]) -> EmptyResult {
    if selections.iter().any(|s| s.manage && (s.read_only || s.hide_passwords)) {
        err!(
            "The Manage property is mutually exclusive and cannot be true while the ReadOnly or HidePasswords properties are also true."
        )
    }
    Ok(())
}

/// Bitwarden can't store the same id twice either. This also bounds what a request writes in its transaction, during
/// which nothing else can write on SQLite.
fn check_duplicate_access<T: Eq + Hash>(selections: &[AccessSelection<T>], name: &str) -> EmptyResult {
    let mut seen = HashSet::with_capacity(selections.len());
    if selections.iter().any(|s| !seen.insert(&s.id)) {
        err!(format!("Duplicate {name}"))
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OrgKeyData {
    encrypted_private_key: String,
    public_key: String,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct BulkGroupIds {
    ids: Option<Vec<GroupId>>,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct BulkMembershipIds {
    ids: Vec<MembershipId>,
}

#[post("/organizations", data = "<data>")]
async fn create_organization(headers: Headers, data: Json<OrgData>, conn: DbConn) -> JsonResult {
    if !CONFIG.is_org_creation_allowed(&headers.user.email) {
        err!("User not allowed to create organizations")
    }
    if OrgPolicy::is_applicable_to_user(&headers.user.uuid, OrgPolicyType::SingleOrg, None, &conn).await {
        err!(
            "You may not create an organization. You belong to an organization which has a policy that prohibits you from being a member of any other organization."
        )
    }

    let data: OrgData = data.into_inner();
    let (private_key, public_key) = if let Some(keys) = data.keys {
        (Some(keys.encrypted_private_key), Some(keys.public_key))
    } else {
        (None, None)
    };

    let org = Organization::new(data.name, &data.billing_email, private_key, public_key);
    let mut member = Membership::new(headers.user.uuid, org.uuid.clone(), None);
    let collection = Collection::new(org.uuid.clone(), data.collection_name, None);

    member.akey = data.key;
    member.access_all = true;
    member.atype = MembershipType::Owner as i32;
    member.status = MembershipStatus::Confirmed as i32;

    org.save(&conn).await?;
    member.save(&conn).await?;
    collection.save(&conn).await?;

    Ok(Json(org.to_json()))
}

#[delete("/organizations/<org_id>", data = "<data>")]
async fn delete_organization(
    org_id: OrganizationId,
    data: Json<PasswordOrOtpData>,
    headers: OwnerHeaders,
    conn: DbConn,
) -> EmptyResult {
    let mut user = headers.user;

    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let data: PasswordOrOtpData = data.into_inner();

    data.validate(&mut user, &conn).await?;

    match Organization::find_by_uuid(&org_id, &conn).await {
        None => err!("Organization not found"),
        Some(org) => org.delete(&conn).await,
    }
}

#[post("/organizations/<org_id>/leave")]
async fn leave_organization(org_id: OrganizationId, headers: OrgMemberHeaders, conn: DbConn) -> EmptyResult {
    if headers.membership.status != MembershipStatus::Confirmed as i32 {
        err!("You need to be a Member of the Organization to call this endpoint")
    }
    let membership = headers.membership;

    if membership.atype == MembershipType::Owner
        && Membership::count_confirmed_by_org_and_type(&org_id, MembershipType::Owner, &conn).await <= 1
    {
        err!("The last owner can't leave")
    }

    log_event(
        EventType::OrganizationUserLeft,
        &membership.uuid,
        &org_id,
        &headers.user.uuid,
        headers.device.atype,
        &headers.ip.ip,
        &conn,
    )
    .await;

    membership.delete(&conn).await
}

#[get("/organizations/<org_id>")]
async fn get_organization(org_id: OrganizationId, headers: OwnerHeaders, conn: DbConn) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    if let Some(organization) = Organization::find_by_uuid(&org_id, &conn).await {
        Ok(Json(organization.to_json()))
    } else {
        err!("Can't find organization details")
    }
}

#[put("/organizations/<org_id>", data = "<data>")]
async fn put_organization(
    org_id: OrganizationId,
    headers: OwnerHeaders,
    data: Json<OrganizationUpdateData>,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }

    let data: OrganizationUpdateData = data.into_inner();

    let Some(mut org) = Organization::find_by_uuid(&org_id, &conn).await else {
        err!("Organization not found")
    };

    org.name = data.name;
    org.billing_email = data.billing_email.to_lowercase();

    if let Some(keys) = data.keys
        && !keys.public_key.trim().is_empty()
        && !keys.encrypted_private_key.trim().is_empty()
        && org.public_key.as_deref().is_none_or(|k| k.trim().is_empty())
        && org.private_key.as_deref().is_none_or(|k| k.trim().is_empty())
    {
        org.public_key = Some(keys.public_key);
        org.private_key = Some(keys.encrypted_private_key);
    }

    org.save(&conn).await?;

    log_event(
        EventType::OrganizationUpdated,
        org_id.as_ref(),
        &org_id,
        &headers.user.uuid,
        headers.device.atype,
        &headers.ip.ip,
        &conn,
    )
    .await;

    Ok(Json(org.to_json()))
}

// GET /api/collections?writeOnly=false
#[get("/collections")]
async fn get_user_collections(headers: Headers, conn: DbConn) -> Json<Value> {
    Json(json!({
        "data":
            Collection::find_by_user_uuid(headers.user.uuid, &conn).await
            .iter()
            .map(Collection::to_json)
            .collect::<Value>(),
        "object": "list",
        "continuationToken": null,
    }))
}

// Called during the SSO enrollment
// The `identifier` should be the value returned by `get_org_domain_sso_verified`
// The returned `Id` will then be passed to `get_master_password_policy` which will mainly ignore it
#[get("/organizations/<identifier>/auto-enroll-status")]
async fn get_auto_enroll_status(identifier: &str, headers: Headers, conn: DbConn) -> JsonResult {
    let org = if identifier == FAKE_SSO_IDENTIFIER {
        match Membership::find_main_user_org(&headers.user.uuid, &conn).await {
            Some(member) => Organization::find_by_uuid(&member.org_uuid, &conn).await,
            None => None,
        }
    } else {
        match Organization::find_by_uuid(&identifier.into(), &conn).await {
            Some(org) if Membership::find_by_user_and_org(&headers.user.uuid, &org.uuid, &conn).await.is_none() => {
                err_code!("Resource not found.", Status::NotFound.code)
            }
            org => org,
        }
    };

    let (id, identifier, rp_auto_enroll) = match org {
        None => (identifier.to_owned(), identifier.to_owned(), false),
        Some(org) => (
            org.uuid.to_string(),
            org.uuid.to_string(),
            OrgPolicy::org_is_reset_password_auto_enroll(&org.uuid, &conn).await,
        ),
    };

    Ok(Json(json!({
        "id": id,
        "identifier": identifier,
        "resetPasswordEnabled": rp_auto_enroll,
    })))
}

#[get("/organizations/<org_id>/collections")]
async fn get_org_collections(org_id: OrganizationId, headers: ManagerHeadersLoose, conn: DbConn) -> JsonResult {
    if org_id != headers.membership.org_uuid {
        err!("Organization not found", "Organization id's do not match");
    }

    let collections = if headers.membership.can_list_all_collections() {
        get_org_collections_impl(&org_id, &conn).await
    } else if headers.membership.atype < MembershipType::Manager {
        // A User or Custom member gets the collections they may manage, like upstream
        let manageable =
            Collection::find_explicitly_manageable_by_user(&org_id, &headers.membership.user_uuid, &conn).await;
        Collection::find_by_organization(&org_id, &conn)
            .await
            .iter()
            .filter(|collection| manageable.contains(&collection.uuid))
            .map(Collection::to_json)
            .collect::<Value>()
    } else {
        err_code!("Resource not found.", "User does not have full access", Status::NotFound.code);
    };

    Ok(Json(json!({
        "data": collections,
        "object": "list",
        "continuationToken": null,
    })))
}

#[get("/organizations/<org_id>/collections/details")]
async fn get_org_collections_details(org_id: OrganizationId, headers: ManagerHeadersLoose, conn: DbConn) -> JsonResult {
    if org_id != headers.membership.org_uuid {
        err!("Organization not found", "Organization id's do not match");
    }

    let Some(member) = Membership::find_by_user_and_org(&headers.user.uuid, &org_id, &conn).await else {
        err!("User is not part of organization")
    };

    // get all collection memberships for the current organization
    let col_users = CollectionUser::find_by_organization_swap_user_uuid_with_member_uuid(&org_id, &conn).await;
    // Generate a HashMap to get the correct MembershipType per user to determine the manage permission
    // We use the uuid instead of the user_uuid here, since that is what is used in CollectionUser
    // This lists other members for admins, so it must not depend on the membership status
    let membership_type: HashMap<MembershipId, i32> =
        Membership::find_by_org(&org_id, &conn).await.into_iter().map(|m| (m.uuid, m.atype)).collect();

    // check if current user has full access to the organization (either directly or via any group)
    let has_full_access_to_org = member.has_full_access()
        || (CONFIG.org_groups_enabled() && GroupUser::has_full_access_by_member(&org_id, &member.uuid, &conn).await);
    // Like upstream, a User or Custom member only gets the collections they manage. Manage users and Manage groups may
    // read collection access details without editing collection metadata.
    let manageable_collections = if member.atype < MembershipType::Manager
        && !member.can_view_all_collection_access_details()
        && !member.has_custom_permission(CustomPermission::ManageGroups)
    {
        Some(Collection::find_explicitly_manageable_by_user(&org_id, &member.user_uuid, &conn).await)
    } else {
        None
    };

    // Get all admins, owners and managers who can manage/access all
    // Those are currently not listed in the col_users but need to be listed too.
    let manage_all_members: Vec<Value> = Membership::find_confirmed_and_manage_all_by_org(&org_id, &conn)
        .await
        .into_iter()
        .map(|member| {
            json!({
                "id": member.uuid,
                "readOnly": false,
                "hidePasswords": false,
                "manage": true,
            })
        })
        .collect();

    let mut data = Vec::new();
    // Like upstream, the members' My Items collections are not managed here
    for col in
        Collection::find_by_organization(&org_id, &conn).await.into_iter().filter(|c| !c.is_default_user_collection())
    {
        // check whether the current user has access to the given collection
        let assigned = has_full_access_to_org
            || CollectionUser::has_access_to_collection_by_user(&col.uuid, &member.user_uuid, &conn).await
            || (CONFIG.org_groups_enabled()
                && GroupUser::has_access_to_collection_by_member(&col.uuid, &member.uuid, &conn).await);

        // If the user is a manager, and is not assigned to this collection, skip this and continue with the next collection
        let listed = if member.atype < MembershipType::Manager {
            manageable_collections.as_ref().is_none_or(|manageable| manageable.contains(&col.uuid))
        } else {
            assigned
        };
        if !listed {
            continue;
        }

        // get the users assigned directly to the given collection
        let mut users: Vec<Value> = col_users
            .iter()
            .filter(|collection_member| collection_member.collection_uuid == col.uuid)
            .map(|collection_member| {
                collection_member.to_json_details_for_member(
                    *membership_type.get(&collection_member.membership_uuid).unwrap_or(&(MembershipType::User as i32)),
                )
            })
            .collect();
        users.extend_from_slice(&manage_all_members);

        // get the group details for the given collection
        let groups: Vec<Value> = if CONFIG.org_groups_enabled() {
            CollectionGroup::find_by_collection(&col.uuid, &conn)
                .await
                .iter()
                .map(CollectionGroup::to_json_details_for_group)
                .collect()
        } else {
            Vec::new()
        };

        let mut json_object = col.to_json_details(&headers.user.uuid, None, &conn).await;
        json_object["assigned"] = json!(assigned);
        json_object["users"] = json!(users);
        json_object["groups"] = json!(groups);
        json_object["object"] = json!("collectionAccessDetails");
        json_object["unmanaged"] = json!(false);
        data.push(json_object);
    }

    Ok(Json(json!({
        "data": data,
        "object": "list",
        "continuationToken": null,
    })))
}

// The shared collections only, like upstream
async fn get_org_collections_impl(org_id: &OrganizationId, conn: &DbConn) -> Value {
    Collection::find_by_organization(org_id, conn)
        .await
        .iter()
        .filter(|c| !c.is_default_user_collection())
        .map(Collection::to_json)
        .collect::<Value>()
}

#[post("/organizations/<org_id>/collections", data = "<data>")]
async fn post_organization_collections(
    org_id: OrganizationId,
    headers: ManagerHeadersLoose,
    data: Json<FullCollectionData>,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.membership.org_uuid {
        err!("Organization not found", "Organization id's do not match");
    }
    let data: FullCollectionData = data.into_inner();

    // Below Manager only the Custom permission creates collections, managing one doesn't
    if (headers.membership.atype == MembershipType::Manager && !headers.membership.access_all)
        || (headers.membership.atype < MembershipType::Manager
            && !headers.membership.has_custom_permission(CustomPermission::CreateNewCollections))
    {
        err!("You don't have permission to create collections")
    }

    let Some(name) = data.name else {
        err!("The Name field is required.")
    };
    let groups = data.groups.unwrap_or_default();
    let users = data.users.unwrap_or_default();
    let collection = Collection::new(org_id.clone(), name, data.external_id);

    conn.transaction(async || {
        Organization::lock(&org_id, &conn).await?;
        let user_access = validate_collection_access(&groups, &users, &org_id, &conn).await?;

        collection.save(&conn).await?;

        for group in &groups {
            CollectionGroup::new(
                collection.uuid.clone(),
                group.id.clone(),
                group.read_only,
                group.hide_passwords,
                group.manage,
            )
            .save(&conn)
            .await?;
        }

        for (user_id, access) in user_access {
            CollectionUser::save(
                &user_id,
                &collection.uuid,
                access.read_only,
                access.hide_passwords,
                access.manage,
                &conn,
            )
            .await?;
        }

        // Upstream has every member sync a new collection
        Group::bump_org_user_revisions(&org_id, &conn).await
    })
    .await?;

    log_event(
        EventType::CollectionCreated,
        &collection.uuid,
        &org_id,
        &headers.user.uuid,
        headers.device.atype,
        &headers.ip.ip,
        &conn,
    )
    .await;

    Ok(Json(collection.to_json_details(&headers.membership.user_uuid, None, &conn).await))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BulkCollectionAccessData {
    collection_ids: Vec<CollectionId>,
    groups: Option<Vec<CollectionGroupData>>,
    users: Option<Vec<CollectionMembershipData>>,
}

#[post("/organizations/<org_id>/collections/bulk-access", data = "<data>", rank = 1)]
async fn post_bulk_access_collections(
    org_id: OrganizationId,
    headers: ManagerHeadersLoose,
    data: Json<BulkCollectionAccessData>,
    conn: DbConn,
) -> EmptyResult {
    if org_id != headers.membership.org_uuid {
        err!("Organization not found", "Organization id's do not match");
    }
    let data: BulkCollectionAccessData = data.into_inner();

    if Organization::find_by_uuid(&org_id, &conn).await.is_none() {
        err!("Can't find organization details")
    }

    // As in Bitwarden, missing, repeated or unmanageable collections are Not Found. Invalid groups and members are
    // checked after them and are a Bad Request.
    {
        let mut seen = HashSet::new();
        if data.collection_ids.is_empty() || data.collection_ids.iter().any(|id| !seen.insert(id)) {
            err_code!("One or more collections not found.", Status::NotFound.code)
        }
    }

    let mut collections = Vec::with_capacity(data.collection_ids.len());
    for col_id in &data.collection_ids {
        let Some(collection) = Collection::find_by_uuid_and_org(col_id, &org_id, &conn).await else {
            err_code!("One or more collections not found.", Status::NotFound.code)
        };
        collections.push(collection);
    }

    for collection in &collections {
        let manageable = member_may(CollectionAction::Edit, &headers.membership, &collection.uuid, &conn).await
            || (headers.membership.has_custom_permission(CustomPermission::ManageUsers)
                && headers.membership.has_custom_permission(CustomPermission::ManageGroups));
        if !manageable {
            err_code!(
                "Resource not found.",
                "The current user isn't a manager for this collection",
                Status::NotFound.code
            )
        }
    }
    if collections.iter().any(Collection::is_default_user_collection) {
        err!("You cannot add access to collections with the type as DefaultUserCollection.")
    }

    let groups = data.groups.unwrap_or_default();
    let users = data.users.unwrap_or_default();

    conn.transaction(async || {
        Organization::lock(&org_id, &conn).await?;
        let user_access = validate_collection_access(&groups, &users, &org_id, &conn).await?;

        let group_ids = groups.iter().map(|group| &group.id);
        Group::update_revisions(group_ids.clone(), &org_id, &conn).await?;
        Group::update_users_revision(group_ids, &org_id, &conn).await?;

        for collection in &collections {
            // Only the access changes. Saving the collection could undo a change made since it was loaded above.
            collection.update_users_revision(&conn).await;

            for group in &groups {
                CollectionGroup::new(
                    collection.uuid.clone(),
                    group.id.clone(),
                    group.read_only,
                    group.hide_passwords,
                    group.manage,
                )
                .save(&conn)
                .await?;
            }

            for (user_id, access) in &user_access {
                CollectionUser::save(
                    user_id,
                    &collection.uuid,
                    access.read_only,
                    access.hide_passwords,
                    access.manage,
                    &conn,
                )
                .await?;
            }
        }
        Ok(())
    })
    .await?;

    for collection in collections {
        log_event(
            EventType::CollectionUpdated,
            &collection.uuid,
            &org_id,
            &headers.user.uuid,
            headers.device.atype,
            &headers.ip.ip,
            &conn,
        )
        .await;
    }

    Ok(())
}

#[put("/organizations/<org_id>/collections/<col_id>", data = "<data>")]
async fn put_organization_collection_update(
    org_id: OrganizationId,
    col_id: CollectionId,
    headers: ManagerHeaders,
    data: Json<FullCollectionData>,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let data: FullCollectionData = data.into_inner();

    if Organization::find_by_uuid(&org_id, &conn).await.is_none() {
        err!("Can't find organization details")
    }

    let Some(mut collection) = Collection::find_by_uuid_and_org(&col_id, &org_id, &conn).await else {
        err!("Collection not found")
    };

    if collection.is_default_user_collection() {
        err!("You cannot edit a collection with the type as DefaultUserCollection.")
    }

    // A former My Items collection is shown by its former owner's email address, its name stays as it is
    if collection.default_user_collection_email.is_none()
        && let Some(name) = data.name.filter(|n| !n.trim().is_empty())
    {
        collection.name = name;
    }
    collection.external_id = data.external_id.filter(|e| !e.trim().is_empty());

    // In one transaction, since the access is removed and added again row by row: a failure must not leave it half
    // replaced. Like upstream, the update is only logged once it is stored.
    conn.transaction(async || {
        Organization::lock(&org_id, &conn).await?;
        let user_access = validate_collection_access(
            data.groups.as_deref().unwrap_or_default(),
            data.users.as_deref().unwrap_or_default(),
            &org_id,
            &conn,
        )
        .await?;

        collection.save(&conn).await?;

        // `save()` only bumps the members assigned directly, but the ones of its groups sync the collection too
        let current_groups: Vec<GroupId> =
            CollectionGroup::find_by_collection(&col_id, &conn).await.into_iter().map(|cg| cg.groups_uuid).collect();
        let changed_groups = current_groups.iter().chain(data.groups.iter().flatten().map(|group| &group.id));
        Group::update_users_revision(changed_groups.clone(), &org_id, &conn).await?;

        if let Some(groups) = &data.groups {
            // Upstream bumps the groups that lose the collection as well
            Group::update_revisions(changed_groups, &org_id, &conn).await?;
            CollectionGroup::delete_all_by_collection(&col_id, &org_id, &conn).await?;

            for group in groups {
                CollectionGroup::new(
                    col_id.clone(),
                    group.id.clone(),
                    group.read_only,
                    group.hide_passwords,
                    group.manage,
                )
                .save(&conn)
                .await?;
            }
        }

        if data.users.is_some() {
            CollectionUser::delete_all_by_collection(&col_id, &conn).await?;

            for (user_id, access) in user_access {
                CollectionUser::save(&user_id, &col_id, access.read_only, access.hide_passwords, access.manage, &conn)
                    .await?;
            }
        }
        Ok(())
    })
    .await?;

    log_event(
        EventType::CollectionUpdated,
        &collection.uuid,
        &org_id,
        &headers.user.uuid,
        headers.device.atype,
        &headers.ip.ip,
        &conn,
    )
    .await;

    Ok(Json(collection.to_json_details(&headers.user.uuid, None, &conn).await))
}

async fn delete_organization_collection_impl(
    org_id: &OrganizationId,
    col_id: &CollectionId,
    headers: &CollectionDeleteHeaders,
    conn: &DbConn,
) -> EmptyResult {
    if org_id != &headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let Some(collection) = Collection::find_by_uuid_and_org(col_id, org_id, conn).await else {
        err!("Collection not found", "Collection does not exist or does not belong to this organization")
    };
    if collection.is_default_user_collection() {
        err!("You cannot delete a collection with the type as DefaultUserCollection.")
    }
    log_event(
        EventType::CollectionDeleted,
        &collection.uuid,
        org_id,
        &headers.user.uuid,
        headers.device.atype,
        &headers.ip.ip,
        conn,
    )
    .await;
    collection.delete(conn).await
}

#[delete("/organizations/<org_id>/collections/<col_id>")]
async fn delete_organization_collection(
    org_id: OrganizationId,
    col_id: CollectionId,
    headers: CollectionDeleteHeaders,
    conn: DbConn,
) -> EmptyResult {
    delete_organization_collection_impl(&org_id, &col_id, &headers, &conn).await
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct BulkCollectionIds {
    ids: Vec<CollectionId>,
}

#[delete("/organizations/<org_id>/collections", data = "<data>")]
async fn bulk_delete_organization_collections(
    org_id: OrganizationId,
    headers: ManagerHeadersLoose,
    data: Json<BulkCollectionIds>,
    conn: DbConn,
) -> EmptyResult {
    if org_id != headers.membership.org_uuid {
        err!("Organization not found", "Organization id's do not match");
    }
    let data: BulkCollectionIds = data.into_inner();

    let collections = data.ids;

    let headers = CollectionDeleteHeaders::from_loose(headers, &collections, &conn).await?;

    // Like upstream, reject them all before deleting any
    for col_id in &collections {
        if Collection::find_by_uuid_and_org(col_id, &org_id, &conn)
            .await
            .is_some_and(|c| c.is_default_user_collection())
        {
            err!("You cannot delete collections with the type as DefaultUserCollection.")
        }
    }

    for col_id in collections {
        delete_organization_collection_impl(&org_id, &col_id, &headers, &conn).await?;
    }
    Ok(())
}

#[get("/organizations/<org_id>/collections/<col_id>/details")]
async fn get_org_collection_detail(
    org_id: OrganizationId,
    col_id: CollectionId,
    headers: CollectionReadHeaders,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let Some(member) = Membership::find_by_user_and_org(&headers.user.uuid, &org_id, &conn).await else {
        err!("User is not part of organization")
    };
    // A Custom member may be allowed to read a collection they are not assigned to
    let collection = if member.has_type(MembershipType::Custom) {
        Collection::find_by_uuid_and_org(&col_id, &org_id, &conn).await
    } else {
        Collection::find_by_uuid_and_user(&col_id, headers.user.uuid.clone(), &conn).await
    };
    match collection {
        None => err!("Collection not found"),
        Some(collection) => {
            if collection.org_uuid != org_id {
                err!("Collection is not owned by organization")
            }

            let groups: Vec<Value> = if CONFIG.org_groups_enabled() {
                CollectionGroup::find_by_collection(&collection.uuid, &conn)
                    .await
                    .iter()
                    .map(CollectionGroup::to_json_details_for_group)
                    .collect()
            } else {
                // The Bitwarden clients seem to call this API regardless of whether groups are enabled,
                // so just act as if there are no groups.
                Vec::new()
            };

            // Generate a HashMap to get the correct MembershipType per user to determine the manage permission
            // We use the uuid instead of the user_uuid here, since that is what is used in CollectionUser
            // This lists other members for admins, so it must not depend on the membership status
            let membership_type: HashMap<MembershipId, i32> =
                Membership::find_by_org(&org_id, &conn).await.into_iter().map(|m| (m.uuid, m.atype)).collect();

            let users: Vec<Value> =
                CollectionUser::find_by_org_and_coll_swap_user_uuid_with_member_uuid(&org_id, &collection.uuid, &conn)
                    .await
                    .iter()
                    .map(|collection_member| {
                        collection_member.to_json_details_for_member(
                            *membership_type
                                .get(&collection_member.membership_uuid)
                                .unwrap_or(&(MembershipType::User as i32)),
                        )
                    })
                    .collect();

            let assigned = Collection::can_access_collection(&member, &collection.uuid, &conn).await;

            let mut json_object = collection.to_json_details(&headers.user.uuid, None, &conn).await;
            json_object["assigned"] = json!(assigned);
            json_object["users"] = json!(users);
            json_object["groups"] = json!(groups);
            json_object["object"] = json!("collectionAccessDetails");

            Ok(Json(json_object))
        }
    }
}

#[get("/organizations/<org_id>/collections/<col_id>/users")]
async fn get_collection_users(
    org_id: OrganizationId,
    col_id: CollectionId,
    headers: CollectionUsersReadHeaders,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    // Get org and collection, check that collection is from org
    let Some(collection) = Collection::find_by_uuid_and_org(&col_id, &org_id, &conn).await else {
        err!("Collection not found in Organization")
    };

    let mut member_list = Vec::new();
    for col_user in CollectionUser::find_by_collection(&collection.uuid, &conn).await {
        member_list.push(
            Membership::find_by_user_and_org(&col_user.user_uuid, &org_id, &conn)
                .await
                .unwrap()
                .to_json_user_access_restrictions(&col_user),
        );
    }

    Ok(Json(json!(member_list)))
}

#[derive(FromForm)]
struct OrgIdData {
    #[field(name = "organizationId")]
    organization_id: OrganizationId,
}

#[derive(FromForm)]
struct OrgDetailsData {
    #[field(name = "organizationId")]
    organization_id: OrganizationId,
    // Set by the organization reports, which also cover the members' My Items
    #[field(name = "includeMemberItems", default = false)]
    include_member_items: bool,
}

#[get("/ciphers/organization-details?<data..>")]
async fn get_org_details(data: OrgDetailsData, headers: ManagerHeadersLoose, conn: DbConn) -> JsonResult {
    if data.organization_id != headers.membership.org_uuid {
        err_code!("Resource not found.", "Organization id's do not match", Status::NotFound.code);
    }

    // The organization-wide cipher authority upstream requires, which also lets the reports include the members' My
    // Items
    if !headers.membership.can_list_all_ciphers() {
        err_code!("Resource not found.", "User does not have full access", Status::NotFound.code);
    }

    Ok(Json(json!({
        "data": get_org_details_impl(&data.organization_id, &headers.host, &headers.user.uuid, data.include_member_items, &conn).await?,
        "object": "list",
        "continuationToken": null,
    })))
}

async fn get_org_details_impl(
    org_id: &OrganizationId,
    host: &str,
    user_id: &UserId,
    include_member_items: bool,
    conn: &DbConn,
) -> Result<Value, crate::Error> {
    let mut ciphers = Cipher::find_by_org(org_id, conn).await;
    if !include_member_items {
        // Like upstream, leave out the items that are only in the members' My Items collections
        let my_items_only = CollectionCipher::find_my_items_only_by_orgs(vec![org_id.clone()], conn).await;
        ciphers.retain(|c| !my_items_only.contains(&c.uuid));
    }
    let my_items = CollectionCipher::find_my_items_by_org(org_id, conn).await;
    let mut cipher_sync_data = CipherSyncData::new(user_id, CipherSyncType::Organization, conn).await;
    // Every cipher of the organization is listed, so list every collection of them too. The My Items ones are
    // sorted out below.
    for (cipher_id, collection_id) in Cipher::get_collections_with_cipher_by_organization(org_id, conn).await {
        cipher_sync_data.cipher_collections.entry(cipher_id).or_default().push(collection_id);
    }

    let mut ciphers_json = Vec::with_capacity(ciphers.len());
    for c in ciphers {
        let mut details = c.to_json(host, user_id, Some(&cipher_sync_data), CipherSyncType::Organization, conn).await?;
        // Like upstream, the members' items list all their collections, including the My Items ones, and the
        // organization's items none of those
        if let Some(cipher_my_items) = my_items.get(&c.uuid)
            && let Some(collection_ids) = details["collectionIds"].as_array_mut()
        {
            collection_ids.retain(|id| id.as_str().is_none_or(|id| !cipher_my_items.iter().any(|c| c.as_ref() == id)));
            if include_member_items {
                collection_ids.extend(cipher_my_items.iter().map(|c| json!(c)));
            }
        }
        ciphers_json.push(details);
    }
    Ok(json!(ciphers_json))
}

// The Admin Console lists these instead of every cipher of the organization for a member who may not edit every
// cipher, like a Custom member with Delete any collection only. As in Bitwarden, any confirmed member may list them.
#[get("/ciphers/organization-details/assigned?<data..>")]
async fn get_assigned_org_details(data: OrgIdData, headers: Headers, conn: DbConn) -> JsonResult {
    let Some(member) =
        Membership::find_confirmed_by_user_and_org(&headers.user.uuid, &data.organization_id, &conn).await
    else {
        err_code!("Resource not found.", "User is not a confirmed member of the organization", Status::NotFound.code);
    };

    let (assigned, unassigned) = Cipher::find_assigned_to_member(&member, &conn).await;
    let mut ciphers_json = Vec::with_capacity(assigned.len() + unassigned.len());
    // The ciphers of the member's own vault, as they are there
    let cipher_sync_data = CipherSyncData::new(&headers.user.uuid, CipherSyncType::User, &conn).await;
    for cipher in assigned {
        ciphers_json.push(
            cipher
                .to_json(&headers.host, &headers.user.uuid, Some(&cipher_sync_data), CipherSyncType::User, &conn)
                .await?,
        );
    }
    // The ciphers in no collection, as the member may use them in the Admin Console
    for cipher in unassigned {
        ciphers_json.push(cipher.to_json_org_admin(&headers.host, &headers.user.uuid, &conn).await?);
    }

    Ok(Json(json!({
        "data": ciphers_json,
        "object": "list",
        "continuationToken": null,
    })))
}

// Returning a Domain/Organization here allow to prefill it and prevent prompting the user
// So we return a dummy value, since we only support a single SSO integration, and do not use the response anywhere
// In use since `v2025.6.0`, appears to use only the first `organizationIdentifier`
#[post("/organizations/domain/sso/verified")]
fn get_org_domain_sso_verified() -> JsonResult {
    // Always return a dummy value, no matter if SSO is enabled or not
    Ok(Json(json!({
        "object": "list",
        "data": [{
            "organizationIdentifier": FAKE_SSO_IDENTIFIER,
            // These appear to be unused
            "organizationName": FAKE_SSO_IDENTIFIER,
            "domainName": CONFIG.domain()
        }],
        "continuationToken": null
    })))
}

#[derive(FromForm)]
struct GetOrgUserData {
    #[field(name = "includeCollections")]
    include_collections: Option<bool>,
    #[field(name = "includeGroups")]
    include_groups: Option<bool>,
}

#[get("/organizations/<org_id>/users?<data..>")]
async fn get_members(
    data: GetOrgUserData,
    org_id: OrganizationId,
    headers: ManagerHeadersLoose,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.membership.org_uuid {
        err!("Organization not found", "Organization id's do not match");
    }

    // As in Bitwarden, Manage account recovery alone only lists the members whose account it can recover
    let recovery_only = !headers.membership.has_full_access()
        && !headers.membership.has_custom_permission(CustomPermission::ManageUsers);
    if recovery_only && !headers.membership.has_custom_permission(CustomPermission::ManageResetPassword) {
        err_code!("Resource not found.", "User does not have full access", Status::NotFound.code);
    }

    let mut users_json = Vec::new();
    for u in Membership::find_by_org(&org_id, &conn).await {
        if recovery_only && (!u.has_status(MembershipStatus::Confirmed) || u.reset_password_key.is_none()) {
            continue;
        }
        // The user can be a manager instead of an admin, but we've checked above that they have full access
        users_json.push(
            u.to_json_details_for_admin(
                data.include_collections.unwrap_or(false),
                data.include_groups.unwrap_or(false),
                &conn,
            )
            .await,
        );
    }

    Ok(Json(json!({
        "data": users_json,
        "object": "list",
        "continuationToken": null,
    })))
}

#[post("/organizations/<org_id>/keys", data = "<data>")]
async fn post_org_keys(
    org_id: OrganizationId,
    data: Json<OrgKeyData>,
    headers: ManageResetPasswordHeaders,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let data: OrgKeyData = data.into_inner();

    let mut org = if let Some(organization) = Organization::find_by_uuid(&org_id, &conn).await {
        if organization.private_key.is_some() && organization.public_key.is_some() {
            err!("Organization Keys already exist")
        }
        organization
    } else {
        err!("Can't find organization details")
    };

    org.private_key = Some(data.encrypted_private_key);
    org.public_key = Some(data.public_key);

    org.save(&conn).await?;

    Ok(Json(json!({
        "object": "organizationKeys",
        "publicKey": org.public_key,
        "privateKey": org.private_key,
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InviteData {
    emails: Vec<String>,
    groups: Option<Vec<GroupId>>,
    r#type: NumberOrString,
    #[serde(default)]
    collections: Vec<CollectionData>,
    #[serde(default)]
    permissions: HashMap<String, Value>,
}

/// Whether a Custom member with Manage users may manage the members of `target_type`: only Users and Custom members.
fn custom_member_manages(target_type: i32) -> bool {
    target_type == MembershipType::User || target_type == MembershipType::Custom
}

/// Whether a member of `caller_type` may manage the members of `target_type`, as in Bitwarden: Owners every role,
/// Admins every role but Owner, and Custom members with Manage users only Users and Custom members.
fn check_role_manageable(caller_type: MembershipType, target_type: i32) -> EmptyResult {
    match caller_type {
        MembershipType::Owner => Ok(()),
        MembershipType::Admin if target_type != MembershipType::Owner => Ok(()),
        MembershipType::Custom if custom_member_manages(target_type) => Ok(()),
        _ if target_type == MembershipType::Owner => err!("Only Owners can manage Owners"),
        _ => err!("You can only manage Users and Custom members"),
    }
}

/// Check member invite/edit
///  Ensure that the caller only grant permissions they have themselves.
///  Ensure collections and groups are part of the correct organization.
async fn check_member_grants(
    headers: &ManageUsersHeaders,
    membership: Option<&Membership>,
    raw_type: String,
    permissions: HashMap<String, Value>,
    collections: Vec<CollectionData>,
    groups: Vec<&GroupId>,
    conn: &DbConn,
) -> ApiResult<(MembershipType, bool, Option<HashSet<CustomPermission>>, Vec<CollectionData>)> {
    let is_invite = membership.is_none();
    let caller = &headers.membership;
    let org_id = &headers.org_id;

    let Some(requested_type) = MembershipType::from_str(&raw_type) else {
        err!("Invalid type")
    };

    let custom_permissions = if requested_type == MembershipType::Custom && custom_roles_enabled() {
        Some(CustomPermission::requested(&permissions)?)
    } else {
        None
    };

    let new_type = MembershipType::requested(requested_type, membership, custom_permissions.as_ref());

    check_role_manageable(headers.membership_type, new_type as i32)?;

    if headers.membership_type == MembershipType::Custom
        && custom_permissions
            .as_ref()
            .is_some_and(|permissions| permissions.iter().any(|p| !caller.has_custom_permission(*p)))
    {
        err!("Custom users can only grant the same custom permissions that they have")
    }

    // HACK: This converts the Custom role which has the `Manage all collections` box checked into an access_all flag
    // Since the parent checkbox is not sent to the server we need to check and verify the child checkboxes
    // If the box is not checked, the user will still be a manager, but not with the access_all permission
    let access_all = new_type >= MembershipType::Admin
        || (new_type == MembershipType::Manager
            && raw_type.eq("4")
            && permissions.get("editAnyCollection") == Some(&json!(true))
            && permissions.get("deleteAnyCollection") == Some(&json!(true))
            && permissions.get("createNewCollections") == Some(&json!(true)));

    let posted_collections = if collections.is_empty() {
        Vec::new()
    } else {
        let org_collections: HashMap<CollectionId, Collection> = Collection::find_by_organization(org_id, conn)
            .await
            .into_iter()
            .filter(|c| !is_invite || !Collection::is_default_user_collection(c))
            .map(|c| (c.uuid.clone(), c))
            .collect();

        let mut out: Vec<CollectionData> = Vec::with_capacity(collections.len());
        for col in collections {
            if let Some(c) = org_collections.get(&col.id) {
                // Like upstream, My Items collection handling:
                // On invite, can't be assigned, already filtered to fails like a collection of another organization
                // On edit: the posted access leaves it out, before it is authorized: they are no member's to give. The member keeps their own one.
                if is_invite || !Collection::is_default_user_collection(c) {
                    out.push(col);
                }
            } else {
                err_code!(
                    "Resource not found.",
                    format!("Collection {} does not belong to organization {}!", col.id.escape_debug(), org_id),
                    Status::NotFound.code
                );
            }
        }
        out
    };

    if !groups.is_empty() {
        let org_groups: HashSet<GroupId> =
            Group::find_by_organization(org_id, conn).await.into_iter().map(|g| g.uuid).collect();

        for group_id in groups {
            if !org_groups.contains(group_id) {
                err_code!(
                    "Resource not found.",
                    format!("Group {} does not belong to organization {}!", group_id.escape_debug(), org_id),
                    Status::NotFound.code
                )
            }
        }
    }

    check_duplicate_access(&posted_collections, "collection")?;
    // Upstream doesn't check this when inviting
    if !is_invite {
        check_manage_access(&posted_collections)?;
    }

    Ok((new_type, access_all, custom_permissions, posted_collections))
}

#[post("/organizations/<org_id>/users/invite", data = "<data>")]
async fn send_invite(
    org_id: OrganizationId,
    data: Json<InviteData>,
    headers: ManageUsersHeaders,
    conn: DbConn,
) -> EmptyResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let data: InviteData = data.into_inner();
    let groups: HashSet<GroupId> = data.groups.unwrap_or_default().into_iter().collect();

    let (new_type, access_all, custom_permissions, posted_collections) = check_member_grants(
        &headers,
        None,
        data.r#type.into_string(),
        data.permissions,
        data.collections,
        groups.iter().collect(),
        &conn,
    )
    .await?;

    let mut user_created: bool;
    for email in &data.emails {
        let mut member_status = MembershipStatus::Invited as i32;
        let user = match User::find_by_mail(email, &conn).await {
            None => {
                if !CONFIG.invitations_allowed() {
                    err!(format!("User does not exist: {}", email.escape_debug()))
                }

                if !CONFIG.is_email_domain_allowed(email) {
                    err!("Email domain not eligible for invitations")
                }

                if !CONFIG.mail_enabled() {
                    Invitation::new(email).save(&conn).await?;
                }

                let mut new_user = User::new(email, None);
                new_user.save(&conn).await?;
                user_created = true;
                new_user
            }
            Some(user) => {
                if Membership::find_by_user_and_org(&user.uuid, &org_id, &conn).await.is_some() {
                    err!(format!("User already in organization: {}", email.escape_debug()))
                }

                if !CONFIG.mail_enabled() {
                    if user.password_hash.is_empty() {
                        Invitation::new(email).save(&conn).await?;
                    } else {
                        // automatically accept existing users if mail is disabled
                        member_status = MembershipStatus::Accepted as i32;
                    }
                }
                user_created = false;
                user
            }
        };

        let mut new_member = Membership::new(user.uuid.clone(), org_id.clone(), Some(headers.user.email.clone()));
        new_member.set_type(new_type);
        new_member.access_all = access_all;
        if let Some(permissions) = &custom_permissions {
            new_member.set_custom_permissions(permissions);
        }
        new_member.status = member_status;
        // The membership and the access it was invited with are saved together, before the invitation mail, like
        // upstream: a failure must not leave the member with part of their collections and groups
        conn.transaction(async || {
            Organization::lock(&org_id, &conn).await?;
            Group::update_revisions(&groups, &org_id, &conn).await?;

            new_member.save(&conn).await?;
            if !access_all {
                for col in &posted_collections {
                    CollectionUser::save(&user.uuid, &col.id, col.read_only, col.hide_passwords, col.manage, &conn)
                        .await?;
                }
            }
            for group_id in &groups {
                GroupUser::new(group_id.clone(), new_member.uuid.clone()).save(&conn).await?;
            }
            Ok(())
        })
        .await?;

        if CONFIG.mail_enabled() {
            let org_name = if let Some(org) = Organization::find_by_uuid(&org_id, &conn).await {
                org.name
            } else {
                err!("Error looking up organization")
            };

            if let Err(e) = mail::send_invite(
                &user,
                org_id.clone(),
                new_member.uuid.clone(),
                &org_name,
                Some(headers.user.email.clone()),
            )
            .await
            {
                // Upon error delete the user, invite and org member records when needed
                if user_created {
                    user.delete(&conn).await?;
                } else {
                    new_member.delete(&conn).await?;
                }

                err!(format!("Error sending invite: {e:?} "));
            }
        }

        log_event(
            EventType::OrganizationUserInvited,
            &new_member.uuid,
            &org_id,
            &headers.user.uuid,
            headers.device.atype,
            &headers.ip.ip,
            &conn,
        )
        .await;
    }

    Ok(())
}

#[post("/organizations/<org_id>/users/reinvite", data = "<data>")]
async fn bulk_reinvite_members(
    org_id: OrganizationId,
    data: Json<BulkMembershipIds>,
    headers: ManageUsersHeaders,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let data: BulkMembershipIds = data.into_inner();

    let mut bulk_response = Vec::new();
    for member_id in data.ids {
        let err_msg = match reinvite_member_impl(&org_id, &member_id, &headers.user.email, &conn).await {
            Ok(()) => String::new(),
            Err(e) => {
                warn!("Unable to reinvite member {}: {e:?}", member_id.escape_debug());
                e.message().to_owned()
            }
        };

        bulk_response.push(json!(
            {
                "object": "OrganizationBulkConfirmResponseModel",
                "id": member_id,
                "error": err_msg
            }
        ));
    }

    Ok(Json(json!({
        "data": bulk_response,
        "object": "list",
        "continuationToken": null
    })))
}

#[post("/organizations/<org_id>/users/<member_id>/reinvite")]
async fn reinvite_member(
    org_id: OrganizationId,
    member_id: MembershipId,
    headers: ManageUsersHeaders,
    conn: DbConn,
) -> EmptyResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    reinvite_member_impl(&org_id, &member_id, &headers.user.email, &conn).await
}

async fn reinvite_member_impl(
    org_id: &OrganizationId,
    member_id: &MembershipId,
    invited_by_email: &str,
    conn: &DbConn,
) -> EmptyResult {
    let Some(member) = Membership::find_by_uuid_and_org(member_id, org_id, conn).await else {
        err!("The user hasn't been invited to the organization.")
    };

    if member.status != MembershipStatus::Invited as i32 {
        err!("The user is already accepted or confirmed to the organization")
    }

    let Some(user) = User::find_by_uuid(&member.user_uuid, conn).await else {
        err!("User not found.")
    };

    if !CONFIG.invitations_allowed() && user.password_hash.is_empty() {
        err!("Invitations are not allowed.")
    }

    let org_name = if let Some(org) = Organization::find_by_uuid(org_id, conn).await {
        org.name
    } else {
        err!("Error looking up organization.")
    };

    if CONFIG.mail_enabled() {
        mail::send_invite(&user, org_id.clone(), member.uuid, &org_name, Some(invited_by_email.to_owned())).await?;
    } else if user.password_hash.is_empty() {
        let invitation = Invitation::new(&user.email);
        invitation.save(conn).await?;
    } else {
        Invitation::take(&user.email, conn).await;
        let mut member = member;
        member.status = MembershipStatus::Accepted as i32;
        member.save(conn).await?;
    }

    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AcceptData {
    token: String,
    reset_password_key: Option<String>,
}

#[post("/organizations/<org_id>/users/<member_id>/accept", data = "<data>")]
async fn accept_invite(
    org_id: OrganizationId,
    member_id: MembershipId,
    data: Json<AcceptData>,
    headers: Headers,
    conn: DbConn,
) -> EmptyResult {
    // The web-vault passes org_id and member_id in the URL, but we are just reading them from the JWT instead
    let data: AcceptData = data.into_inner();
    let claims = decode_invite(&data.token)?;

    // Don't allow other users from accepting an invitation.
    if !claims.email.eq(&headers.user.email) {
        err!("Invitation was issued to a different account", "Claim does not match user_id")
    }

    // If a claim org_id does not match the one in from the URI, something is wrong.
    if !claims.org_id.eq(&org_id) {
        err!("Error accepting the invitation", "Claim does not match the org_id")
    }

    // If a claim does not have a member_id or it does not match the one in from the URI, something is wrong.
    if !claims.member_id.eq(&member_id) {
        err!("Error accepting the invitation", "Claim does not match the member_id")
    }

    let member_id = &claims.member_id;
    Invitation::take(&claims.email, &conn).await;

    // skip invitation logic when we were invited via the /admin panel
    if **member_id != FAKE_ADMIN_UUID {
        let Some(mut membership) = Membership::find_by_uuid_and_org(member_id, &claims.org_id, &conn).await else {
            err!("Error accepting the invitation")
        };

        let reset_password_key = match OrgPolicy::org_is_reset_password_auto_enroll(&membership.org_uuid, &conn).await {
            true if data.reset_password_key.is_none() => err!("Reset password key is required, but not provided."),
            true => data.reset_password_key,
            false => None,
        };

        // In case the user was invited before the mail was saved in db.
        membership.invited_by_email = membership.invited_by_email.or(claims.invited_by_email);

        accept_org_invite(&headers.user, membership, reset_password_key, &conn).await?;
    } else if CONFIG.mail_enabled() {
        // User was invited from /admin, so they are automatically confirmed
        let org_name = CONFIG.invitation_org_name();
        mail::send_invite_confirmed(&claims.email, &org_name).await?;
    }

    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConfirmData {
    id: Option<MembershipId>,
    key: Option<String>,
    // The encrypted name of the member's My Items collection, sent by the clients whenever they confirm or restore
    // a member, and when they demote one from Owner or Admin
    default_user_collection_name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BulkConfirmData {
    keys: Option<Vec<ConfirmData>>,
    default_user_collection_name: Option<String>,
}

/// Like upstream's `[EncryptedString]` and `[EncryptedStringLength(1000)]`, the name of a My Items collection has to
/// be an encrypted string: the collection can't be renamed afterwards.
fn check_default_user_collection_name(name: Option<&str>) -> EmptyResult {
    if let Some(name) = name {
        if name.len() > 1000 {
            err!("The field DefaultUserCollectionName exceeds the maximum encrypted value length of 1000 characters.")
        }
        if !is_valid_enc_string(name) {
            err!("DefaultUserCollectionName is not a valid encrypted string.")
        }
    }
    Ok(())
}

#[post("/organizations/<org_id>/users/confirm", data = "<data>")]
async fn bulk_confirm_invite(
    org_id: OrganizationId,
    data: Json<BulkConfirmData>,
    headers: ManageUsersHeaders,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let data = data.into_inner();
    check_default_user_collection_name(data.default_user_collection_name.as_deref())?;

    let mut bulk_response = Vec::new();
    match data.keys {
        Some(keys) => {
            for invite in keys {
                let Some(member_id) = invite.id else {
                    err!("Member id is required")
                };
                let user_key = invite.key.unwrap_or_default();
                let collection_name = data.default_user_collection_name.as_deref();
                let err_msg =
                    match confirm_invite_impl(&org_id, &member_id, &user_key, collection_name, &headers, &conn, &nt)
                        .await
                    {
                        Ok(()) => String::new(),
                        Err(e) => {
                            warn!("Unable to confirm member {}: {e:?}", member_id.escape_debug());
                            e.message().to_owned()
                        }
                    };

                bulk_response.push(json!(
                    {
                        "object": "OrganizationBulkConfirmResponseModel",
                        "id": member_id,
                        "error": err_msg
                    }
                ));
            }
        }
        None => error!("No keys to confirm"),
    }

    Ok(Json(json!({
        "data": bulk_response,
        "object": "list",
        "continuationToken": null
    })))
}

#[post("/organizations/<org_id>/users/<member_id>/confirm", data = "<data>")]
async fn confirm_invite(
    org_id: OrganizationId,
    member_id: MembershipId,
    data: Json<ConfirmData>,
    headers: ManageUsersHeaders,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    let data = data.into_inner();
    check_default_user_collection_name(data.default_user_collection_name.as_deref())?;
    let user_key = data.key.unwrap_or_default();
    confirm_invite_impl(
        &org_id,
        &member_id,
        &user_key,
        data.default_user_collection_name.as_deref(),
        &headers,
        &conn,
        &nt,
    )
    .await
}

async fn confirm_invite_impl(
    org_id: &OrganizationId,
    member_id: &MembershipId,
    key: &str,
    default_collection_name: Option<&str>,
    headers: &ManageUsersHeaders,
    conn: &DbConn,
    nt: &Notify<'_>,
) -> EmptyResult {
    if org_id != &headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    if key.is_empty() || member_id.is_empty() {
        err!("Key or UserId is not set, unable to process request");
    }

    let Some(mut member_to_confirm) = Membership::find_by_uuid_and_org(member_id, org_id, conn).await else {
        err!("The specified user isn't a member of the organization")
    };

    // As in Bitwarden, confirming is open to everyone managing the members, whatever the role of the member

    if member_to_confirm.status != MembershipStatus::Accepted as i32 {
        err!("User in invalid state")
    }

    member_to_confirm.status = MembershipStatus::Confirmed as i32;
    member_to_confirm.akey = key.to_owned();

    OrgPolicy::check_user_allowed(&member_to_confirm, "confirm", conn).await?;

    log_event(
        EventType::OrganizationUserConfirmed,
        &member_to_confirm.uuid,
        org_id,
        &headers.user.uuid,
        headers.device.atype,
        &headers.ip.ip,
        conn,
    )
    .await;

    if CONFIG.mail_enabled() {
        let org_name = if let Some(org) = Organization::find_by_uuid(org_id, conn).await {
            org.name
        } else {
            err!("Error looking up organization.")
        };
        let address = if let Some(user) = User::find_by_uuid(&member_to_confirm.user_uuid, conn).await {
            user.email
        } else {
            err!("Error looking up user.")
        };
        mail::send_invite_confirmed(&address, &org_name).await?;
    }

    let mut result = member_to_confirm.save(conn).await;
    // Only once the membership is stored as confirmed, like upstream: a concurrent policy update then either
    // finds this member confirmed or this check finds the policy enabled, so the member always gets one.
    if result.is_ok() {
        result = Collection::create_default_user_collection(&member_to_confirm, default_collection_name, conn).await;
    }

    if let Some(user) = User::find_by_uuid(&member_to_confirm.user_uuid, conn).await {
        nt.send_user_update(UpdateType::SyncOrgKeys, &user, headers.device.push_uuid.as_ref(), conn).await;
    }

    result
}

#[get("/organizations/<org_id>/users/mini-details", rank = 1)]
async fn get_org_user_mini_details(org_id: OrganizationId, headers: ManagerHeadersLoose, conn: DbConn) -> JsonResult {
    if org_id != headers.membership.org_uuid {
        err!("Organization not found", "Organization id's do not match");
    }
    // A Custom member may also need basic member details for event logs or reports.
    if headers.membership.has_type(MembershipType::Custom)
        && !headers.membership.has_custom_permission(CustomPermission::AccessEventLogs)
        && !headers.membership.has_custom_permission(CustomPermission::AccessReports)
        && !may_assign_collection_access(&headers.membership, &conn).await
    {
        err_code!("Resource not found.", "User does not have access", Status::NotFound.code);
    }
    let mut members_json = Vec::new();
    for m in Membership::find_by_org(&org_id, &conn).await {
        members_json.push(m.to_json_mini_details(&conn).await);
    }

    Ok(Json(json!({
        "data": members_json,
        "object": "list",
        "continuationToken": null,
    })))
}

#[get("/organizations/<org_id>/users/<member_id>?<data..>", rank = 2)]
async fn get_user(
    org_id: OrganizationId,
    member_id: MembershipId,
    data: GetOrgUserData,
    headers: ManageUsersHeaders,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let Some(user) = Membership::find_by_uuid_and_org(&member_id, &org_id, &conn).await else {
        err!("The specified user isn't a member of the organization")
    };

    // In this case, when groups are requested we also need to include collections.
    // Else these will not be shown in the interface, and could lead to missing collections when saved.
    let include_groups = data.include_groups.unwrap_or(false);
    Ok(Json(
        user.to_json_details_for_admin(data.include_collections.unwrap_or(include_groups), include_groups, &conn).await,
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EditUserData {
    r#type: NumberOrString,
    #[serde(default)]
    collections: Vec<CollectionData>,
    // Without them the member keeps their groups, like upstream
    groups: Option<Vec<GroupId>>,
    #[serde(default)]
    permissions: HashMap<String, Value>,
    default_user_collection_name: Option<String>,
}

#[put("/organizations/<org_id>/users/<member_id>", data = "<data>", rank = 1)]
async fn edit_member(
    org_id: OrganizationId,
    member_id: MembershipId,
    data: Json<EditUserData>,
    headers: ManageUsersHeaders,
    conn: DbConn,
) -> EmptyResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let data: EditUserData = data.into_inner();
    check_default_user_collection_name(data.default_user_collection_name.as_deref())?;

    let Some(mut member_to_edit) = Membership::find_by_uuid_and_org(&member_id, &org_id, &conn).await else {
        err!("The specified user isn't member of the organization")
    };

    // The current role must be one the caller may manage
    check_role_manageable(headers.membership_type, member_to_edit.atype)?;

    let groups: Option<HashSet<GroupId>> = data.groups.map(|groups| groups.into_iter().collect());
    let (new_type, access_all, custom_permissions, posted_collections) = check_member_grants(
        &headers,
        Some(&member_to_edit),
        data.r#type.into_string(),
        data.permissions,
        data.collections,
        groups.iter().flatten().collect(),
        &conn,
    )
    .await?;

    // A Manager whose permissions are changed only becomes a Custom member if that keeps what they may do
    if new_type == MembershipType::Custom
        && let Some(permissions) = &custom_permissions
        && let Some(loss) = member_to_edit.custom_role_conversion_loss(permissions, &conn).await
    {
        err!(loss)
    }

    // Upstream creates the My Items collection of a member demoted from Owner or Admin
    let demoted = member_to_edit.atype >= MembershipType::Admin && new_type < MembershipType::Admin;
    member_to_edit.change_type(new_type, access_all, custom_permissions.as_ref(), &conn).await?;

    // In one transaction, since the access is removed and added again row by row: a failure must not leave the member
    // half updated. Like upstream, the update is only logged once it is stored.
    conn.transaction(async || {
        Organization::lock(&org_id, &conn).await?;

        // Delete all the odd collections, but keep the member's My Items
        CollectionUser::delete_all_but_my_items_by_user_and_org(&member_to_edit.user_uuid, &org_id, &conn).await?;

        // If no accessAll, add the collections received
        if !member_to_edit.access_all {
            for col in posted_collections {
                CollectionUser::save(
                    &member_to_edit.user_uuid,
                    &col.id,
                    col.read_only,
                    col.hide_passwords,
                    col.manage,
                    &conn,
                )
                .await?;
            }
        }

        if let Some(groups) = groups {
            // Upstream bumps the groups the member leaves as well
            let current_groups = GroupUser::find_by_member(&member_to_edit.uuid, &conn).await;
            let current_groups = current_groups.iter().map(|entry| &entry.groups_uuid);
            Group::update_revisions(current_groups.chain(&groups), &org_id, &conn).await?;
            GroupUser::delete_all_by_member(&member_to_edit.uuid, &conn).await?;

            for group_id in groups {
                let group_entry = GroupUser::new(group_id, member_to_edit.uuid.clone());
                group_entry.save(&conn).await?;
            }
        }

        member_to_edit.save(&conn).await
    })
    .await?;

    // Only once the demotion is stored, like upstream, see `confirm_invite_impl()`
    if demoted {
        Collection::create_default_user_collection(
            &member_to_edit,
            data.default_user_collection_name.as_deref(),
            &conn,
        )
        .await?;
    }

    log_event(
        EventType::OrganizationUserUpdated,
        &member_to_edit.uuid,
        &org_id,
        &headers.user.uuid,
        headers.device.atype,
        &headers.ip.ip,
        &conn,
    )
    .await;

    Ok(())
}

#[delete("/organizations/<org_id>/users", data = "<data>")]
async fn bulk_delete_member(
    org_id: OrganizationId,
    data: Json<BulkMembershipIds>,
    headers: ManageUsersHeaders,
    conn: DbConn,
    nt: Notify<'_>,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let data: BulkMembershipIds = data.into_inner();

    let mut bulk_response = Vec::new();
    for member_id in data.ids {
        let err_msg = match delete_member_impl(&org_id, &member_id, &headers, &conn, &nt).await {
            Ok(()) => String::new(),
            Err(e) => {
                warn!("Unable to delete member {}: {e:?}", member_id.escape_debug());
                e.message().to_owned()
            }
        };

        bulk_response.push(json!(
            {
                "object": "OrganizationBulkConfirmResponseModel",
                "id": member_id,
                "error": err_msg
            }
        ));
    }

    Ok(Json(json!({
        "data": bulk_response,
        "object": "list",
        "continuationToken": null
    })))
}

#[delete("/organizations/<org_id>/users/<member_id>")]
async fn delete_member(
    org_id: OrganizationId,
    member_id: MembershipId,
    headers: ManageUsersHeaders,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    delete_member_impl(&org_id, &member_id, &headers, &conn, &nt).await
}

async fn delete_member_impl(
    org_id: &OrganizationId,
    member_id: &MembershipId,
    headers: &ManageUsersHeaders,
    conn: &DbConn,
    nt: &Notify<'_>,
) -> EmptyResult {
    if org_id != &headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let Some(member_to_delete) = Membership::find_by_uuid_and_org(member_id, org_id, conn).await else {
        err!("User to delete isn't member of the organization")
    };

    // As in Bitwarden, leaving the organization is its own route
    if member_to_delete.user_uuid == headers.user.uuid {
        err!("You cannot remove yourself")
    }
    check_role_manageable(headers.membership_type, member_to_delete.atype)?;

    if member_to_delete.atype == MembershipType::Owner && member_to_delete.status == MembershipStatus::Confirmed as i32
    {
        // Removing owner, check that there is at least one other confirmed owner
        if Membership::count_confirmed_by_org_and_type(org_id, MembershipType::Owner, conn).await <= 1 {
            err!("Can't delete the last owner")
        }
    }

    log_event(
        EventType::OrganizationUserRemoved,
        &member_to_delete.uuid,
        org_id,
        &headers.user.uuid,
        headers.device.atype,
        &headers.ip.ip,
        conn,
    )
    .await;

    if let Some(user) = User::find_by_uuid(&member_to_delete.user_uuid, conn).await {
        nt.send_user_update(UpdateType::SyncOrgKeys, &user, headers.device.push_uuid.as_ref(), conn).await;

        if !CONFIG.mail_enabled()
            && !Membership::find_invited_by_user(&user.uuid, conn)
                .await
                .into_iter()
                .any(|m| m.uuid != member_to_delete.uuid)
        {
            Invitation::take(&user.email, conn).await;
        }
    }

    member_to_delete.delete(conn).await
}

#[post("/organizations/<org_id>/users/public-keys", data = "<data>")]
async fn bulk_public_keys(
    org_id: OrganizationId,
    data: Json<BulkMembershipIds>,
    headers: ManageUsersHeaders,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let data: BulkMembershipIds = data.into_inner();

    let mut bulk_response = Vec::new();
    // Check all received Membership UUID's and find the matching User to retrieve the public-key.
    // If the user does not exists, just ignore it, and do not return any information regarding that Membership UUID.
    // The web-vault will then ignore that user for the following steps.
    for member_id in data.ids {
        match Membership::find_by_uuid_and_org(&member_id, &org_id, &conn).await {
            Some(member) => match User::find_by_uuid(&member.user_uuid, &conn).await {
                Some(user) => bulk_response.push(json!(
                    {
                        "object": "organizationUserPublicKeyResponseModel",
                        "id": member_id,
                        "userId": user.uuid,
                        "key": user.public_key
                    }
                )),
                None => debug!("User doesn't exist"),
            },
            None => debug!("Membership doesn't exist"),
        }
    }

    Ok(Json(json!({
        "data": bulk_response,
        "object": "list",
        "continuationToken": null
    })))
}

use super::ciphers::CipherData;
use super::ciphers::{import_folders, update_cipher_from_data};
use super::folders::FolderData;

// The import endpoint only ever uses the name/id/external_id of a collection.
// Bitwarden's own server ignores `groups`/`users` here too, so do not make them
// mandatory: clients are free to leave them out.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ImportCollectionData {
    name: String,
    id: Option<CollectionId>,
    external_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ImportData {
    ciphers: Vec<CipherData>,
    collections: Vec<ImportCollectionData>,
    collection_relationships: Vec<RelationsData>,
    // The clients keep the folders of an import into My Items
    #[serde(default)]
    folders: Vec<FolderData>,
    #[serde(default)]
    folder_relationships: Vec<RelationsData>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RelationsData {
    // Cipher index
    key: usize,
    // Collection index
    value: usize,
}

fn validate_org_import_relationships(data: &ImportData) -> ApiResult<Vec<(usize, usize)>> {
    let mut relations = Vec::with_capacity(data.collection_relationships.len());
    let mut seen = HashSet::new();
    for relation in &data.collection_relationships {
        if relation.key >= data.ciphers.len() || relation.value >= data.collections.len() {
            err!(Compact, "Invalid collection relationship")
        }
        if seen.insert((relation.key, relation.value)) {
            relations.push((relation.key, relation.value));
        }
    }
    Ok(relations)
}

async fn validate_org_import_collections(
    imported: &[ImportCollectionData],
    org_id: &OrganizationId,
    membership: &Membership,
    import_export: bool,
    conn: &DbConn,
) -> ApiResult<HashMap<CollectionId, Collection>> {
    let existing: HashMap<CollectionId, Collection> =
        Collection::find_by_organization(org_id, conn).await.into_iter().map(|c| (c.uuid.clone(), c)).collect();
    let manageable = if membership.atype < MembershipType::Admin
        && !membership.can_edit_any_collection()
        && !membership.has_type(MembershipType::Manager)
    {
        Some(
            Collection::find_explicitly_manageable_by_user(org_id, &membership.user_uuid, conn)
                .await
                .into_iter()
                .collect::<HashSet<_>>(),
        )
    } else {
        None
    };
    for col in imported {
        if let Some(collection) = col.id.as_ref().and_then(|id| existing.get(id)) {
            // Like upstream's `ImportCiphers` authorization, also for a My Items collection: Owners, Admins and
            // members who may edit any collection may import into it, others only into one they may manage or
            // write to, which for a My Items collection is only its owner
            if membership.atype < MembershipType::Admin && !membership.can_edit_any_collection() {
                let can_import = if let Some(manageable) = &manageable {
                    // My Items is absent from the shared manage assignments, but its owner manages it like upstream
                    manageable.contains(&collection.uuid)
                        || (collection.is_default_user_collection()
                            && collection.is_writable_by_user(&membership.user_uuid, conn).await)
                } else {
                    collection.is_writable_by_user(&membership.user_uuid, conn).await
                };
                if !can_import {
                    err!(Compact, "The current user isn't allowed to manage this collection")
                }
            }
        } else if membership.atype <= MembershipType::Manager
            && !membership.has_full_access()
            && !membership.has_custom_permission(CustomPermission::CreateNewCollections)
            && !import_export
        {
            err!(Compact, "The current user isn't allowed to create new collections")
        }
    }
    Ok(existing)
}

// https://github.com/bitwarden/server/blob/9ebe16587175b1c0e9208f84397bb75d0d595510/src/Api/Tools/Controllers/ImportCiphersController.cs#L62
#[post("/ciphers/import-organization?<query..>", data = "<data>")]
async fn post_org_import(
    query: OrgIdData,
    data: Json<ImportData>,
    headers: OrgMemberHeaders,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    let org_id = query.organization_id;
    if org_id != headers.membership.org_uuid {
        err!("Organization not found", "Organization id's do not match");
    }
    // OrgMemberHeaders also allows invited and accepted members, which are not allowed to import
    if headers.membership.status != MembershipStatus::Confirmed as i32 {
        err!("You need to be a Member of the Organization to call this endpoint")
    }
    let data: ImportData = data.into_inner();

    // Validate the import before continuing
    // Bitwarden does not process the import if there is one item invalid.
    // Since we check for the size of the encrypted note length, we need to do that here to pre-validate it.
    // TODO: See if we can optimize the whole cipher adding/importing and prevent duplicate code and checks.
    Cipher::validate_cipher_data(&data.ciphers)?;

    // Access import/export includes unassigned organization items. It is effective only for confirmed Custom members.
    let import_export = headers.membership.has_custom_permission(CustomPermission::AccessImportExport);
    let relations = validate_org_import_relationships(&data)?;
    let ImportData {
        ciphers: imported_ciphers,
        collections: imported_collections,
        folders: imported_folders,
        folder_relationships,
        ..
    } = data;
    let grant_new_collection_manage = headers.membership.has_type(MembershipType::Custom);
    let importer_uuid = headers.membership.user_uuid.clone();
    let OrgMemberHeaders {
        host,
        device,
        user,
        membership,
        ip,
    } = headers;
    let headers = Headers {
        host,
        device,
        user,
        ip,
    };

    // Keep authorization and every write on the same connection. A failure at any later cipher or
    // relationship must also roll back newly created collections and their Manage assignments.
    conn.transaction(async || {
        let existing =
            validate_org_import_collections(&imported_collections, &org_id, &membership, import_export, &conn).await?;
        let mut collections: Vec<CollectionId> = Vec::with_capacity(imported_collections.len());
        for col in imported_collections {
            let collection_uuid = if let Some(collection) = col.id.as_ref().and_then(|id| existing.get(id)) {
                collection.uuid.clone()
            } else {
                let new_collection = Collection::new(org_id.clone(), col.name, col.external_id);
                new_collection.save(&conn).await?;
                if grant_new_collection_manage {
                    CollectionUser::save(&importer_uuid, &new_collection.uuid, false, false, true, &conn).await?;
                }
                new_collection.uuid
            };
            collections.push(collection_uuid);
        }

        // The clients keep the folders of an import into My Items
        let folder_relations = folder_relationships.into_iter().map(|r| (r.key, r.value));
        let cipher_folders = import_folders(imported_folders, folder_relations, &headers.user.uuid, &conn).await?;

        let mut assigned = vec![Vec::<CollectionId>::new(); imported_ciphers.len()];
        for (cipher_index, collection_index) in relations {
            assigned[cipher_index].push(collections[collection_index].clone());
        }
        for (index, (mut cipher_data, collection_ids)) in imported_ciphers.into_iter().zip(assigned).enumerate() {
            // Only the folder relationships of the import set a folder, never the client-provided folderId
            cipher_data.folder_id = cipher_folders.get(&index).cloned();
            // The authenticated membership, rather than the imported file, selects the organization.
            cipher_data.organization_id = Some(org_id.clone());
            let mut cipher = Cipher::new(cipher_data.r#type);
            update_cipher_from_data(
                &mut cipher,
                cipher_data,
                &headers,
                Some(collection_ids.clone()),
                &conn,
                &nt,
                UpdateType::None,
                false,
                import_export,
            )
            .await?;
            for collection_id in collection_ids {
                CollectionCipher::save(&cipher.uuid, &collection_id, &conn).await?;
            }
        }

        let mut user = headers.user;
        user.update_revision(&conn).await
    })
    .await
}

#[cfg(all(test, feature = "sqlite"))]
mod org_import_tests {
    use super::*;
    use crate::{
        api::notifications::{WS_USERS, WebSocketUsers},
        db::{models::test_flag, test_db},
    };
    use diesel::connection::SimpleConnection;
    use std::sync::Arc;

    #[test]
    fn imports_preserve_authorization_atomicity_and_creator_access() {
        test_db::run(async |db| {
            let conn = db.conn();
            for (case, role, permission) in [
                ("owner", MembershipType::Owner, CustomPermission::CreateNewCollections),
                ("admin", MembershipType::Admin, CustomPermission::CreateNewCollections),
                ("cipher", MembershipType::Custom, CustomPermission::CreateNewCollections),
                ("custom", MembershipType::Custom, CustomPermission::CreateNewCollections),
                ("legacy", MembershipType::Manager, CustomPermission::CreateNewCollections),
                ("authorization", MembershipType::Custom, CustomPermission::CreateNewCollections),
                ("rollback", MembershipType::Custom, CustomPermission::CreateNewCollections),
                ("index", MembershipType::Custom, CustomPermission::CreateNewCollections),
                ("disabled", MembershipType::Custom, CustomPermission::CreateNewCollections),
                ("export", MembershipType::Owner, CustomPermission::CreateNewCollections),
                ("export", MembershipType::Custom, CustomPermission::AccessImportExport),
            ] {
                test_flag::CUSTOM_ROLES_ENABLED.set(Some(case != "disabled"));
                let org = test_db::organization(&conn).await;
                let permissions = if role == MembershipType::Custom {
                    vec![permission]
                } else {
                    vec![]
                };
                let (user, mut membership) = test_db::member(&conn, &org.uuid, role, &permissions).await;
                membership.access_all = role == MembershipType::Manager;
                membership.save(&conn).await.unwrap();
                let mut payload = json!({"ciphers":[{"name":"Cipher","type":2,"encryptedFor":user.uuid,"secureNote":{"type":0}}],
                    "collections":[{"name":"New"}],"collectionRelationships":[{"key":0,"value":0}]});
                match case {
                    "authorization" => {
                        let existing=test_db::collection(&conn,&org.uuid).await;
                        payload["collections"].as_array_mut().unwrap().push(json!({"name":"Existing","id":existing.uuid}));
                    }
                    "cipher" => {
                        payload["ciphers"].as_array_mut().unwrap().push(json!({"name":"Invalid","type":99,"encryptedFor":user.uuid,"secureNote":{"type":0}}));
                        payload["collectionRelationships"].as_array_mut().unwrap().push(json!({"key":1,"value":0}));
                    }
                    "rollback" => conn.run(|c| c.batch_execute("CREATE TRIGGER reject_link BEFORE INSERT ON ciphers_collections BEGIN SELECT RAISE(ABORT,'test failure'); END")).await.unwrap(),
                    "index" => payload["collectionRelationships"][0]["value"]=json!(1),
                    "export" => payload["collectionRelationships"]=json!([]),
                    _ => {}
                }
                let user_id = user.uuid.clone();
                let headers = OrgMemberHeaders {
                    host: "http://localhost".into(),
                    device: Device::new("test".to_owned().into(), user_id.clone(), "test".into(), 1),
                    user,
                    membership,
                    ip: crate::auth::ClientIp {
                        ip: "127.0.0.1".parse().unwrap(),
                    },
                };
                let rocket = rocket::build().manage(Arc::clone(&WS_USERS));
                let notify = rocket.state::<Arc<WebSocketUsers>>().unwrap();
                let result = post_org_import(
                    OrgIdData {
                        organization_id: org.uuid.clone(),
                    },
                    Json(serde_json::from_value(payload).unwrap()),
                    headers,
                    db.conn(),
                    notify.into(),
                )
                .await;
                conn.run(|c| c.batch_execute("DROP TRIGGER IF EXISTS reject_link")).await.unwrap();
                let success = matches!(case, "owner" | "admin" | "custom" | "legacy" | "export");
                assert_eq!(result.is_ok(), success, "{case}");
                assert_eq!(
                    Collection::find_by_organization(&org.uuid, &conn).await.len(),
                    usize::from(success || case == "authorization")
                );
                assert_eq!(Cipher::find_by_org(&org.uuid, &conn).await.len(), usize::from(success));
                assert_eq!(
                    CollectionUser::find_by_user(&user_id, &conn).await.len(),
                    usize::from(success && role == MembershipType::Custom)
                );
                assert_eq!(
                    Cipher::get_collections_with_cipher_by_organization(&org.uuid, &conn).await.len(),
                    usize::from(success && case != "export")
                );
            }
        });
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BulkCollectionsData {
    organization_id: OrganizationId,
    cipher_ids: HashSet<CipherId>,
    collection_ids: HashSet<CollectionId>,
    remove_collections: bool,
}

// This endpoint is only reachable via the organization view, therefore this endpoint is located here
// Also Bitwarden does not send out Notifications for these changes, it only does this for individual cipher collection updates
#[post("/ciphers/bulk-collections", data = "<data>")]
async fn post_bulk_collections(data: Json<BulkCollectionsData>, headers: Headers, conn: DbConn) -> EmptyResult {
    let data: BulkCollectionsData = data.into_inner();

    let Some(member) =
        Membership::find_confirmed_by_user_and_org(&headers.user.uuid, &data.organization_id, &conn).await
    else {
        err!("You need to be a Member of the Organization to call this endpoint")
    };
    // A member who may edit any collection may use every collection of the organization
    let can_edit_any_collection = member.can_edit_any_collection();

    // Get all the collection available to the user in one query
    // Also filter based upon the provided collections
    let collections = if can_edit_any_collection {
        Collection::find_by_organization(&data.organization_id, &conn).await
    } else {
        Collection::find_by_organization_and_user_uuid(&data.organization_id, &headers.user.uuid, &conn).await
    };
    let user_collections: HashMap<CollectionId, Collection> = collections
        .into_iter()
        // Like upstream, never another member's My Items collection, not even for those who may edit any collection
        .filter(|c| c.default_user_uuid.as_ref().is_none_or(|owner| owner == &headers.user.uuid))
        .filter_map(|c| data.collection_ids.contains(&c.uuid).then(|| (c.uuid.clone(), c)))
        .collect();

    // Like upstream's CanEditItemsInCollections, the highest ranked assignment to a collection must write to it, unless
    // the member writes to every one: who may edit any collection, or as before has access to all through a group
    let writes_all = can_edit_any_collection
        || (CONFIG.org_groups_enabled()
            && GroupUser::has_full_access_by_member(&data.organization_id, &member.uuid, &conn).await);
    // Verify if all the collections requested exists and are writable for the user, else abort
    for collection_uuid in &data.collection_ids {
        match user_collections.get(collection_uuid) {
            Some(collection)
                if writes_all
                    || collection
                        .assigned_access(&headers.user.uuid, &conn)
                        .await
                        .is_some_and(|(read_only, _hide_passwords, _manage)| !read_only) => {}
            _ => err_code!("Resource not found", "User does not have access to a collection", 404),
        }
    }

    let mut ciphers = Vec::with_capacity(data.cipher_ids.len());
    for cipher_id in &data.cipher_ids {
        // Like upstream's ValidateBulkCollectionAssignmentAsync and CanModifyCipherCollectionsAsync, every cipher must
        // be one of the organization whose highest ranked assignment edits and shows passwords, else nothing changes
        let Some(cipher) = Cipher::find_by_uuid_and_org(cipher_id, &data.organization_id, &conn).await else {
            err_code!("Resource not found", "Cipher not found in the organization", 404)
        };
        if !cipher
            .get_access_restrictions(&headers.user.uuid, CipherAccessScope::OrganizationAdmin, None, &conn)
            .await
            .is_some_and(|(read_only, hide_passwords, _manage)| !read_only && !hide_passwords)
        {
            err_code!("Resource not found", "User may not change the collections of a cipher", 404)
        }
        // Upstream rejects sharing an item held only in somebody else's My Items,
        // even when all destination collections are ordinary shared collections.
        if !data.remove_collections
            && CollectionCipher::find_my_items_owners_if_only(&cipher.uuid, &conn)
                .await
                .is_some_and(|owners| owners.iter().any(|owner| owner != &headers.user.uuid))
        {
            err_code!("Resource not found", "Cannot share another member's My Items", 404)
        }
        ciphers.push(cipher);
    }

    // Only the user's own My Items collection can be among them, check all ciphers before changing any
    let my_items =
        user_collections.values().find(|c| c.is_default_user_collection()).filter(|_| !data.remove_collections);
    if let Some(my_items) = my_items {
        for cipher in &ciphers {
            my_items.check_cipher_assignment(
                &HashSet::from_iter(cipher.get_accessible_collections(headers.user.uuid.clone(), &conn).await),
                &CollectionCipher::find_my_items_of_cipher(&cipher.uuid, &conn).await,
            )?;
        }
    }

    // Like upstream changes them for all the ciphers together, in one transaction: a failure must not leave them
    // half changed
    conn.transaction(async || {
        for cipher in &ciphers {
            // When selecting a specific collection from the left filter list, and use the bulk option, you can remove an item from that collection
            // In these cases the client will call this endpoint twice, once for adding the new collections and a second for deleting.
            if data.remove_collections {
                for collection in &data.collection_ids {
                    CollectionCipher::delete(&cipher.uuid, collection, &conn).await?;
                }
            } else {
                // Moved into My Items, an unassigned cipher is taken away from the members with organization-wide access,
                // so they sync as well
                if my_items.is_some() {
                    cipher.update_users_revision(&conn).await;
                }
                for collection in &data.collection_ids {
                    CollectionCipher::save(&cipher.uuid, collection, &conn).await?;
                }
            }
        }
        Ok(())
    })
    .await
}

/// Bitwarden renamed collections to shared folders in its API (bitwarden/server#8753)
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BulkSharedFoldersData {
    organization_id: OrganizationId,
    cipher_ids: HashSet<CipherId>,
    shared_folder_ids: HashSet<CollectionId>,
    remove_shared_folders: bool,
}

// Newer clients call this route, `bulk-collections` stays for older clients
#[post("/ciphers/bulk-shared-folders", data = "<data>")]
async fn post_bulk_shared_folders(data: Json<BulkSharedFoldersData>, headers: Headers, conn: DbConn) -> EmptyResult {
    let data = data.into_inner();
    let data = BulkCollectionsData {
        organization_id: data.organization_id,
        cipher_ids: data.cipher_ids,
        collection_ids: data.shared_folder_ids,
        remove_collections: data.remove_shared_folders,
    };
    post_bulk_collections(Json(data), headers, conn).await
}

#[get("/organizations/<org_id>/policies")]
async fn list_policies(org_id: OrganizationId, headers: ManagePoliciesHeaders, conn: DbConn) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let mut policies = OrgPolicy::find_by_org(&org_id, &conn).await;
    if !policies.iter().any(|p| p.has_type(OrgPolicyType::SendControls)) {
        policies.push(OrgPolicy::synthesize_send_controls(&org_id, &policies));
    }
    let policies_json: Vec<Value> = policies.iter().map(OrgPolicy::to_json).collect();

    Ok(Json(json!({
        "data": policies_json,
        "object": "list",
        "continuationToken": null
    })))
}

#[get("/organizations/<org_id>/policies/token?<token>")]
async fn list_policies_token(org_id: OrganizationId, token: &str, conn: DbConn) -> JsonResult {
    let invite = decode_invite(token)?;

    if invite.org_id != org_id {
        err!("Token doesn't match request organization");
    }

    // exit early when we have been invited via /admin panel
    if org_id.as_ref() == FAKE_ADMIN_UUID {
        return Ok(Json(json!({})));
    }

    let Some(member) = Membership::find_by_uuid_and_org(&invite.member_id, &org_id, &conn).await else {
        err!("Organization not found", "The invited membership no longer exists")
    };
    if member.user_uuid != invite.sub || member.status != MembershipStatus::Invited as i32 {
        err!("Organization not found", "The membership is not a pending invitation of this user")
    }

    let policies = OrgPolicy::find_by_org(&org_id, &conn).await;
    let policies_json: Vec<Value> = policies.iter().filter(|p| p.enabled).map(OrgPolicy::to_json).collect();

    Ok(Json(json!({
        "data": policies_json,
        "object": "list",
        "continuationToken": null
    })))
}

// Called during the SSO enrollment return the default policy
#[get("/organizations/00000000-01DC-01DC-01DC-000000000000/policies/master-password", rank = 1)]
fn get_dummy_master_password_policy() -> JsonResult {
    let (enabled, data) = match CONFIG.sso_master_password_policy_value() {
        Some(policy) if CONFIG.sso_enabled() => (true, policy.to_string()),
        _ => (false, "null".to_owned()),
    };
    let policy = OrgPolicy::new(FAKE_SSO_IDENTIFIER.into(), OrgPolicyType::MasterPassword, enabled, data);
    Ok(Json(policy.to_json()))
}

// Called during the SSO enrollment return the org policy if it exists
#[get("/organizations/<org_id>/policies/master-password", rank = 2)]
async fn get_master_password_policy(org_id: OrganizationId, _headers: OrgMemberHeaders, conn: DbConn) -> JsonResult {
    let policy =
        OrgPolicy::find_by_org_and_type(&org_id, OrgPolicyType::MasterPassword, &conn).await.unwrap_or_else(|| {
            let (enabled, data) = match CONFIG.sso_master_password_policy_value() {
                Some(policy) if CONFIG.sso_enabled() => (true, policy.to_string()),
                _ => (false, "null".to_owned()),
            };

            OrgPolicy::new(org_id, OrgPolicyType::MasterPassword, enabled, data)
        });

    Ok(Json(policy.to_json()))
}

#[get("/organizations/<org_id>/policies/<pol_type>", rank = 3)]
async fn get_policy(org_id: OrganizationId, pol_type: i32, headers: ManagePoliciesHeaders, conn: DbConn) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }

    let Some(pol_type_enum) = OrgPolicyType::from_i32(pol_type) else {
        err!("Invalid or unsupported policy type")
    };

    let policy = match OrgPolicy::find_by_org_and_type(&org_id, pol_type_enum, &conn).await {
        Some(p) => p,
        None if pol_type_enum == OrgPolicyType::SendControls => {
            OrgPolicy::synthesize_send_controls(&org_id, &OrgPolicy::find_by_org(&org_id, &conn).await)
        }
        None => OrgPolicy::new(org_id.clone(), pol_type_enum, false, "null".to_owned()),
    };

    Ok(Json(policy.to_json()))
}

#[derive(Deserialize)]
struct PolicyData {
    enabled: bool,
    data: Option<Value>,
}

/// Fill assist's data is checked in `put_policy`.
fn validate_policy_data(pol_type: OrgPolicyType, data: Option<&Value>) -> EmptyResult {
    let Some(data) = data.filter(|data| !data.is_null()) else {
        return Ok(());
    };
    if !data.is_object() {
        err!("Invalid policy data")
    }
    let (name, parsed) = match pol_type {
        OrgPolicyType::MasterPassword => (
            "MasterPassword",
            serde_json::from_value::<MasterPasswordPolicyData>(data.clone()).map(|policy| policy.range_errors()),
        ),
        OrgPolicyType::SendOptions => {
            ("SendOptions", serde_json::from_value::<SendOptionsPolicyData>(data.clone()).map(|_| Vec::new()))
        }
        OrgPolicyType::ResetPassword => {
            ("ResetPassword", serde_json::from_value::<ResetPasswordDataModel>(data.clone()).map(|_| Vec::new()))
        }
        _ => return Ok(()),
    };
    match parsed {
        Ok(errors) if errors.is_empty() => Ok(()),
        Ok(errors) => err!(format!("Invalid data for {name} policy: {}", errors.join(", "))),
        Err(_) => err!(format!("Invalid data for {name} policy.")),
    }
}

#[derive(Deserialize)]
struct PutPolicy {
    policy: PolicyData,
    metadata: Option<PolicyMetadata>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PolicyMetadata {
    // Sent with the organization data ownership policy, see `ConfirmData`
    default_user_collection_name: Option<String>,
}

#[put("/organizations/<org_id>/policies/<pol_type>", data = "<data>")]
async fn put_policy(
    org_id: OrganizationId,
    pol_type: i32,
    data: Json<PutPolicy>,
    headers: ManagePoliciesHeaders,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let PutPolicy {
        policy: data,
        metadata,
    } = data.into_inner();

    let Some(pol_type_enum) = OrgPolicyType::from_i32(pol_type) else {
        err!("Invalid or unsupported policy type")
    };
    if pol_type_enum == OrgPolicyType::PersonalOwnership {
        check_default_user_collection_name(metadata.as_ref().and_then(|m| m.default_user_collection_name.as_deref()))?;
    }
    validate_policy_data(pol_type_enum, data.data.as_ref())?;

    let current_policy = OrgPolicy::find_by_org_and_type(&org_id, pol_type_enum, &conn).await;
    let is_currently_enabled = current_policy.as_ref().is_some_and(|policy| policy.enabled);

    // Fill Assist depends on Single Organization. Match Bitwarden's dependency checks by only checking when the
    // policy changes state.
    if pol_type_enum == OrgPolicyType::FillAssist && data.enabled && !is_currently_enabled {
        let single_org_policy_enabled =
            OrgPolicy::find_by_org_and_type(&org_id, OrgPolicyType::SingleOrg, &conn).await.is_some_and(|p| p.enabled);

        if !single_org_policy_enabled {
            err!("Turn on the Single organization policy because it is required for the Activate fill assist policy.")
        }
    }

    if pol_type_enum == OrgPolicyType::SingleOrg && !data.enabled && is_currently_enabled {
        let fill_assist_policy_enabled =
            OrgPolicy::find_by_org_and_type(&org_id, OrgPolicyType::FillAssist, &conn).await.is_some_and(|p| p.enabled);

        if fill_assist_policy_enabled {
            err!("Turn off the Activate fill assist policy because it requires the Single organization policy.")
        }
    }

    // Bitwarden only allows the Reset Password policy when Single Org policy is enabled
    // Vaultwarden encouraged to use multiple orgs instead of groups because groups were not available in the past
    // Now that groups are available we can enforce this option when wanted.
    // We put this behind a config option to prevent breaking current installation.
    if CONFIG.enforce_single_org_with_reset_pw_policy() {
        if pol_type_enum == OrgPolicyType::ResetPassword && data.enabled {
            let single_org_policy_enabled = OrgPolicy::find_by_org_and_type(&org_id, OrgPolicyType::SingleOrg, &conn)
                .await
                .is_some_and(|p| p.enabled);

            if !single_org_policy_enabled {
                err!("Single Organization policy is not enabled. It is mandatory for this policy to be enabled.")
            }
        }

        // Also prevent the Single Org Policy to be disabled if the Reset Password policy is enabled
        if pol_type_enum == OrgPolicyType::SingleOrg && !data.enabled {
            let reset_pw_policy_enabled = OrgPolicy::find_by_org_and_type(&org_id, OrgPolicyType::ResetPassword, &conn)
                .await
                .is_some_and(|p| p.enabled);

            if reset_pw_policy_enabled {
                err!("Account recovery policy is enabled. It is not allowed to disable this policy.")
            }
        }
    }

    if pol_type_enum == OrgPolicyType::FillAssist {
        let fill_assist_data = match data.data.as_ref() {
            None | Some(Value::Null) => FillAssistPolicyData {
                rules_url: None,
            },
            Some(data) => {
                let Ok(data) = serde_json::from_value::<FillAssistPolicyData>(data.clone()) else {
                    err!("Invalid data for FillAssist policy: rulesUrl has an invalid value.")
                };
                data
            }
        };

        if data.enabled {
            let Some(rules_url) = fill_assist_data.rules_url.filter(|url| !url.trim().is_empty()) else {
                err!("The RulesUrl field is required.")
            };
            let Ok(rules_url) = url::Url::parse(&rules_url) else {
                err!("The RulesUrl field is not a valid fully-qualified http, https, or ftp URL.")
            };

            if !rules_url.has_host() || !matches!(rules_url.scheme(), "http" | "https" | "ftp") {
                err!("The RulesUrl field is not a valid fully-qualified http, https, or ftp URL.")
            }

            if rules_url.scheme() != "https" {
                err!("RulesUrl must use HTTPS.")
            }
        }
    }

    // Bitwarden enforces these policies when they first become enabled, not on every update to an enabled policy.
    let newly_enabled = data.enabled && !is_currently_enabled;

    // When enabling the TwoFactorAuthentication policy, revoke all members that do not have 2FA
    if pol_type_enum == OrgPolicyType::TwoFactorAuthentication && newly_enabled {
        two_factor::enforce_2fa_policy_for_org(
            &org_id,
            &headers.user.uuid,
            headers.device.atype,
            &headers.ip.ip,
            &conn,
        )
        .await?;
    }

    // When enabling the SingleOrg policy, remove this org's members that are members of other orgs
    if pol_type_enum == OrgPolicyType::SingleOrg && newly_enabled {
        enforce_single_org_policy_for_org(&org_id, &headers.user.uuid, headers.device.atype, &headers.ip.ip, &conn)
            .await?;
    }

    let policy_data = OrgPolicy::send_policy_data(pol_type_enum, data.enabled, data.data)?;

    let mut policy = match current_policy {
        Some(p) => p,
        None => OrgPolicy::new(org_id.clone(), pol_type_enum, false, "{}".to_owned()),
    };

    // Bitwarden provisions default collections on first enable or re-enable, not on ordinary updates.
    let policy_becomes_enabled = data.enabled && !policy.enabled;
    policy.enabled = data.enabled;
    policy.data = serde_json::to_string(&policy_data)?;
    policy.save(&conn).await?;

    log_event(
        EventType::PolicyUpdated,
        policy.uuid.as_ref(),
        &org_id,
        &headers.user.uuid,
        headers.device.atype,
        &headers.ip.ip,
        &conn,
    )
    .await;

    OrgPolicy::sync_send_policies(&policy, &conn).await?;

    // Like upstream, provision on first enable or re-enable, after the policy has been saved.
    // A subsequent ordinary policy update must not create new My Items collections.
    if pol_type_enum == OrgPolicyType::PersonalOwnership && policy_becomes_enabled {
        let collection_name = metadata.as_ref().and_then(|m| m.default_user_collection_name.as_deref());
        // `create_default_user_collections()` only provisions the confirmed members the policy applies to
        let members = Membership::find_by_org(&org_id, &conn).await;
        Collection::create_default_user_collections(&members, collection_name, &conn).await?;
    }

    Ok(Json(policy.to_json()))
}

async fn enforce_single_org_policy_for_org(
    org_id: &OrganizationId,
    acting_user_id: &UserId,
    device_type: i32,
    ip: &std::net::IpAddr,
    conn: &DbConn,
) -> EmptyResult {
    for mut member in Membership::find_by_org(org_id, conn).await {
        // Enforcement at activation excludes the actor, Owners, Admins, invited and revoked members.
        // Later membership activation still checks the enabled policy independently.
        if member.atype < MembershipType::Admin
            && member.user_uuid != *acting_user_id
            && (member.has_status(MembershipStatus::Accepted) || member.has_status(MembershipStatus::Confirmed))
            && Membership::count_accepted_confirmed_or_revoked_by_user(&member.user_uuid, &member.org_uuid, conn).await
                > 0
        {
            log_event(
                EventType::OrganizationUserRevokedSingleOrganizationNonCompliance,
                &member.uuid,
                org_id,
                acting_user_id,
                device_type,
                ip,
                conn,
            )
            .await;

            member.revoke();
            member.save(conn).await?;

            if CONFIG.mail_enabled() {
                let org = Organization::find_by_uuid(&member.org_uuid, conn).await.unwrap();
                let user = User::find_by_uuid(&member.user_uuid, conn).await.unwrap();
                if let Err(e) = mail::send_single_org_removed_from_org(&user.email, &org.name).await {
                    error!("Error sending the Single Organization policy removal email: {e:#?}");
                }
            }
        }
    }
    Ok(())
}

#[get("/plans")]
fn get_plans() -> Json<Value> {
    // Respond with a minimal json just enough to allow the creation of an new organization.
    Json(json!({
        "object": "list",
        "data": [{
            "object": "plan",
            "type": 0,
            "product": 0,
            "name": "Free",
            "nameLocalizationKey": "planNameFree",
            "bitwardenProduct": 0,
            "maxUsers": 0,
            "descriptionLocalizationKey": "planDescFree"
        },{
            "object": "plan",
            "type": 0,
            "product": 1,
            "name": "Free",
            "nameLocalizationKey": "planNameFree",
            "bitwardenProduct": 1,
            "maxUsers": 0,
            "descriptionLocalizationKey": "planDescFree"
        }],
        "continuationToken": null
    }))
}

#[get("/organizations/<_org_id>/billing/vnext/warnings")]
fn get_billing_warnings(_org_id: OrganizationId, _headers: OrgMemberHeaders) -> Json<Value> {
    Json(json!({
        "freeTrial":null,
        "inactiveSubscription":null,
        "resellerRenewal":null,
        "taxId":null,
    }))
}

#[get("/organizations/<_org_id>/billing/vnext/self-host/metadata")]
fn get_self_host_billing_metadata(_org_id: OrganizationId, _headers: OrgMemberHeaders) -> Json<Value> {
    // Prevent a 404 error, which also causes Javascript errors.
    Json(json!({
        "isOnSecretsManagerStandalone": false, // Secrets Manager is not supported by Vaultwarden
        "organizationOccupiedSeats": 0 // Vaultwarden does not count seats
    }))
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct BulkRevokeMembershipIds {
    ids: Option<Vec<MembershipId>>,
}

#[put("/organizations/<org_id>/users/<member_id>/revoke")]
async fn revoke_member(
    org_id: OrganizationId,
    member_id: MembershipId,
    headers: ManageUsersHeaders,
    conn: DbConn,
) -> EmptyResult {
    revoke_member_impl(&org_id, &member_id, &headers, &conn).await
}

// Called by the clients when a member declines to transfer their personal items into their My Items collection,
// as the organization data ownership policy asks of them.
#[put("/organizations/<org_id>/users/revoke-self")]
async fn revoke_self(org_id: OrganizationId, headers: OrgMemberHeaders, conn: DbConn, nt: Notify<'_>) -> EmptyResult {
    if org_id != headers.membership.org_uuid {
        err!("Organization not found", "Organization id's do not match");
    }
    let mut member = headers.membership;

    if !OrgPolicy::is_personal_ownership_enforced_for(&member, &conn).await {
        err!(
            "User is not eligible for self-revocation. The organization data ownership policy must be enabled and the user must be a confirmed member."
        )
    }

    member.revoke();
    member.save(&conn).await?;

    log_event(
        EventType::OrganizationUserSelfRevoked,
        &member.uuid,
        &org_id,
        &headers.user.uuid,
        headers.device.atype,
        &headers.ip.ip,
        &conn,
    )
    .await;

    nt.send_user_update(UpdateType::SyncOrgKeys, &headers.user, headers.device.push_uuid.as_ref(), &conn).await;
    Ok(())
}

#[put("/organizations/<org_id>/users/revoke", data = "<data>")]
async fn bulk_revoke_members(
    org_id: OrganizationId,
    data: Json<BulkRevokeMembershipIds>,
    headers: ManageUsersHeaders,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let data = data.into_inner();

    let mut bulk_response = Vec::new();
    match data.ids {
        Some(members) => {
            for member_id in members {
                let err_msg = match revoke_member_impl(&org_id, &member_id, &headers, &conn).await {
                    Ok(()) => String::new(),
                    Err(e) => {
                        warn!("Unable to revoke member {}: {e:?}", member_id.escape_debug());
                        e.message().to_owned()
                    }
                };

                bulk_response.push(json!(
                    {
                        "object": "OrganizationUserBulkResponseModel",
                        "id": member_id,
                        "error": err_msg
                    }
                ));
            }
        }
        None => error!("No users to revoke"),
    }

    Ok(Json(json!({
        "data": bulk_response,
        "object": "list",
        "continuationToken": null
    })))
}

async fn revoke_member_impl(
    org_id: &OrganizationId,
    member_id: &MembershipId,
    headers: &ManageUsersHeaders,
    conn: &DbConn,
) -> EmptyResult {
    if org_id != &headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    match Membership::find_by_uuid_and_org(member_id, org_id, conn).await {
        Some(mut member) if member.status > MembershipStatus::Revoked as i32 => {
            if member.user_uuid == headers.user.uuid {
                err!("You cannot revoke yourself")
            }
            if member.atype == MembershipType::Owner && headers.membership_type != MembershipType::Owner {
                err!("Only owners can revoke other owners")
            }
            if headers.membership_type == MembershipType::Custom && !custom_member_manages(member.atype) {
                err!("You can only manage Users and Custom members")
            }
            if member.atype == MembershipType::Owner
                && member.has_status(MembershipStatus::Confirmed)
                && Membership::count_confirmed_by_org_and_type(org_id, MembershipType::Owner, conn).await <= 1
            {
                err!("Organization must have at least one confirmed owner")
            }

            member.revoke();
            member.save(conn).await?;

            log_event(
                EventType::OrganizationUserRevoked,
                &member.uuid,
                org_id,
                &headers.user.uuid,
                headers.device.atype,
                &headers.ip.ip,
                conn,
            )
            .await;
        }
        Some(_) => err!("User is already revoked"),
        None => err!("User not found in organization"),
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RestoreMemberData {
    default_user_collection_name: Option<String>,
}

#[put("/organizations/<org_id>/users/<member_id>/restore/vnext", data = "<data>")]
async fn restore_member_vnext(
    org_id: OrganizationId,
    member_id: MembershipId,
    data: Json<RestoreMemberData>,
    headers: ManageUsersHeaders,
    conn: DbConn,
) -> EmptyResult {
    let collection_name = data.into_inner().default_user_collection_name;
    check_default_user_collection_name(collection_name.as_deref())?;
    restore_member_impl(&org_id, &member_id, collection_name.as_deref(), &headers, &conn).await
}

#[put("/organizations/<org_id>/users/<member_id>/restore")]
async fn restore_member(
    org_id: OrganizationId,
    member_id: MembershipId,
    headers: ManageUsersHeaders,
    conn: DbConn,
) -> EmptyResult {
    restore_member_impl(&org_id, &member_id, None, &headers, &conn).await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BulkRestoreMemberData {
    ids: Vec<MembershipId>,
    default_user_collection_name: Option<String>,
}

#[put("/organizations/<org_id>/users/restore", data = "<data>")]
async fn bulk_restore_members(
    org_id: OrganizationId,
    data: Json<BulkRestoreMemberData>,
    headers: ManageUsersHeaders,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let data = data.into_inner();
    let collection_name = data.default_user_collection_name.as_deref();
    check_default_user_collection_name(collection_name)?;

    let mut bulk_response = Vec::new();
    for member_id in data.ids {
        let err_msg = match restore_member_impl(&org_id, &member_id, collection_name, &headers, &conn).await {
            Ok(()) => String::new(),
            Err(e) => {
                warn!("Unable to restore member {}: {e:?}", member_id.escape_debug());
                e.message().to_owned()
            }
        };

        bulk_response.push(json!(
            {
                "object": "OrganizationUserBulkResponseModel",
                "id": member_id,
                "error": err_msg
            }
        ));
    }

    Ok(Json(json!({
        "data": bulk_response,
        "object": "list",
        "continuationToken": null
    })))
}

async fn restore_member_impl(
    org_id: &OrganizationId,
    member_id: &MembershipId,
    default_collection_name: Option<&str>,
    headers: &ManageUsersHeaders,
    conn: &DbConn,
) -> EmptyResult {
    if org_id != &headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    match Membership::find_by_uuid_and_org(member_id, org_id, conn).await {
        Some(mut member) if member.status < MembershipStatus::Invited as i32 => {
            if member.user_uuid == headers.user.uuid {
                err!("You cannot restore yourself")
            }
            if member.atype == MembershipType::Owner && headers.membership_type != MembershipType::Owner {
                err!("Only owners can restore other owners")
            }
            if headers.membership_type == MembershipType::Custom && !custom_member_manages(member.atype) {
                err!("You can only manage Users and Custom members")
            }

            member.restore();
            // This check need to be done after restoring to work with the correct status
            OrgPolicy::check_user_allowed(&member, "restore", conn).await?;
            member.save(conn).await?;

            log_event(
                EventType::OrganizationUserRestored,
                &member.uuid,
                org_id,
                &headers.user.uuid,
                headers.device.atype,
                &headers.ip.ip,
                conn,
            )
            .await;

            // Only once the restore is stored, like upstream, see `confirm_invite_impl()`
            Collection::create_default_user_collection(&member, default_collection_name, conn).await?;
        }
        Some(_) => err!("User is already active"),
        None => err!("User not found in organization"),
    }
    Ok(())
}

/// Whether a member may give others access to collections, and so needs to see the members and groups: by seeing
/// or creating any collection, by managing the members or groups, or by the manage option on a collection.
async fn may_assign_collection_access(member: &Membership, conn: &DbConn) -> bool {
    member.can_view_all_collections()
        || member.has_custom_permission(CustomPermission::CreateNewCollections)
        || member.has_custom_permission(CustomPermission::ManageUsers)
        || member.has_custom_permission(CustomPermission::ManageGroups)
        || Collection::has_manageable_collection_by_user(&member.org_uuid, &member.user_uuid, conn).await
}

async fn get_groups_data(
    details: bool,
    org_id: OrganizationId,
    headers: ManagerHeadersLoose,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.membership.org_uuid {
        err!("Organization not found", "Organization id's do not match");
    }

    // The details view (group→collection/user mappings) needs full org access; the plain list only
    // needs manage access to a collection, so a manager of a collection (directly or via a group)
    // can load it to assign groups.
    // A group with access to all collections gives a User or Custom member access to them, but not to the Admin
    // Console.
    let has_full_access = headers.membership.has_full_access()
        || (CONFIG.org_groups_enabled()
            && headers.membership.atype >= MembershipType::Manager
            && GroupUser::has_full_access_by_member(&org_id, &headers.membership.uuid, &conn).await);
    let allowed = if details {
        has_full_access
            || headers.membership.has_custom_permission(CustomPermission::ManageUsers)
            || headers.membership.has_custom_permission(CustomPermission::ManageGroups)
    } else {
        // Reports and account recovery need the basic group list, not group details or management rights.
        has_full_access
            || headers.membership.has_custom_permission(CustomPermission::AccessReports)
            || headers.membership.has_custom_permission(CustomPermission::ManageResetPassword)
            || may_assign_collection_access(&headers.membership, &conn).await
    };
    if !allowed {
        // Bitwarden's permission requirement on the details answers Forbidden
        if details {
            err_code!(
                "You don't have permission to call this endpoint",
                "User does not have access",
                Status::Forbidden.code
            );
        }
        err_code!("Resource not found.", "User does not have access", Status::NotFound.code);
    }

    let groups: Vec<Value> = if CONFIG.org_groups_enabled() {
        let groups = Group::find_by_organization(&org_id, &conn).await;
        let mut groups_json = Vec::with_capacity(groups.len());

        if details {
            for g in groups {
                groups_json.push(g.to_json_details(&conn).await);
            }
        } else {
            for g in groups {
                groups_json.push(g.to_json());
            }
        }
        groups_json
    } else {
        // The Bitwarden clients seem to call this API regardless of whether groups are enabled,
        // so just act as if there are no groups.
        Vec::new()
    };

    Ok(Json(json!({
        "data": groups,
        "object": "list",
        "continuationToken": null,
    })))
}

#[get("/organizations/<org_id>/groups")]
async fn get_groups(org_id: OrganizationId, headers: ManagerHeadersLoose, conn: DbConn) -> JsonResult {
    get_groups_data(false, org_id, headers, conn).await
}

#[get("/organizations/<org_id>/groups/details", rank = 1)]
async fn get_groups_details(org_id: OrganizationId, headers: ManagerHeadersLoose, conn: DbConn) -> JsonResult {
    get_groups_data(true, org_id, headers, conn).await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GroupRequest {
    name: Option<String>,
    access_all: Option<bool>,
    external_id: Option<String>,
    // An update without them keeps the current ones, like upstream
    collections: Option<Vec<CollectionData>>,
    users: Option<Vec<MembershipId>>,
}

impl GroupRequest {
    pub fn to_group(&self, org_uuid: &OrganizationId) -> Group {
        Group::new(
            org_uuid.clone(),
            self.name.clone().unwrap_or_default(),
            self.access_all.unwrap_or(false),
            self.external_id.clone(),
        )
    }

    pub fn update_group(&self, mut group: Group) -> Group {
        group.name = self.name.clone().unwrap_or_default();
        if let Some(access_all) = self.access_all {
            group.access_all = access_all;
        }
        // Group Updates do not support changing the external_id
        // These input fields are in a disabled state, and can only be updated/added via ldap_import

        group
    }

    /// Upstream refuses an invalid name before it looks at anything else
    fn check_name(&self) -> EmptyResult {
        let name = self.name.as_deref().unwrap_or_default();
        if name.trim().is_empty() {
            err!("The Name field is required.")
        }
        // Counted in UTF-16 code units, like upstream
        if name.encode_utf16().count() > 100 {
            err!("The field Name must be a string with a maximum length of 100.")
        }
        Ok(())
    }

    /// Validate if all the collections and members belong to the provided organization
    pub async fn validate(&self, org_id: &OrganizationId, conn: &DbConn) -> EmptyResult {
        if let Some(collections) = &self.collections {
            let org_collections = Collection::find_by_organization(org_id, conn).await;
            let org_collection_ids: HashSet<&CollectionId> = org_collections.iter().map(|c| &c.uuid).collect();
            if let Some(e) = collections.iter().find(|c| !org_collection_ids.contains(&c.id)) {
                err_code!(
                    "Resource not found.",
                    format!("Collection {} does not belong to organization {}!", e.id.escape_debug(), org_id),
                    Status::NotFound.code
                )
            }
            if org_collections
                .iter()
                .any(|c| c.is_default_user_collection() && collections.iter().any(|g| g.id == c.uuid))
            {
                err!("You cannot modify group access for collections with the type as DefaultUserCollection.")
            }
            check_manage_access(collections)?;
            check_duplicate_access(collections, "collection")?;
        }

        if let Some(users) = &self.users {
            let org_memberships = Membership::find_by_org(org_id, conn).await;
            let org_membership_ids: HashSet<&MembershipId> = org_memberships.iter().map(|m| &m.uuid).collect();
            if let Some(e) = users.iter().find(|m| !org_membership_ids.contains(m)) {
                err_code!(
                    "Resource not found.",
                    format!("Member {} does not belong to organization {}!", e.escape_debug(), org_id),
                    Status::NotFound.code
                )
            }
        }

        Ok(())
    }
}

impl CollectionData {
    pub fn to_collection_group(&self, groups_uuid: GroupId) -> CollectionGroup {
        CollectionGroup::new(self.id.clone(), groups_uuid, self.read_only, self.hide_passwords, self.manage)
    }
}

#[post("/organizations/<org_id>/groups", data = "<data>")]
async fn post_groups(
    org_id: OrganizationId,
    headers: ManageGroupsHeaders,
    data: Json<GroupRequest>,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    if !CONFIG.org_groups_enabled() {
        err!("Group support is disabled");
    }

    let mut group_request = data.into_inner();
    // Only Owners and Admins may give a group the legacy access to all collections or a Directory Connector id
    if headers.membership_type == MembershipType::Custom {
        group_request.access_all = None;
        group_request.external_id = None;
    }
    add_update_group(group_request, None, org_id, &headers, &conn).await
}

#[put("/organizations/<org_id>/groups/<group_id>", data = "<data>")]
async fn put_group(
    org_id: OrganizationId,
    group_id: GroupId,
    data: Json<GroupRequest>,
    headers: ManageGroupsHeaders,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    if !CONFIG.org_groups_enabled() {
        err!("Group support is disabled");
    }

    let mut group_request = data.into_inner();
    if headers.membership_type == MembershipType::Custom {
        group_request.access_all = None;
    }
    add_update_group(group_request, Some(group_id), org_id, &headers, &conn).await
}

async fn add_update_group(
    group_request: GroupRequest,
    group_id: Option<GroupId>,
    org_id: OrganizationId,
    headers: &ManageGroupsHeaders,
    conn: &DbConn,
) -> JsonResult {
    group_request.check_name()?;

    // In one transaction, since the access is removed and added again row by row: a failure must not leave the group
    // half replaced. Like upstream, the changes are only logged once they are stored.
    let (group, changed_members) = conn
        .transaction(async || {
            Organization::lock(&org_id, conn).await?;

            let mut access_changed = group_request.collections.is_some() || group_request.users.is_some();
            let mut group = if let Some(group_id) = &group_id {
                let Some(group) = Group::find_by_uuid_and_org(group_id, &org_id, conn).await else {
                    err_code!(
                        "Resource not found.",
                        "Group uuid is invalid or does not belong to the organization",
                        Status::NotFound.code
                    )
                };
                let access_all = group.access_all;
                let group = group_request.update_group(group);
                access_changed |= group.access_all != access_all;
                group
            } else {
                group_request.to_group(&org_id)
            };
            group_request.validate(&org_id, conn).await?;

            group.save(conn).await?;

            if let Some(collections) = group_request.collections {
                CollectionGroup::delete_all_by_group(&group.uuid, &org_id, conn).await?;

                for col_selection in collections {
                    let collection_group = col_selection.to_collection_group(group.uuid.clone());
                    collection_group.save(conn).await?;
                }
            }

            // Like upstream, only the members that are added or removed are written, and logged below
            let mut changed_members = Vec::new();
            if let Some(users) = group_request.users {
                let requested: HashSet<MembershipId> = users.into_iter().collect();
                let current: HashSet<MembershipId> = GroupUser::find_by_group(&group.uuid, &org_id, conn)
                    .await
                    .into_iter()
                    .map(|entry| entry.users_organizations_uuid)
                    .collect();

                changed_members.extend(current.difference(&requested).cloned());
                GroupUser::delete_by_group_and_members(&group.uuid, &changed_members, conn).await?;

                for assigned_member in requested.difference(&current) {
                    let user_entry = GroupUser::new(group.uuid.clone(), assigned_member.clone());
                    user_entry.save(conn).await?;
                    changed_members.push(assigned_member.clone());
                }
            }

            // This covers the members of the group before and after
            if access_changed {
                Group::bump_org_user_revisions(&org_id, conn).await?;
            }
            Ok((group, changed_members))
        })
        .await?;

    for assigned_member in changed_members {
        log_event(
            EventType::OrganizationUserUpdatedGroups,
            &assigned_member,
            &org_id,
            &headers.user.uuid,
            headers.device.atype,
            &headers.ip.ip,
            conn,
        )
        .await;
    }

    log_event(
        if group_id.is_some() {
            EventType::GroupUpdated
        } else {
            EventType::GroupCreated
        },
        &group.uuid,
        &org_id,
        &headers.user.uuid,
        headers.device.atype,
        &headers.ip.ip,
        conn,
    )
    .await;

    Ok(Json(json!({
        "id": group.uuid,
        "organizationId": group.organizations_uuid,
        "name": group.name,
        "externalId": group.external_id,
        "object": "group"
    })))
}

#[get("/organizations/<org_id>/groups/<group_id>/details")]
async fn get_group_details(
    org_id: OrganizationId,
    group_id: GroupId,
    headers: ManageGroupsHeaders,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    if !CONFIG.org_groups_enabled() {
        err!("Group support is disabled");
    }

    let Some(group) = Group::find_by_uuid_and_org(&group_id, &org_id, &conn).await else {
        err_code!(
            "Resource not found.",
            "Group uuid is invalid or does not belong to the organization",
            Status::NotFound.code
        )
    };

    Ok(Json(group.to_json_details(&conn).await))
}

#[delete("/organizations/<org_id>/groups/<group_id>")]
async fn delete_group(
    org_id: OrganizationId,
    group_id: GroupId,
    headers: ManageGroupsHeaders,
    conn: DbConn,
) -> EmptyResult {
    delete_group_impl(&org_id, &group_id, &headers, &conn).await
}

async fn delete_group_impl(
    org_id: &OrganizationId,
    group_id: &GroupId,
    headers: &ManageGroupsHeaders,
    conn: &DbConn,
) -> EmptyResult {
    if org_id != &headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    if !CONFIG.org_groups_enabled() {
        err!("Group support is disabled");
    }

    let group = conn
        .transaction(async || {
            Organization::lock(org_id, conn).await?;
            let Some(group) = Group::find_by_uuid_and_org(group_id, org_id, conn).await else {
                err_code!(
                    "Resource not found.",
                    "Group uuid is invalid or does not belong to the organization",
                    Status::NotFound.code
                )
            };
            group.delete(org_id, conn).await?;
            Group::bump_org_user_revisions(org_id, conn).await?;
            Ok(group)
        })
        .await?;

    log_event(
        EventType::GroupDeleted,
        &group.uuid,
        org_id,
        &headers.user.uuid,
        headers.device.atype,
        &headers.ip.ip,
        conn,
    )
    .await;

    Ok(())
}

#[delete("/organizations/<org_id>/groups", data = "<data>")]
async fn bulk_delete_groups(
    org_id: OrganizationId,
    data: Json<BulkGroupIds>,
    headers: ManageGroupsHeaders,
    conn: DbConn,
) -> EmptyResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    if !CONFIG.org_groups_enabled() {
        err!("Group support is disabled");
    }

    let data: BulkGroupIds = data.into_inner();
    let Some(ids) = data.ids else {
        err!("The Ids field is required.")
    };

    let ids: Vec<GroupId> = ids.into_iter().collect::<HashSet<_>>().into_iter().collect();

    let deleted = conn
        .transaction(async || {
            Organization::lock(&org_id, &conn).await?;

            // Like upstream, unknown ids are ignored, but one of another organization refuses them all
            let groups = Group::find_by_uuids(&ids, &conn).await;
            if groups.iter().any(|group| group.organizations_uuid != org_id) {
                err_code!("Resource not found.", "A group does not belong to the organization", Status::NotFound.code)
            }

            for group in &groups {
                group.delete(&org_id, &conn).await?;
            }
            if !groups.is_empty() {
                Group::bump_org_user_revisions(&org_id, &conn).await?;
            }
            Ok(groups)
        })
        .await?;

    for group in deleted {
        log_event(
            EventType::GroupDeleted,
            &group.uuid,
            &org_id,
            &headers.user.uuid,
            headers.device.atype,
            &headers.ip.ip,
            &conn,
        )
        .await;
    }
    Ok(())
}

#[delete("/organizations/<org_id>/groups/<group_id>/user/<member_id>")]
async fn delete_group_user(
    org_id: OrganizationId,
    group_id: GroupId,
    member_id: MembershipId,
    headers: ManageGroupsHeaders,
    conn: DbConn,
) -> EmptyResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    if !CONFIG.org_groups_enabled() {
        err!("Group support is disabled");
    }

    // Like upstream, the group and the member are bumped, and the event logged, even if the member wasn't in the group
    let member = conn
        .transaction(async || {
            Organization::lock(&org_id, &conn).await?;
            let Some(member) = Membership::find_by_uuid_and_org(&member_id, &org_id, &conn).await else {
                err_code!(
                    "Resource not found.",
                    "Member uuid is invalid or does not belong to the organization",
                    Status::NotFound.code
                )
            };
            Group::update_revisions([&group_id], &org_id, &conn).await?;
            GroupUser::delete_by_group_and_members(&group_id, std::slice::from_ref(&member.uuid), &conn).await?;
            User::try_update_uuid_revision(&member.user_uuid, &conn).await?;
            Ok(member)
        })
        .await?;

    log_event(
        EventType::OrganizationUserUpdatedGroups,
        &member.uuid,
        &org_id,
        &headers.user.uuid,
        headers.device.atype,
        &headers.ip.ip,
        &conn,
    )
    .await;

    Ok(())
}

#[get("/organizations/<org_id>/groups/<group_id>", rank = 2)]
async fn get_group(
    org_id: OrganizationId,
    group_id: GroupId,
    headers: ManageGroupsHeaders,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    if !CONFIG.org_groups_enabled() {
        err!("Group support is disabled");
    }

    let Some(group) = Group::find_by_uuid_and_org(&group_id, &org_id, &conn).await else {
        err_code!(
            "Resource not found.",
            "Group uuid is invalid or does not belong to the organization",
            Status::NotFound.code
        )
    };

    Ok(Json(group.to_json()))
}

#[get("/organizations/<org_id>/groups/<group_id>/users")]
async fn get_group_members(
    org_id: OrganizationId,
    group_id: GroupId,
    headers: ManageGroupsHeaders,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    if !CONFIG.org_groups_enabled() {
        err!("Group support is disabled");
    }

    if Group::find_by_uuid_and_org(&group_id, &org_id, &conn).await.is_none() {
        err_code!(
            "Resource not found.",
            "Group uuid is invalid or does not belong to the organization",
            Status::NotFound.code
        )
    }

    let group_members: Vec<MembershipId> = GroupUser::find_by_group(&group_id, &org_id, &conn)
        .await
        .into_iter()
        .map(|entry| entry.users_organizations_uuid)
        .collect();

    Ok(Json(json!(group_members)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OrganizationUserResetPasswordEnrollmentRequest {
    reset_password_key: Option<String>,
    master_password_hash: Option<String>,
    otp: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OrganizationUserRecoverAccountRequest {
    // Legacy payload
    new_master_password_hash: Option<String>,
    key: Option<String>,

    // Current payload
    authentication_data: Option<AuthenticationData>,
    unlock_data: Option<UnlockData>,

    #[serde(default)]
    reset_master_password: bool,
    #[serde(default)]
    reset_two_factor: bool,
}

// Upstream reports this is the renamed endpoint instead of `/keys`
// But the clients do not seem to use this at all
// Just add it here in case they will
#[get("/organizations/<org_id>/public-key")]
async fn get_organization_public_key(org_id: OrganizationId, headers: Headers, conn: DbConn) -> JsonResult {
    // SSO users without an org get the fake one, whose key the v2 JIT password flow fetches anyway
    if org_id.eq_ignore_ascii_case(FAKE_SSO_IDENTIFIER) && headers.user.private_key.is_none() {
        return Ok(Json(json!({
            "object": "organizationPublicKey",
            "publicKey": fake_sso_org_public_key().await?,
        })));
    }

    // Only for members, as `OrgMemberHeaders` checks it, but here, so that the fake org above neither logs a
    // membership error nor authenticates the request twice: a known role, and not revoked (invited members are,
    // while joining)
    let is_member = Membership::find_by_user_and_org(&headers.user.uuid, &org_id, &conn).await.is_some_and(|member| {
        MembershipType::from_i32(member.atype).is_some()
            && MembershipStatus::from_i32(member.status).is_some_and(|status| status != MembershipStatus::Revoked)
    });
    if !is_member {
        err_code!("You need to be a Member of the Organization to call this endpoint", Status::Unauthorized.code)
    }
    let Some(org) = Organization::find_by_uuid(&org_id, &conn).await else {
        err!("Organization not found")
    };

    Ok(Json(json!({
        "object": "organizationPublicKey",
        "publicKey": org.public_key,
    })))
}

/// The SDK only uses this key to wrap an account recovery key that it never sends for the fake org,
/// so it is made once and its private half dropped.
async fn fake_sso_org_public_key() -> ApiResult<String> {
    static PUBLIC_KEY: std::sync::LazyLock<Option<String>> = std::sync::LazyLock::new(|| {
        let rsa_key = rsa_private_key().ok()?;
        Some(data_encoding::BASE64.encode(rsa_spki_der(&rsa_key).ok()?.as_bytes()))
    });

    let Ok(Some(public_key)) = tokio::task::spawn_blocking(|| PUBLIC_KEY.clone()).await else {
        err!("Failed to generate the organization key")
    };
    Ok(public_key)
}

// Obsolete - Renamed to public-key (2023.8), left for backwards compatibility with older clients
// https://github.com/bitwarden/server/blob/9ebe16587175b1c0e9208f84397bb75d0d595510/src/Api/AdminConsole/Controllers/OrganizationsController.cs#L487-L492
#[get("/organizations/<org_id>/keys")]
async fn get_organization_keys(org_id: OrganizationId, headers: Headers, conn: DbConn) -> JsonResult {
    get_organization_public_key(org_id, headers, conn).await
}

// Will allow to reset 2FA too
// https://github.com/bitwarden/clients/blob/web-v2026.4.2/libs/admin-console/src/common/organization-user/models/requests/organization-user-reset-password.request.ts
#[put("/organizations/<org_id>/users/<member_id>/recover-account", data = "<data>")]
async fn put_recover_account(
    org_id: OrganizationId,
    member_id: MembershipId,
    headers: ManageResetPasswordHeaders,
    data: Json<OrganizationUserRecoverAccountRequest>,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    recover_account(org_id, member_id, headers, data.into_inner(), conn, nt).await
}

async fn recover_account(
    org_id: OrganizationId,
    member_id: MembershipId,
    headers: ManageResetPasswordHeaders,
    req: OrganizationUserRecoverAccountRequest,
    conn: DbConn,
    nt: Notify<'_>,
) -> EmptyResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    if !req.reset_master_password && !req.reset_two_factor {
        err!("At least one recovery action must be requested.")
    }
    let Some(org) = Organization::find_by_uuid(&org_id, &conn).await else {
        err!("Required organization not found")
    };

    let Some(member) = Membership::find_by_uuid_and_org(&member_id, &org.uuid, &conn).await else {
        err!("User to reset isn't member of required organization")
    };

    let Some(mut user) = User::find_by_uuid(&member.user_uuid, &conn).await else {
        err!("User not found")
    };

    check_reset_password_applicable_and_permissions(&org_id, &member_id, &headers.membership, &conn).await?;

    if member.reset_password_key.is_none() {
        err!("Password reset not or not correctly enrolled");
    }
    if member.status != (MembershipStatus::Confirmed as i32) {
        err!("Organization user must be confirmed for password reset functionality");
    }

    let fallback_2fa_email = req.reset_two_factor
        && CONFIG.mail_enabled()
        && CONFIG.email_2fa_auto_fallback()
        && user.verified()
        && TwoFactor::find_by_user_and_type(&user.uuid, TwoFactorType::Email, &conn).await.is_none();

    // Check the new password before the email below, so that a rejected request doesn't tell the user
    // their password was reset
    let new_password = if req.reset_master_password {
        let (new_master_password_hash, new_key) = if let (Some(authentication_data), Some(unlock_data)) =
            (req.authentication_data, req.unlock_data)
        {
            authentication_data.check(&user, &unlock_data)?;

            if !authentication_data.kdf.matches_user(&user) {
                err!("KDF settings do not match the user account")
            }

            (authentication_data.master_password_authentication_hash, unlock_data.master_key_wrapped_user_key)
        } else if let (Some(new_master_password_hash), Some(new_key)) = (req.new_master_password_hash, req.key) {
            (new_master_password_hash, new_key)
        } else {
            err_code!("Unprocessable request", "Missing fields to reset password", Status::UnprocessableEntity.code);
        };
        Some((new_master_password_hash, new_key))
    } else {
        None
    };

    // Sending email first ensure working email configuration and the resulting user notification.
    // Also this might add some protection against security flaws and misuse
    if let Err(e) = mail::send_admin_account_recovery(
        &user.email,
        user.display_name(),
        &org.name,
        req.reset_master_password,
        req.reset_two_factor,
        fallback_2fa_email,
    )
    .await
    {
        err!(format!("Error sending user reset password email: {e:#?}"));
    }

    if let Some((new_master_password_hash, new_key)) = new_password {
        user.set_password(&new_master_password_hash, Some(new_key), true, None, &conn).await?;
    }

    if req.reset_two_factor {
        TwoFactor::delete_all_by_user(&user.uuid, &conn).await?;
        Device::clear_twofactor_remember_by_user(&user.uuid, &conn).await?;
        if !fallback_2fa_email || two_factor::email::find_and_activate_email_2fa(&user.uuid, &conn).await.is_err() {
            two_factor::enforce_2fa_policy(
                &user,
                &headers.user.uuid,
                headers.device.atype,
                &headers.ip.ip,
                true,
                &conn,
            )
            .await?;
        }
    }

    user.save(&conn).await?;

    nt.send_logout(&user, None, &conn).await;

    for (reset, event_type) in [
        (req.reset_master_password, EventType::OrganizationUserAdminResetPassword),
        (req.reset_two_factor, EventType::OrganizationUserAdminResetTwoFactor),
    ] {
        if reset {
            log_event(event_type, &member_id, &org_id, &headers.user.uuid, headers.device.atype, &headers.ip.ip, &conn)
                .await;
        }
    }

    Ok(())
}

#[derive(FromForm)]
struct PendingV2UpgradesQuery {
    #[field(name = "continuationToken")]
    continuation_token: Option<MembershipId>,
}

/// The memberships whose account recovery key an Owner or Admin still has to re-wrap with the member's V2 user key,
/// one page at a time: the client posts each page to `v2-upgrades` and reads the next one with the continuation
/// token, until it is null. An Admin gets every member but the Owners, whose key material only an Owner can read.
///
/// Ref: <https://github.com/bitwarden/server/blob/341acc9d3d8988cec8fe05debfa6d557cf5ab749/src/Api/KeyManagement/Controllers/OrganizationUsersKeysController.cs#L46-L83>
#[get("/organizations/<org_id>/users/keys/pending-v2-upgrades?<query..>")]
async fn get_pending_v2_upgrades(
    org_id: OrganizationId,
    query: PendingV2UpgradesQuery,
    headers: AdminHeaders,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let include_owners = headers.membership_type == MembershipType::Owner;
    let pending =
        Membership::find_pending_v2_upgrades(&org_id, include_owners, query.continuation_token.as_ref(), &conn).await;

    let continuation_token = if i64::try_from(pending.len()).is_ok_and(|len| len == Membership::MAX_V2_UPGRADES) {
        pending.last().map(|upgrade| upgrade.member_id.clone())
    } else {
        None
    };
    let data: Vec<Value> = pending
        .into_iter()
        .map(|upgrade| {
            json!({
                "object": "organizationUserPendingV2Upgrade",
                "organizationUserId": upgrade.member_id,
                "userKeyId": upgrade.user_key_id,
                "accountRecoveryKey": upgrade.account_recovery_key,
                // Null when the stored token can't be read: it holds no usable key, so the admin unenrolls the member
                "v2UpgradeToken": serde_json::from_str::<V2UpgradeTokenData>(&upgrade.v2_upgrade_token).ok(),
            })
        })
        .collect();

    Ok(Json(json!({
        "object": "list",
        "data": data,
        "continuationToken": continuation_token,
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct V2UpgradesData {
    upgrades: Vec<V2UpgradeData>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct V2UpgradeData {
    organization_user_id: MembershipId,
    /// The id of the user key the new account recovery key wraps, which must still be the member's
    user_key_id: KeyId,
    /// The member's V2 user key wrapped with the organization's public key, or none to unenroll the member (when the
    /// upgrade token holds no usable key)
    account_recovery_key: Option<String>,
}

/// Stores the account recovery keys an Owner or Admin re-wrapped with members' V2 user keys, or unenrolls the members
/// whose entry has no key. Every member named must be one the caller can recover in this organization. A membership
/// that changed since the read (rotated again, unenrolled, upgraded already, promoted) is skipped and stays pending.
///
/// Ref: <https://github.com/bitwarden/server/blob/341acc9d3d8988cec8fe05debfa6d557cf5ab749/src/Api/KeyManagement/Controllers/OrganizationUsersKeysController.cs#L85-L108>
#[post("/organizations/<org_id>/users/keys/v2-upgrades", data = "<data>")]
async fn post_v2_upgrades(
    org_id: OrganizationId,
    data: Json<V2UpgradesData>,
    headers: AdminHeaders,
    conn: DbConn,
) -> EmptyResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let upgrades = data.into_inner().upgrades;
    if upgrades.is_empty() || i64::try_from(upgrades.len()).map_or(true, |len| len > Membership::MAX_V2_UPGRADES) {
        err!(format!("The field Upgrades must contain between 1 and {} entries.", Membership::MAX_V2_UPGRADES))
    }
    let mut seen = HashSet::new();
    if !upgrades.iter().all(|upgrade| seen.insert(&upgrade.organization_user_id)) {
        err!("An organization user can only be upgraded once per request.")
    }
    // A key or its absence: the token the key could be rebuilt from is consumed with the write, so a malformed key is
    // refused rather than stored
    if upgrades
        .iter()
        .filter_map(|upgrade| upgrade.account_recovery_key.as_deref())
        .any(|key| !crate::util::is_valid_rsa_encrypted_string(key))
    {
        err!("The field AccountRecoveryKey is not a valid encrypted string.")
    }

    let include_owners = headers.membership_type == MembershipType::Owner;
    let mut members = Vec::with_capacity(upgrades.len());
    for upgrade in &upgrades {
        match Membership::find_by_uuid_and_org(&upgrade.organization_user_id, &org_id, &conn).await {
            Some(member) if include_owners || member.atype != MembershipType::Owner => members.push(member),
            _ => err_code!("Resource not found.", Status::NotFound.code),
        }
    }

    // Every write in one transaction, as upstream's single statement, so a failure leaves the whole batch pending
    let applied = conn
        .transaction(async || {
            let mut applied = Vec::with_capacity(members.len());
            for (member, upgrade) in members.iter().zip(&upgrades) {
                let key = upgrade.account_recovery_key.as_deref();
                if member.apply_v2_upgrade(include_owners, &upgrade.user_key_id, key, &conn).await? {
                    applied.push((member, upgrade));
                }
            }
            Ok(applied)
        })
        .await?;

    for (member, upgrade) in applied {
        User::update_uuid_revision(&member.user_uuid, &conn).await;
        // A re-wrapped key isn't logged: the member stays enrolled
        if upgrade.account_recovery_key.is_none() {
            log_event(
                EventType::OrganizationUserResetPasswordWithdraw,
                &upgrade.organization_user_id,
                &org_id,
                &headers.user.uuid,
                headers.device.atype,
                &headers.ip.ip,
                &conn,
            )
            .await;
        }
    }
    Ok(())
}

/// The organization's private key, wrapped with the organization key: the account recovery V2 upgrade (the SDK's
/// encrypted migrator) needs it to unwrap the members' V1 user keys. Open to everyone with Manage users, as upstream.
///
/// Ref: <https://github.com/bitwarden/server/blob/341acc9d3d8988cec8fe05debfa6d557cf5ab749/src/Api/AdminConsole/Controllers/OrganizationsController.cs#L473-L484>
#[get("/organizations/<org_id>/private-key")]
async fn get_organization_private_key(org_id: OrganizationId, headers: ManageUsersHeaders, conn: DbConn) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let Some(org) = Organization::find_by_uuid(&org_id, &conn).await else {
        err_code!("Resource not found.", Status::NotFound.code)
    };
    Ok(Json(json!({
        "object": "organizationPrivateKey",
        "privateKey": org.private_key,
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OrganizationKeyIdData {
    organization_key_id: KeyId,
}

/// Records the id of the organization key when none is recorded yet. Organizations aren't created with one, so an
/// Owner's or Admin's client reports it while it's missing from their sync. The same id again succeeds, a different one
/// is a conflict.
///
/// Ref: <https://github.com/bitwarden/server/blob/078e2e26fdd34547aa1da3ee78f6e7ce903a38c9/src/Libraries/OrganizationKeys/Commands/SetOrganizationKeyIdCommand.cs#L11-L23>
#[post("/organizations/<org_id>/keys/organization-key-id", data = "<data>")]
async fn post_organization_key_id(
    org_id: OrganizationId,
    data: Json<OrganizationKeyIdData>,
    headers: AdminHeaders,
    conn: DbConn,
) -> EmptyResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let key_id = data.into_inner().organization_key_id;
    if Organization::set_key_id_if_absent(&org_id, &key_id, &conn).await? {
        return Ok(());
    }
    match Organization::find_by_uuid(&org_id, &conn).await {
        Some(org) if org.key_id.as_ref() == Some(&key_id) => Ok(()),
        Some(_) => err_code!("Organization key id is already set.", Status::Conflict.code),
        None => err_code!("Resource not found.", Status::NotFound.code),
    }
}

#[get("/organizations/<org_id>/users/<member_id>/reset-password-details")]
async fn get_reset_password_details(
    org_id: OrganizationId,
    member_id: MembershipId,
    headers: ManageResetPasswordHeaders,
    conn: DbConn,
) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let Some(org) = Organization::find_by_uuid(&org_id, &conn).await else {
        err!("Required organization not found")
    };

    let Some(member) = Membership::find_by_uuid_and_org(&member_id, &org_id, &conn).await else {
        err!("User to reset isn't member of required organization")
    };

    let Some(user) = User::find_by_uuid(&member.user_uuid, &conn).await else {
        err!("User not found")
    };

    check_reset_password_applicable_and_permissions(&org_id, &member_id, &headers.membership, &conn).await?;

    // Set while `resetPasswordKey` still wraps the V1 user key of a member who upgraded to V2, until an admin re-wraps
    // it. Recovery needs it to get from that key to the member's current one.
    let v2_upgrade_token =
        member.v2_upgrade_token.as_deref().and_then(|t| serde_json::from_str::<V2UpgradeTokenData>(t).ok());

    // https://github.com/bitwarden/server/blob/9ebe16587175b1c0e9208f84397bb75d0d595510/src/Api/AdminConsole/Models/Response/Organizations/OrganizationUserResponseModel.cs#L190
    Ok(Json(json!({
        "object": "organizationUserResetPasswordDetails",
        "organizationUserId": member_id,
        "kdf": user.client_kdf_type,
        "kdfIterations": user.client_kdf_iter,
        "kdfMemory": user.client_kdf_memory,
        "kdfParallelism": user.client_kdf_parallelism,
        "masterPasswordSalt": user.master_password_salt(),
        "resetPasswordKey": member.reset_password_key,
        "encryptedPrivateKey": org.private_key,
        "v2UpgradeToken": v2_upgrade_token,
    })))
}

async fn check_reset_password_applicable_and_permissions(
    org_id: &OrganizationId,
    member_id: &MembershipId,
    caller: &Membership,
    conn: &DbConn,
) -> EmptyResult {
    check_reset_password_applicable(org_id, conn).await?;

    let Some(target_user) = Membership::find_by_uuid_and_org(member_id, org_id, conn).await else {
        err!("Reset target user not found")
    };

    // The first SSO login may enroll a user in an organization that only invited them (`find_main_user_org`)
    if !target_user.has_accepted_invitation() {
        err!("Organization user must accept the invitation for password reset functionality")
    }

    if !may_recover_account(caller, &target_user) {
        err!("No permission to reset this user's password")
    }

    // Recovering an account also gives access to the user's other organizations. A pending invitation doesn't count, or
    // anyone could block the recovery by inviting the user.
    if caller.has_type(MembershipType::Custom)
        && Membership::count_accepted_confirmed_or_revoked_by_user(&target_user.user_uuid, org_id, conn).await > 0
    {
        err!("No permission to reset this user's password")
    }

    Ok(())
}

/// Whether `caller` may recover the account of `target`, who must not have more authority, as in Bitwarden: Owners
/// may recover every member, Admins every member but Owners, and Custom members with Manage account recovery Users
/// and the Custom members whose permissions they all have.
fn may_recover_account(caller: &Membership, target: &Membership) -> bool {
    if caller.has_type(MembershipType::Owner) {
        true
    } else if caller.has_type(MembershipType::Admin) {
        target.atype <= MembershipType::Admin
    } else {
        caller.has_custom_permission(CustomPermission::ManageResetPassword)
            && custom_member_manages(target.atype)
            && caller.has_custom_permissions_of(target)
    }
}

async fn check_reset_password_applicable(org_id: &OrganizationId, conn: &DbConn) -> EmptyResult {
    if !CONFIG.mail_enabled() {
        err!("Password reset is not supported on an email-disabled instance.");
    }

    let Some(policy) = OrgPolicy::find_by_org_and_type(org_id, OrgPolicyType::ResetPassword, conn).await else {
        err!("Policy not found")
    };

    if !policy.enabled {
        err!("Reset password policy not enabled");
    }

    Ok(())
}

#[put("/organizations/<org_id>/users/<user_id>/reset-password-enrollment", data = "<data>")]
async fn put_reset_password_enrollment(
    org_id: OrganizationId,
    user_id: UserId,
    headers: OrgMemberHeaders,
    data: Json<OrganizationUserResetPasswordEnrollmentRequest>,
    conn: DbConn,
) -> EmptyResult {
    let mut membership = headers.membership;
    let mut user = headers.user;

    if user_id != user.uuid {
        err!("User to enroll isn't member of required organization", "The user_id and acting user do not match");
    }

    check_reset_password_applicable(&org_id, &conn).await?;

    let reset_request = data.into_inner();

    let reset_password_key = reset_request.reset_password_key.filter(|k| !k.is_empty());
    if reset_password_key.is_none() && OrgPolicy::org_is_reset_password_auto_enroll(&org_id, &conn).await {
        err!("Reset password can't be withdrawn due to an enterprise policy");
    }

    if reset_password_key.is_some() {
        PasswordOrOtpData {
            master_password_hash: reset_request.master_password_hash,
            otp: reset_request.otp,
        }
        .validate(&mut user, &conn)
        .await?;
    }

    membership.reset_password_key = reset_password_key;
    // A new key already wraps the current user key and a withdrawal leaves none. An upgrade token left from an earlier
    // V2 upgrade would only get the member unenrolled by the account recovery V2 upgrade.
    membership.v2_upgrade_token = None;
    membership.save(&conn).await?;

    let event_type = if membership.reset_password_key.is_some() {
        EventType::OrganizationUserResetPasswordEnroll
    } else {
        EventType::OrganizationUserResetPasswordWithdraw
    };

    log_event(event_type, &membership.uuid, &org_id, &user.uuid, headers.device.atype, &headers.ip.ip, &conn).await;

    Ok(())
}

// NOTE: It seems clients can't handle uppercase-first keys!!
//       We need to convert all keys so they have the first character to be a lowercase.
//       Else the export will be just an empty JSON file.
// Exports the whole vault of the organization, for an Owner, an Admin or a Custom member with Access import/export.
// Vaultwarden does not yet support exporting only managed collections!
// https://github.com/bitwarden/server/blob/9ebe16587175b1c0e9208f84397bb75d0d595510/src/Api/Tools/Controllers/OrganizationExportController.cs#L52
#[get("/organizations/<org_id>/export")]
async fn get_org_export(org_id: OrganizationId, headers: AccessImportExportHeaders, conn: DbConn) -> JsonResult {
    if org_id != headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }

    Ok(Json(json!({
        "collections": convert_json_key_lcase_first(get_org_collections_impl(&org_id, &conn).await),
        "ciphers": convert_json_key_lcase_first(get_org_details_impl(&org_id, &headers.host, &headers.user.uuid, false, &conn).await?),
    })))
}

async fn api_key(
    org_id: &OrganizationId,
    data: Json<PasswordOrOtpData>,
    rotate: bool,
    headers: OwnerHeaders,
    conn: DbConn,
) -> JsonResult {
    if org_id != &headers.org_id {
        err!("Organization not found", "Organization id's do not match");
    }
    let data: PasswordOrOtpData = data.into_inner();
    let mut user = headers.user;

    // Validate the owner users password/otp
    data.validate(&mut user, &conn).await?;

    let org_api_key = if let Some(mut org_api_key) = OrganizationApiKey::find_by_org_uuid(org_id, &conn).await {
        if rotate {
            org_api_key.api_key = crate::crypto::generate_api_key();
            org_api_key.revision_date = chrono::Utc::now().naive_utc();
            org_api_key.save(&conn).await.expect("Error rotating organization API Key");
        }
        org_api_key
    } else {
        let api_key = crate::crypto::generate_api_key();
        let new_org_api_key = OrganizationApiKey::new(org_id.clone(), api_key);
        new_org_api_key.save(&conn).await.expect("Error creating organization API Key");
        new_org_api_key
    };

    Ok(Json(json!({
      "apiKey": org_api_key.api_key,
      "revisionDate": crate::util::format_date(&org_api_key.revision_date),
      "object": "apiKey",
    })))
}

#[post("/organizations/<org_id>/api-key", data = "<data>")]
async fn post_api_key(
    org_id: OrganizationId,
    data: Json<PasswordOrOtpData>,
    headers: OwnerHeaders,
    conn: DbConn,
) -> JsonResult {
    api_key(&org_id, data, false, headers, conn).await
}

#[post("/organizations/<org_id>/rotate-api-key", data = "<data>")]
async fn rotate_api_key(
    org_id: OrganizationId,
    data: Json<PasswordOrOtpData>,
    headers: OwnerHeaders,
    conn: DbConn,
) -> JsonResult {
    api_key(&org_id, data, true, headers, conn).await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(sqlite)]
    use crate::db::{models::test_flag, test_db};

    #[test]
    fn custom_members_manage_users_and_custom_members_only() {
        for role in [0, 1, 2, 3, 4, 99, -1] {
            assert_eq!(custom_member_manages(role), matches!(role, 2 | 4));
        }
    }

    #[cfg(sqlite)]
    #[test]
    fn check_member_grants_tests() {
        test_db::run(async |db| {
            let conn = db.conn();
            let (org, _, member) = test_db::custom_member(&conn, CustomPermission::ManageUsers).await;
            let headers = users_headers(&member, &conn).await;

            let foreign = test_db::organization(&conn).await;
            for org_id in [&org.uuid, &foreign.uuid] {
                let collection = test_db::collection(&conn, org_id).await;
                let collection_data = CollectionData {
                    id: collection.uuid,
                    read_only: false,
                    hide_passwords: false,
                    manage: true,
                };

                assert_eq!(
                    check_member_grants(
                        &headers,
                        Some(&member),
                        (MembershipType::User as i32).to_string(),
                        HashMap::new(),
                        vec![collection_data],
                        Vec::new(),
                        &conn
                    )
                    .await
                    .is_ok(),
                    org_id == &org.uuid
                );

                let mut group = Group::new(org_id.clone(), "Group".into(), true, None);
                group.save(&conn).await.unwrap();

                assert_eq!(
                    check_member_grants(
                        &headers,
                        Some(&member),
                        (MembershipType::User as i32).to_string(),
                        HashMap::new(),
                        Vec::new(),
                        vec![&group.uuid],
                        &conn
                    )
                    .await
                    .is_ok(),
                    org_id == &org.uuid
                );
            }

            let escalated =
                HashMap::from([(CustomPermission::EditAnyCollection.json_key().to_owned(), Value::Bool(true))]);
            assert!(
                check_member_grants(
                    &headers,
                    Some(&member),
                    (MembershipType::Custom as i32).to_string(),
                    escalated.clone(),
                    Vec::new(),
                    Vec::new(),
                    &conn
                )
                .await
                .is_err()
            );
        });
    }

    #[cfg(sqlite)]
    async fn users_headers(member: &Membership, conn: &DbConn) -> ManageUsersHeaders {
        ManageUsersHeaders {
            host: "http://localhost".into(),
            device: Device::new("test".to_owned().into(), member.user_uuid.clone(), "test".into(), 1),
            user: User::find_by_uuid(&member.user_uuid, conn).await.unwrap(),
            membership: Membership::find_by_uuid(&member.uuid, conn).await.unwrap(),
            membership_type: MembershipType::Custom,
            org_id: member.org_uuid.clone(),
            ip: crate::auth::ClientIp {
                ip: "127.0.0.1".parse().unwrap(),
            },
        }
    }

    #[cfg(sqlite)]
    #[test]
    fn manage_users_can_reinvite_and_confirm_higher_role_members() {
        use crate::api::notifications::{WS_USERS, WebSocketUsers};
        use std::sync::Arc;
        test_db::run(async |db| {
            let conn = db.conn();
            let (org, _, actor) = test_db::custom_member(&conn, CustomPermission::ManageUsers).await;
            let (_, mut target) = test_db::member(&conn, &org.uuid, MembershipType::Owner, &[]).await;
            target.status = MembershipStatus::Invited as i32;
            target.save(&conn).await.unwrap();
            let headers = users_headers(&actor, &conn).await;
            reinvite_member_impl(&org.uuid, &target.uuid, &headers.user.email, &conn).await.unwrap();
            assert!(
                Membership::find_by_uuid(&target.uuid, &conn).await.unwrap().has_status(MembershipStatus::Accepted)
            );
            let rocket = rocket::build().manage(Arc::clone(&WS_USERS));
            let notify = rocket.state::<Arc<WebSocketUsers>>().unwrap();
            confirm_invite_impl(&org.uuid, &target.uuid, "encrypted-key", None, &headers, &conn, &notify.into())
                .await
                .unwrap();
            let after = Membership::find_by_uuid(&target.uuid, &conn).await.unwrap();
            assert_eq!(
                (after.status, after.atype, after.akey.as_str()),
                (2, MembershipType::Owner as i32, "encrypted-key")
            );
        });
    }
    #[cfg(sqlite)]
    #[test]
    fn group_requests_stay_in_their_organization_and_keep_access_all() {
        test_db::run(async |db| {
            let conn = db.conn();
            let (org, _, member) = test_db::custom_member(&conn, CustomPermission::ManageGroups).await;
            let foreign = test_db::organization(&conn).await;
            for org_id in [&org.uuid, &foreign.uuid] {
                let collection = test_db::collection(&conn, org_id).await;
                let request: GroupRequest = serde_json::from_value(json!({"name":"Group","collections":[
                    {"id":collection.uuid,"readOnly":false,"hidePasswords":false,"manage":true}],"users":[]}))
                .unwrap();
                assert_eq!(request.validate(&org.uuid, &conn).await.is_ok(), org_id == &org.uuid);
                assert!(!Collection::can_access_collection(&member, &collection.uuid, &conn).await);
                assert!(!member_may(CollectionAction::Edit, &member, &collection.uuid, &conn).await);
            }
            let group = Group::new(org.uuid.clone(), "Group".into(), true, None);
            let omitted: GroupRequest =
                serde_json::from_value(json!({"name":"Group","collections":[],"users":[member.uuid]})).unwrap();
            assert!(omitted.update_group(group).access_all);
        });
    }

    #[cfg(sqlite)]
    #[test]
    fn enabling_policy_exempts_actor_and_admin_and_revokes_only_on_transition() {
        test_db::run(async |db| {
            let conn = db.conn();
            for policy in [OrgPolicyType::TwoFactorAuthentication, OrgPolicyType::SingleOrg] {
                let (org, _, actor) = test_db::custom_member(&conn, CustomPermission::ManagePolicies).await;
                let (_, other) = test_db::member(&conn, &org.uuid, MembershipType::User, &[]).await;
                let (_, admin) = test_db::member(&conn, &org.uuid, MembershipType::Admin, &[]).await;
                if policy == OrgPolicyType::SingleOrg {
                    let foreign = test_db::organization(&conn).await;
                    for member in [&actor, &other, &admin] {
                        let mut m = Membership::new(member.user_uuid.clone(), foreign.uuid.clone(), None);
                        m.status = 2;
                        m.save(&conn).await.unwrap();
                    }
                }
                for first_enable in [true, false] {
                    let headers = users_headers(&actor, &conn).await;
                    let headers = ManagePoliciesHeaders {
                        host: headers.host,
                        device: headers.device,
                        user: headers.user,
                        membership: headers.membership,
                        membership_type: headers.membership_type,
                        ip: headers.ip,
                        org_id: headers.org_id,
                    };
                    put_policy(
                        org.uuid.clone(),
                        policy as i32,
                        Json(PutPolicy {
                            policy: PolicyData {
                                enabled: true,
                                data: None,
                            },
                            metadata: None,
                        }),
                        headers,
                        db.conn(),
                    )
                    .await
                    .unwrap();
                    for member in [&actor, &other, &admin] {
                        let mut after = Membership::find_by_uuid(&member.uuid, &conn).await.unwrap();
                        assert_eq!(
                            after.has_status(MembershipStatus::Confirmed),
                            !first_enable || member.uuid != other.uuid
                        );
                        if first_enable && member.uuid == other.uuid {
                            assert!(after.restore());
                            after.save(&conn).await.unwrap();
                        }
                    }
                }
            }
        });
    }
    #[cfg(sqlite)]
    async fn directory_headers(member: &Membership, conn: &DbConn) -> ManagerHeadersLoose {
        let headers = users_headers(member, conn).await;
        ManagerHeadersLoose {
            host: headers.host,
            device: headers.device,
            user: headers.user,
            membership: headers.membership,
            ip: headers.ip,
        }
    }

    #[cfg(sqlite)]
    #[test]
    fn access_reports_directory_authorization() {
        test_db::run(async |db| {
            let conn = db.conn();
            let (org, _, mut member) = test_db::custom_member(&conn, CustomPermission::AccessReports).await;
            let foreign = test_db::organization(&conn).await;
            for (enabled, status, permission, org_id, allowed) in [
                (true, 2, true, &org.uuid, true),
                (true, 2, true, &foreign.uuid, false),
                (true, 2, false, &org.uuid, false),
                (true, 1, true, &org.uuid, false),
                (true, -126, true, &org.uuid, false),
                (false, 2, true, &org.uuid, false),
            ] {
                test_flag::CUSTOM_ROLES_ENABLED.set(Some(enabled));
                member.status = status;
                member.set_custom_permissions(&if permission {
                    HashSet::from([CustomPermission::AccessReports])
                } else {
                    HashSet::new()
                });
                member.save(&conn).await.unwrap();
                assert!(!may_assign_collection_access(&member, &conn).await);
                assert_eq!(
                    get_groups(org_id.clone(), directory_headers(&member, &conn).await, db.conn()).await.is_ok(),
                    allowed
                );
                let users =
                    get_org_user_mini_details(org_id.clone(), directory_headers(&member, &conn).await, db.conn()).await;
                assert_eq!(users.is_ok(), allowed);
                if allowed {
                    assert_eq!(users.unwrap().0["data"].as_array().unwrap().len(), 1);
                }
                assert!(
                    get_groups_details(org_id.clone(), directory_headers(&member, &conn).await, db.conn())
                        .await
                        .is_err()
                );
            }
        });
    }

    #[cfg(sqlite)]
    #[test]
    fn account_recovery_authorization() {
        test_db::run(async |db| {
            use CustomPermission::{ManageResetPassword, ManageUsers};
            use MembershipType::*;
            let conn = db.conn();
            let org = test_db::organization(&conn).await;
            let mut members = Vec::new();
            for (role, permissions) in [
                (Owner, vec![]),
                (Admin, vec![]),
                (Manager, vec![]),
                (User, vec![]),
                (Custom, vec![ManageResetPassword]),
                (Custom, vec![ManageResetPassword, ManageUsers]),
            ] {
                members.push(test_db::member(&conn, &org.uuid, role, &permissions).await.1);
            }
            // Who may recover whom: a row per caller, a column per target, both in the order above
            for (caller, row) in members.iter().zip(["111111", "011111", "000000", "000000", "000110", "000111"]) {
                for (target, allowed) in members.iter().zip(row.chars()) {
                    assert_eq!(
                        may_recover_account(caller, target),
                        allowed == '1',
                        "{} {}",
                        caller.atype,
                        target.atype
                    );
                }
            }
            // Manage account recovery alone lists only the confirmed members enrolled in account recovery
            for (i, status) in [(2, MembershipStatus::Accepted), (3, MembershipStatus::Confirmed)] {
                members[i].status = status as i32;
                members[i].reset_password_key = Some("key".into());
                members[i].save(&conn).await.unwrap();
            }
            let data = GetOrgUserData {
                include_collections: None,
                include_groups: None,
            };
            let users = get_members(data, org.uuid.clone(), directory_headers(&members[4], &conn).await, db.conn());
            assert_eq!(
                users.await.unwrap().0["data"],
                json!([members[3].to_json_details_for_admin(false, false, &conn).await])
            );
            assert!(get_groups(org.uuid.clone(), directory_headers(&members[4], &conn).await, db.conn()).await.is_ok());
        });
    }
}
