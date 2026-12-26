use std::collections::HashSet;

use chrono::{NaiveDateTime, Utc};
use derive_more::{AsRef, Deref, Display, From};
use diesel::prelude::*;
use rocket::http::Status;
use serde_json::Value;

use crate::{
    api::EmptyResult,
    db::{
        DbConn,
        schema::{collections, collections_groups, groups, groups_users, users_organizations},
    },
    error::{Error, MapResult},
};
use macros::UuidFromParam;

use super::{CollectionId, Membership, MembershipId, MembershipStatus, OrganizationId, User, UserId};

#[derive(Identifiable, Queryable, Insertable, AsChangeset)]
#[diesel(table_name = groups)]
#[diesel(treat_none_as_null = true)]
#[diesel(primary_key(uuid))]
pub struct Group {
    pub uuid: GroupId,
    pub organizations_uuid: OrganizationId,
    pub name: String,
    pub access_all: bool,
    pub external_id: Option<String>,
    pub creation_date: NaiveDateTime,
    pub revision_date: NaiveDateTime,
}

#[derive(Identifiable, Queryable, Insertable)]
#[diesel(table_name = collections_groups)]
#[diesel(primary_key(collections_uuid, groups_uuid))]
pub struct CollectionGroup {
    pub collections_uuid: CollectionId,
    pub groups_uuid: GroupId,
    pub read_only: bool,
    pub hide_passwords: bool,
    pub manage: bool,
}

#[derive(Identifiable, Queryable, Insertable)]
#[diesel(table_name = groups_users)]
#[diesel(primary_key(groups_uuid, users_organizations_uuid))]
pub struct GroupUser {
    pub groups_uuid: GroupId,
    pub users_organizations_uuid: MembershipId,
}

/// Local methods
impl Group {
    pub fn new(
        organizations_uuid: OrganizationId,
        name: String,
        access_all: bool,
        external_id: Option<String>,
    ) -> Self {
        let now = Utc::now().naive_utc();

        let mut new_model = Self {
            uuid: GroupId(crate::util::get_uuid()),
            organizations_uuid,
            name,
            access_all,
            external_id: None,
            creation_date: now,
            revision_date: now,
        };

        new_model.set_external_id(external_id);

        new_model
    }

    pub fn to_json(&self) -> Value {
        json!({
            "id": self.uuid,
            "organizationId": self.organizations_uuid,
            "name": self.name,
            "externalId": self.external_id,
            "object": "group"
        })
    }

    pub async fn to_json_details(&self, conn: &DbConn) -> Value {
        // If both read_only and hide_passwords are false, then manage should be true
        // You can't have an entry with read_only and manage, or hide_passwords and manage
        // Or an entry with everything to false
        let collections_groups: Vec<Value> = CollectionGroup::find_by_group(&self.uuid, &self.organizations_uuid, conn)
            .await
            .iter()
            .map(|entry| {
                json!({
                    "id": entry.collections_uuid,
                    "readOnly": entry.read_only,
                    "hidePasswords": entry.hide_passwords,
                    "manage": entry.manage,
                })
            })
            .collect();

        json!({
            "id": self.uuid,
            "organizationId": self.organizations_uuid,
            "name": self.name,
            "externalId": self.external_id,
            "collections": collections_groups,
            "object": "groupDetails"
        })
    }

    pub fn set_external_id(&mut self, external_id: Option<String>) {
        // Check if external_id is empty. We do not want to have empty strings in the database
        self.external_id = external_id.filter(|e| !e.trim().is_empty());
    }
}

impl CollectionGroup {
    pub fn new(
        collections_uuid: CollectionId,
        groups_uuid: GroupId,
        read_only: bool,
        hide_passwords: bool,
        manage: bool,
    ) -> Self {
        Self {
            collections_uuid,
            groups_uuid,
            read_only,
            hide_passwords,
            manage,
        }
    }

    pub fn to_json_details_for_group(&self) -> Value {
        // Return the stored manage flag. Deriving it from !read_only && !hide_passwords turned the group
        // permission "Can edit items" (readOnly=false, hidePasswords=false, manage=false) into "Can manage"
        // in GET /organizations/<org>/collections/details, while GET /groups/<id>/details reported the stored
        // value. Saving the collection access dialog then persisted manage=true.
        json!({
            "id": self.groups_uuid,
            "readOnly": self.read_only,
            "hidePasswords": self.hide_passwords,
            "manage": self.manage,
        })
    }
}

impl GroupUser {
    pub fn new(groups_uuid: GroupId, users_organizations_uuid: MembershipId) -> Self {
        Self {
            groups_uuid,
            users_organizations_uuid,
        }
    }
}

/// Database methods
impl Group {
    pub async fn save(&mut self, conn: &DbConn) -> EmptyResult {
        self.revision_date = Utc::now().naive_utc();

        db_run! { conn:
            mysql {
                diesel::insert_into(groups::table)
                    .values(&*self)
                    .on_conflict(diesel::dsl::DuplicatedKeys)
                    .do_update()
                    .set(&*self)
                    .execute(conn)
                    .map_res("Error saving group")
            }
            postgresql, sqlite {
                diesel::insert_into(groups::table)
                    .values(&*self)
                    .on_conflict(groups::uuid)
                    .do_update()
                    .set(&*self)
                    .execute(conn)
                    .map_res("Error saving group")
            }
        }
    }

    pub async fn delete_all_by_organization(org_uuid: &OrganizationId, conn: &DbConn) -> EmptyResult {
        for group in Self::find_by_organization(org_uuid, conn).await {
            group.delete(org_uuid, conn).await?;
        }
        Ok(())
    }

    pub async fn find_by_organization(org_uuid: &OrganizationId, conn: &DbConn) -> Vec<Self> {
        conn.run(move |conn| {
            groups::table
                .filter(groups::organizations_uuid.eq(org_uuid))
                .load::<Self>(conn)
                .expect("Error loading groups")
        })
        .await
    }

    pub async fn count_by_org(org_uuid: &OrganizationId, conn: &DbConn) -> i64 {
        conn.run(move |conn| {
            groups::table.filter(groups::organizations_uuid.eq(org_uuid)).count().first::<i64>(conn).ok().unwrap_or(0)
        })
        .await
    }

    pub async fn find_by_uuid_and_org(uuid: &GroupId, org_uuid: &OrganizationId, conn: &DbConn) -> Option<Self> {
        conn.run(move |conn| {
            groups::table
                .filter(groups::uuid.eq(uuid))
                .filter(groups::organizations_uuid.eq(org_uuid))
                .first::<Self>(conn)
                .ok()
        })
        .await
    }

    /// Groups of any organization, the caller has to check it
    pub async fn find_by_uuids(uuids: &[GroupId], conn: &DbConn) -> Vec<Self> {
        let mut groups_found = Vec::with_capacity(uuids.len());
        // In chunks, to stay below SQLite's parameter limit
        for chunk in uuids.chunks(500) {
            let found = conn
                .run(move |conn| {
                    groups::table.filter(groups::uuid.eq_any(chunk)).load::<Self>(conn).expect("Error loading groups")
                })
                .await;
            groups_found.extend(found);
        }
        groups_found
    }

    pub async fn find_by_external_id_and_org(
        external_id: &str,
        org_uuid: &OrganizationId,
        conn: &DbConn,
    ) -> Option<Self> {
        conn.run(move |conn| {
            groups::table
                .filter(groups::external_id.eq(external_id))
                .filter(groups::organizations_uuid.eq(org_uuid))
                .first::<Self>(conn)
                .ok()
        })
        .await
    }

    //Returns all organizations the user has full access to
    pub async fn get_orgs_by_user_with_full_access(user_uuid: &UserId, conn: &DbConn) -> Vec<OrganizationId> {
        conn.run(move |conn| {
            groups_users::table
                .inner_join(
                    users_organizations::table.on(users_organizations::uuid.eq(groups_users::users_organizations_uuid)),
                )
                .inner_join(
                    groups::table.on(groups::uuid
                        .eq(groups_users::groups_uuid)
                        .and(groups::organizations_uuid.eq(users_organizations::org_uuid))),
                )
                .filter(users_organizations::user_uuid.eq(user_uuid))
                .filter(users_organizations::status.eq(MembershipStatus::Confirmed as i32))
                .filter(groups::access_all.eq(true))
                .select(groups::organizations_uuid)
                .distinct()
                .load::<OrganizationId>(conn)
                .expect("Error loading organization group full access information for user")
        })
        .await
    }

    pub async fn is_in_full_access_group(user_uuid: &UserId, org_uuid: &OrganizationId, conn: &DbConn) -> bool {
        conn.run(move |conn| {
            groups::table
                .inner_join(groups_users::table.on(groups_users::groups_uuid.eq(groups::uuid)))
                .inner_join(
                    users_organizations::table.on(users_organizations::uuid
                        .eq(groups_users::users_organizations_uuid)
                        .and(users_organizations::org_uuid.eq(groups::organizations_uuid))),
                )
                .filter(users_organizations::user_uuid.eq(user_uuid))
                // Only allow full access via a confirmed membership, since
                // groups_users rows are kept when a membership is revoked.
                .filter(users_organizations::status.eq(MembershipStatus::Confirmed as i32))
                .filter(groups::organizations_uuid.eq(org_uuid))
                .filter(groups::access_all.eq(true))
                .select(groups::access_all)
                .first::<bool>(conn)
                .unwrap_or_default()
        })
        .await
    }

    pub async fn delete(&self, org_uuid: &OrganizationId, conn: &DbConn) -> EmptyResult {
        CollectionGroup::delete_all_by_group(&self.uuid, org_uuid, conn).await?;
        GroupUser::delete_all_by_group(&self.uuid, org_uuid, conn).await?;

        conn.run(move |conn| {
            diesel::delete(groups::table.filter(groups::uuid.eq(&self.uuid)))
                .execute(conn)
                .map_res("Error deleting group")
        })
        .await
    }

    pub async fn update_revision(uuid: &GroupId, conn: &DbConn) {
        if let Err(e) = Self::update_revision_impl(uuid, &Utc::now().naive_utc(), conn).await {
            warn!("Failed to update revision for {uuid}: {e:#?}");
        }
    }

    /// Bumps the revision of groups, like upstream when their members or collections change. Fails if one of them isn't
    /// in the organization, also when it was deleted since the request was validated, so call this before writing
    /// anything that refers to them.
    pub async fn update_revisions<'a>(
        uuids: impl IntoIterator<Item = &'a GroupId>,
        org_uuid: &OrganizationId,
        conn: &DbConn,
    ) -> EmptyResult {
        let uuids: Vec<&GroupId> = uuids.into_iter().collect::<HashSet<_>>().into_iter().collect();
        let revision_date = Utc::now().naive_utc();
        let mut updated = 0;
        // In chunks, to stay below SQLite's parameter limit
        for chunk in uuids.chunks(500) {
            updated += conn
                .run(move |conn| -> Result<usize, Error> {
                    diesel::update(groups::table)
                        .filter(groups::organizations_uuid.eq(org_uuid))
                        .filter(groups::uuid.eq_any(chunk.iter().copied()))
                        .set(groups::revision_date.eq(revision_date))
                        .execute(conn)
                        .map_res("Error updating group revisions")
                })
                .await?;
        }
        if updated != uuids.len() {
            err_code!("Resource not found.", "A group does not belong to the organization", Status::NotFound.code)
        }
        Ok(())
    }

    /// Bumps the account revision of the members of groups once, so that their clients sync the changed access.
    pub async fn update_users_revision<'a>(
        uuids: impl IntoIterator<Item = &'a GroupId>,
        org_uuid: &OrganizationId,
        conn: &DbConn,
    ) -> EmptyResult {
        let uuids: Vec<&GroupId> = uuids.into_iter().collect::<HashSet<_>>().into_iter().collect();
        let mut users = HashSet::new();
        for chunk in uuids.chunks(500) {
            let members: Vec<UserId> = conn
                .run(move |conn| {
                    groups_users::table
                        .inner_join(
                            users_organizations::table
                                .on(users_organizations::uuid.eq(groups_users::users_organizations_uuid)),
                        )
                        .filter(users_organizations::org_uuid.eq(org_uuid))
                        .filter(groups_users::groups_uuid.eq_any(chunk.iter().copied()))
                        .select(users_organizations::user_uuid)
                        .distinct()
                        .load::<UserId>(conn)
                        .map_res("Error loading the members of groups")
                })
                .await?;
            users.extend(members);
        }
        User::try_update_uuid_revisions(users.into_iter().collect(), conn).await
    }

    /// Bumps the account revision of every confirmed member of the organization, like upstream when the members or
    /// collections of a group change.
    pub async fn bump_org_user_revisions(org_uuid: &OrganizationId, conn: &DbConn) -> EmptyResult {
        let users = Membership::find_by_org(org_uuid, conn)
            .await
            .into_iter()
            .filter(|member| member.has_status(MembershipStatus::Confirmed))
            .map(|member| member.user_uuid)
            .collect();
        User::try_update_uuid_revisions(users, conn).await
    }

    async fn update_revision_impl(uuid: &GroupId, date: &NaiveDateTime, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            crate::util::retry(
                || {
                    diesel::update(groups::table.filter(groups::uuid.eq(uuid)))
                        .set(groups::revision_date.eq(date))
                        .execute(conn)
                },
                10,
            )
            .map_res("Error updating group revision")
        })
        .await
    }
}

impl CollectionGroup {
    /// The caller bumps the members of the group, once for all of its collections: see `Group::update_users_revision()`
    pub async fn save(&self, conn: &DbConn) -> EmptyResult {
        let values = (
            collections_groups::collections_uuid.eq(&self.collections_uuid),
            collections_groups::groups_uuid.eq(&self.groups_uuid),
            collections_groups::read_only.eq(&self.read_only),
            collections_groups::hide_passwords.eq(&self.hide_passwords),
            collections_groups::manage.eq(&self.manage),
        );

        db_run! { conn:
            mysql {
                diesel::insert_into(collections_groups::table)
                    .values(values)
                    .on_conflict(diesel::dsl::DuplicatedKeys)
                    .do_update()
                    .set(values)
                    .execute(conn)
                    .map_res("Error adding group to collection")
            }
            postgresql, sqlite {
                diesel::insert_into(collections_groups::table)
                    .values(values)
                    .on_conflict((collections_groups::collections_uuid, collections_groups::groups_uuid))
                    .do_update()
                    .set(values)
                    .execute(conn)
                    .map_res("Error adding group to collection")
            }
        }
    }

    pub async fn find_by_group(group_uuid: &GroupId, org_uuid: &OrganizationId, conn: &DbConn) -> Vec<Self> {
        conn.run(move |conn| {
            collections_groups::table
                .inner_join(groups::table.on(groups::uuid.eq(collections_groups::groups_uuid)))
                .inner_join(
                    collections::table.on(collections::uuid
                        .eq(collections_groups::collections_uuid)
                        .and(collections::org_uuid.eq(groups::organizations_uuid))),
                )
                .filter(collections_groups::groups_uuid.eq(group_uuid))
                .filter(collections::org_uuid.eq(org_uuid))
                .select(collections_groups::all_columns)
                .load::<Self>(conn)
                .expect("Error loading collection groups")
        })
        .await
    }

    /// With `collection_uuid`, only the ones of that collection.
    pub async fn find_by_user(user_uuid: &UserId, collection_uuid: Option<&CollectionId>, conn: &DbConn) -> Vec<Self> {
        conn.run(move |conn| {
            let mut query = collections_groups::table
                .inner_join(groups_users::table.on(groups_users::groups_uuid.eq(collections_groups::groups_uuid)))
                .inner_join(
                    users_organizations::table.on(users_organizations::uuid.eq(groups_users::users_organizations_uuid)),
                )
                .inner_join(
                    groups::table.on(groups::uuid
                        .eq(collections_groups::groups_uuid)
                        .and(groups::organizations_uuid.eq(users_organizations::org_uuid))),
                )
                .inner_join(
                    collections::table.on(collections::uuid
                        .eq(collections_groups::collections_uuid)
                        .and(collections::org_uuid.eq(groups::organizations_uuid))),
                )
                .filter(users_organizations::user_uuid.eq(user_uuid))
                .filter(users_organizations::status.eq(MembershipStatus::Confirmed as i32))
                .into_boxed();
            if let Some(collection_uuid) = collection_uuid {
                query = query.filter(collections_groups::collections_uuid.eq(collection_uuid));
            }
            query
                .select(collections_groups::all_columns)
                .load::<Self>(conn)
                .expect("Error loading user collection groups")
        })
        .await
    }

    pub async fn find_by_collection(collection_uuid: &CollectionId, conn: &DbConn) -> Vec<Self> {
        conn.run(move |conn| {
            collections_groups::table
                .filter(collections_groups::collections_uuid.eq(collection_uuid))
                .inner_join(collections::table.on(collections::uuid.eq(collections_groups::collections_uuid)))
                .inner_join(
                    groups::table.on(groups::uuid
                        .eq(collections_groups::groups_uuid)
                        .and(groups::organizations_uuid.eq(collections::org_uuid))),
                )
                .select(collections_groups::all_columns)
                .load::<Self>(conn)
                .expect("Error loading collection groups")
        })
        .await
    }

    pub async fn delete(&self, org_uuid: &OrganizationId, conn: &DbConn) -> EmptyResult {
        let group_users = GroupUser::find_by_group(&self.groups_uuid, org_uuid, conn).await;
        for group_user in group_users {
            group_user.update_user_revision(conn).await;
        }

        conn.run(move |conn| {
            diesel::delete(collections_groups::table)
                .filter(collections_groups::collections_uuid.eq(&self.collections_uuid))
                .filter(collections_groups::groups_uuid.eq(&self.groups_uuid))
                .execute(conn)
                .map_res("Error deleting collection group")
        })
        .await
    }

    pub async fn delete_all_by_group(group_uuid: &GroupId, org_uuid: &OrganizationId, conn: &DbConn) -> EmptyResult {
        Group::update_users_revision([group_uuid], org_uuid, conn).await?;

        conn.run(move |conn| {
            diesel::delete(collections_groups::table)
                .filter(collections_groups::groups_uuid.eq(group_uuid))
                .execute(conn)
                .map_res("Error deleting collection group")
        })
        .await
    }

    pub async fn delete_all_by_collection(
        collection_uuid: &CollectionId,
        org_uuid: &OrganizationId,
        conn: &DbConn,
    ) -> EmptyResult {
        let collection_groups = Self::find_by_collection(collection_uuid, conn).await;
        Group::update_users_revision(collection_groups.iter().map(|entry| &entry.groups_uuid), org_uuid, conn).await?;

        conn.run(move |conn| {
            diesel::delete(collections_groups::table)
                .filter(collections_groups::collections_uuid.eq(collection_uuid))
                .execute(conn)
                .map_res("Error deleting collection group")
        })
        .await
    }
}

impl GroupUser {
    /// The caller bumps the revisions of the group and of the members
    pub async fn delete_by_group_and_members(
        group_uuid: &GroupId,
        member_uuids: &[MembershipId],
        conn: &DbConn,
    ) -> EmptyResult {
        // In chunks, to stay below SQLite's parameter limit
        for chunk in member_uuids.chunks(500) {
            conn.run(move |conn| {
                diesel::delete(groups_users::table)
                    .filter(groups_users::groups_uuid.eq(group_uuid))
                    .filter(groups_users::users_organizations_uuid.eq_any(chunk))
                    .execute(conn)
                    .map(|_| ())
                    .map_res("Error deleting group users")
            })
            .await?;
        }
        Ok(())
    }

    pub async fn save(&self, conn: &DbConn) -> EmptyResult {
        let values = (
            groups_users::users_organizations_uuid.eq(&self.users_organizations_uuid),
            groups_users::groups_uuid.eq(&self.groups_uuid),
        );

        let saved: EmptyResult = db_run! { conn:
            mysql {
                diesel::insert_into(groups_users::table)
                    .values(values)
                    .on_conflict(diesel::dsl::DuplicatedKeys)
                    .do_nothing()
                    .execute(conn)
                    .map_res("Error adding user to group")
            }
            postgresql, sqlite {
                diesel::insert_into(groups_users::table)
                    .values(values)
                    .on_conflict((groups_users::users_organizations_uuid, groups_users::groups_uuid))
                    .do_nothing()
                    .execute(conn)
                    .map_res("Error adding user to group")
            }
        };
        saved?;
        self.update_user_revision(conn).await;
        Ok(())
    }

    pub async fn find_by_group(group_uuid: &GroupId, org_uuid: &OrganizationId, conn: &DbConn) -> Vec<Self> {
        conn.run(move |conn| {
            groups_users::table
                .inner_join(groups::table.on(groups::uuid.eq(groups_users::groups_uuid)))
                .inner_join(
                    users_organizations::table.on(users_organizations::uuid
                        .eq(groups_users::users_organizations_uuid)
                        .and(users_organizations::org_uuid.eq(groups::organizations_uuid))),
                )
                .filter(groups_users::groups_uuid.eq(group_uuid))
                .filter(groups::organizations_uuid.eq(org_uuid))
                .select(groups_users::all_columns)
                .load::<Self>(conn)
                .expect("Error loading group users")
        })
        .await
    }

    pub async fn find_by_member(member_uuid: &MembershipId, conn: &DbConn) -> Vec<Self> {
        conn.run(move |conn| {
            // Joined with the groups: MySQL 8 doesn't enforce our foreign keys, so an entry can outlive its group
            groups_users::table
                .inner_join(
                    users_organizations::table.on(users_organizations::uuid.eq(groups_users::users_organizations_uuid)),
                )
                .inner_join(
                    groups::table.on(groups::uuid
                        .eq(groups_users::groups_uuid)
                        .and(groups::organizations_uuid.eq(users_organizations::org_uuid))),
                )
                .filter(groups_users::users_organizations_uuid.eq(member_uuid))
                .select(groups_users::all_columns)
                .load::<Self>(conn)
                .expect("Error loading groups for user")
        })
        .await
    }

    pub async fn has_access_to_collection_by_member(
        collection_uuid: &CollectionId,
        member_uuid: &MembershipId,
        conn: &DbConn,
    ) -> bool {
        conn.run(move |conn| {
            groups_users::table
                .inner_join(collections_groups::table.on(collections_groups::groups_uuid.eq(groups_users::groups_uuid)))
                .inner_join(groups::table.on(groups::uuid.eq(groups_users::groups_uuid)))
                .inner_join(
                    collections::table.on(collections::uuid
                        .eq(collections_groups::collections_uuid)
                        .and(collections::org_uuid.eq(groups::organizations_uuid))),
                )
                .filter(collections_groups::collections_uuid.eq(collection_uuid))
                .filter(groups_users::users_organizations_uuid.eq(member_uuid))
                .count()
                .first::<i64>(conn)
                .unwrap_or(0)
                != 0
        })
        .await
    }

    pub async fn has_full_access_by_member(
        org_uuid: &OrganizationId,
        member_uuid: &MembershipId,
        conn: &DbConn,
    ) -> bool {
        conn.run(move |conn| {
            groups_users::table
                .inner_join(groups::table.on(groups::uuid.eq(groups_users::groups_uuid)))
                .filter(groups::organizations_uuid.eq(org_uuid))
                .filter(groups::access_all.eq(true))
                .filter(groups_users::users_organizations_uuid.eq(member_uuid))
                .count()
                .first::<i64>(conn)
                .unwrap_or(0)
                != 0
        })
        .await
    }

    pub async fn update_user_revision(&self, conn: &DbConn) {
        match Membership::find_by_uuid(&self.users_organizations_uuid, conn).await {
            Some(member) => User::update_uuid_revision(&member.user_uuid, conn).await,
            None => warn!("Member could not be found!"),
        }
    }

    pub async fn delete_all_by_group(group_uuid: &GroupId, org_uuid: &OrganizationId, conn: &DbConn) -> EmptyResult {
        Group::update_users_revision([group_uuid], org_uuid, conn).await?;

        conn.run(move |conn| {
            diesel::delete(groups_users::table)
                .filter(groups_users::groups_uuid.eq(group_uuid))
                .execute(conn)
                .map_res("Error deleting group users")
        })
        .await
    }

    pub async fn delete_all_by_member(member_uuid: &MembershipId, conn: &DbConn) -> EmptyResult {
        match Membership::find_by_uuid(member_uuid, conn).await {
            Some(member) => User::update_uuid_revision(&member.user_uuid, conn).await,
            None => warn!("Member could not be found!"),
        }

        conn.run(move |conn| {
            diesel::delete(groups_users::table)
                .filter(groups_users::users_organizations_uuid.eq(member_uuid))
                .execute(conn)
                .map_res("Error deleting user groups")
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
pub struct GroupId(String);
