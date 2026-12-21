UPDATE sso_users SET created_at = (now() AT TIME ZONE 'utc')
WHERE user_uuid IN (SELECT user_uuid FROM sso_users WHERE created_at IS NULL LIMIT 100);

UPDATE users_collections SET manage = FALSE
WHERE (user_uuid, collection_uuid) IN (
    SELECT user_uuid, collection_uuid FROM users_collections WHERE manage IS NULL LIMIT 100
);

UPDATE collections_groups SET manage = FALSE
WHERE (collections_uuid, groups_uuid) IN (
    SELECT collections_uuid, groups_uuid FROM collections_groups WHERE manage IS NULL LIMIT 100
);

UPDATE org_policies SET revision_date = (now() AT TIME ZONE 'utc')
WHERE uuid IN (SELECT uuid FROM org_policies WHERE revision_date IS NULL LIMIT 100);

DELETE FROM sends WHERE uuid IN (SELECT uuid FROM sends WHERE user_uuid IS NULL LIMIT 100);

UPDATE sends SET auth_type = CASE WHEN password_hash IS NULL THEN 2 ELSE 1 END,
    hide_email = COALESCE(hide_email, FALSE)
WHERE uuid IN (SELECT uuid FROM sends WHERE auth_type IS NULL OR hide_email IS NULL LIMIT 100);

UPDATE users_organizations SET
    manage_users = COALESCE(manage_users, FALSE),
    manage_groups = COALESCE(manage_groups, FALSE),
    manage_policies = COALESCE(manage_policies, FALSE),
    create_new_collections = COALESCE(create_new_collections, FALSE),
    edit_any_collection = COALESCE(edit_any_collection, FALSE),
    delete_any_collection = COALESCE(delete_any_collection, FALSE),
    access_event_logs = COALESCE(access_event_logs, FALSE),
    access_import_export = COALESCE(access_import_export, FALSE),
    access_reports = COALESCE(access_reports, FALSE),
    manage_reset_password = COALESCE(manage_reset_password, FALSE)
WHERE uuid IN (
    SELECT uuid FROM users_organizations WHERE
        manage_users IS NULL OR
        manage_groups IS NULL OR
        manage_policies IS NULL OR
        create_new_collections IS NULL OR
        edit_any_collection IS NULL OR
        delete_any_collection IS NULL OR
        access_event_logs IS NULL OR
        access_import_export IS NULL OR
        access_reports IS NULL OR
        manage_reset_password IS NULL
    LIMIT 100
);
