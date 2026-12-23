DO $$
BEGIN
    ASSERT (SELECT count(*) = 201 AND count(key_id) = 0 FROM users);
    ASSERT (SELECT count(*) = 201 AND bool_and(atype = 2 AND status = 2 AND NOT access_all AND
             NOT manage_users AND NOT manage_groups AND NOT manage_policies AND NOT create_new_collections AND
             NOT edit_any_collection AND NOT delete_any_collection AND NOT access_event_logs AND
             NOT access_import_export AND NOT access_reports AND NOT manage_reset_password) FROM users_organizations);
    ASSERT (SELECT count(*) = 201 AND count(manage) = 201 AND count(*) FILTER (WHERE manage) = 1 FROM users_collections);
    ASSERT (SELECT manage FROM users_collections WHERE user_uuid = 'u1');
    ASSERT (SELECT NOT manage FROM collections_groups);
    ASSERT (SELECT revision_date = now() AT TIME ZONE 'utc' FROM org_policies);
    ASSERT (SELECT created_at = now() AT TIME ZONE 'utc' FROM sso_users);
    ASSERT (SELECT count(*) = 2 FROM sends);
    ASSERT (SELECT auth_type = 1 AND hide_email FROM sends WHERE uuid = 'protected');
    ASSERT (SELECT auth_type = 2 AND NOT hide_email FROM sends WHERE uuid = 'open');
    ASSERT NOT EXISTS (SELECT FROM pg_constraint WHERE connamespace = current_schema()::regnamespace AND NOT convalidated);

    UPDATE collections SET default_user_uuid = 'u1' WHERE uuid = 'c1';
    BEGIN
        UPDATE collections SET default_user_uuid = 'u1' WHERE uuid = 'c2';
        RAISE EXCEPTION 'Duplicate My Items collection accepted';
    EXCEPTION WHEN unique_violation THEN NULL;
    END;
    BEGIN
        UPDATE users_organizations SET manage_users = NULL;
        RAISE EXCEPTION 'Null permission accepted';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    INSERT INTO sends_otp VALUES ('protected', 'test@example.invalid', 'code', now(), now(), now());
    DELETE FROM sends WHERE uuid = 'protected';
    ASSERT NOT EXISTS (SELECT FROM sends_otp);
END $$;
