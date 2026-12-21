-- Read-only. Run before opening the new backend to traffic.
SELECT version FROM __diesel_schema_migrations ORDER BY version;
SELECT count(*) AS users, count(key_id) AS key_ids_after_reset FROM users;
SELECT count(*) AS sends,
       count(*) FILTER (WHERE password_hash IS NOT NULL AND auth_type = 1) AS protected,
       count(*) FILTER (WHERE password_hash IS NULL AND auth_type = 2) AS open,
       count(*) FILTER (WHERE hide_email IS NULL OR user_uuid IS NULL OR auth_type IS NULL) AS incomplete
FROM sends;
SELECT count(*) AS memberships,
       count(*) FILTER (WHERE manage_users OR manage_groups OR manage_policies OR create_new_collections
                        OR edit_any_collection OR delete_any_collection OR access_event_logs
                        OR access_import_export OR access_reports OR manage_reset_password) AS granted
FROM users_organizations;
SELECT count(*) AS ciphers FROM ciphers;
SELECT count(*) AS attachments FROM attachments;
SELECT contype, count(*) AS total, count(*) FILTER (WHERE NOT convalidated) AS invalid
FROM pg_constraint WHERE connamespace = current_schema()::regnamespace AND contype IN ('f', 'c')
GROUP BY contype;
SELECT indisvalid, indisunique, pg_get_indexdef(indexrelid)
FROM pg_index WHERE indexrelid = 'collections_default_user_uuid'::regclass;
