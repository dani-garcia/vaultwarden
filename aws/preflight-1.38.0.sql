-- Read-only, for the 1.37.5 schema before the first upgrade attempt.
-- Capture counts only. Resolve unexpected results before proceeding.
SELECT version FROM __diesel_schema_migrations ORDER BY version;
SELECT count(*) AS users, count(key_id) AS key_ids_to_reset FROM users;
SELECT count(*) AS sends,
       count(*) FILTER (WHERE user_uuid IS NULL) AS ownerless_to_delete,
       count(organization_uuid) AS organization_links_to_drop,
       count(*) FILTER (WHERE user_uuid IS NOT NULL AND password_hash IS NOT NULL) AS protected_to_keep,
       count(*) FILTER (WHERE user_uuid IS NOT NULL AND password_hash IS NULL) AS open_to_keep
FROM sends;
SELECT count(*) AS memberships FROM users_organizations;
SELECT count(*) AS ciphers FROM ciphers;
SELECT count(*) AS attachments FROM attachments;

-- Every result below must be zero. No automatic orphan deletion.
SELECT 'archives.cipher_uuid' AS reference, count(*) AS orphans
FROM archives c LEFT JOIN ciphers p ON c.cipher_uuid = p.uuid
WHERE c.cipher_uuid IS NOT NULL AND p.uuid IS NULL
UNION ALL
SELECT 'archives.user_uuid' AS reference, count(*) AS orphans
FROM archives c LEFT JOIN users p ON c.user_uuid = p.uuid
WHERE c.user_uuid IS NOT NULL AND p.uuid IS NULL
UNION ALL
SELECT 'attachments.cipher_uuid' AS reference, count(*) AS orphans
FROM attachments c LEFT JOIN ciphers p ON c.cipher_uuid = p.uuid
WHERE c.cipher_uuid IS NOT NULL AND p.uuid IS NULL
UNION ALL
SELECT 'auth_requests.organization_uuid' AS reference, count(*) AS orphans
FROM auth_requests c LEFT JOIN organizations p ON c.organization_uuid = p.uuid
WHERE c.organization_uuid IS NOT NULL AND p.uuid IS NULL
UNION ALL
SELECT 'auth_requests.user_uuid' AS reference, count(*) AS orphans
FROM auth_requests c LEFT JOIN users p ON c.user_uuid = p.uuid
WHERE c.user_uuid IS NOT NULL AND p.uuid IS NULL
UNION ALL
SELECT 'ciphers.organization_uuid' AS reference, count(*) AS orphans
FROM ciphers c LEFT JOIN organizations p ON c.organization_uuid = p.uuid
WHERE c.organization_uuid IS NOT NULL AND p.uuid IS NULL
UNION ALL
SELECT 'ciphers.user_uuid' AS reference, count(*) AS orphans
FROM ciphers c LEFT JOIN users p ON c.user_uuid = p.uuid
WHERE c.user_uuid IS NOT NULL AND p.uuid IS NULL
UNION ALL
SELECT 'ciphers_collections.cipher_uuid' AS reference, count(*) AS orphans
FROM ciphers_collections c LEFT JOIN ciphers p ON c.cipher_uuid = p.uuid
WHERE c.cipher_uuid IS NOT NULL AND p.uuid IS NULL
UNION ALL
SELECT 'ciphers_collections.collection_uuid' AS reference, count(*) AS orphans
FROM ciphers_collections c LEFT JOIN collections p ON c.collection_uuid = p.uuid
WHERE c.collection_uuid IS NOT NULL AND p.uuid IS NULL
UNION ALL
SELECT 'collections.org_uuid' AS reference, count(*) AS orphans
FROM collections c LEFT JOIN organizations p ON c.org_uuid = p.uuid
WHERE c.org_uuid IS NOT NULL AND p.uuid IS NULL
UNION ALL
SELECT 'collections_groups.collections_uuid' AS reference, count(*) AS orphans
FROM collections_groups c LEFT JOIN collections p ON c.collections_uuid = p.uuid
WHERE c.collections_uuid IS NOT NULL AND p.uuid IS NULL
UNION ALL
SELECT 'collections_groups.groups_uuid' AS reference, count(*) AS orphans
FROM collections_groups c LEFT JOIN groups p ON c.groups_uuid = p.uuid
WHERE c.groups_uuid IS NOT NULL AND p.uuid IS NULL
UNION ALL
SELECT 'devices.user_uuid' AS reference, count(*) AS orphans
FROM devices c LEFT JOIN users p ON c.user_uuid = p.uuid
WHERE c.user_uuid IS NOT NULL AND p.uuid IS NULL
UNION ALL
SELECT 'emergency_access.grantee_uuid' AS reference, count(*) AS orphans
FROM emergency_access c LEFT JOIN users p ON c.grantee_uuid = p.uuid
WHERE c.grantee_uuid IS NOT NULL AND p.uuid IS NULL
UNION ALL
SELECT 'emergency_access.grantor_uuid' AS reference, count(*) AS orphans
FROM emergency_access c LEFT JOIN users p ON c.grantor_uuid = p.uuid
WHERE c.grantor_uuid IS NOT NULL AND p.uuid IS NULL
UNION ALL
SELECT 'favorites.cipher_uuid' AS reference, count(*) AS orphans
FROM favorites c LEFT JOIN ciphers p ON c.cipher_uuid = p.uuid
WHERE c.cipher_uuid IS NOT NULL AND p.uuid IS NULL
UNION ALL
SELECT 'favorites.user_uuid' AS reference, count(*) AS orphans
FROM favorites c LEFT JOIN users p ON c.user_uuid = p.uuid
WHERE c.user_uuid IS NOT NULL AND p.uuid IS NULL
UNION ALL
SELECT 'folders.user_uuid' AS reference, count(*) AS orphans
FROM folders c LEFT JOIN users p ON c.user_uuid = p.uuid
WHERE c.user_uuid IS NOT NULL AND p.uuid IS NULL
UNION ALL
SELECT 'folders_ciphers.cipher_uuid' AS reference, count(*) AS orphans
FROM folders_ciphers c LEFT JOIN ciphers p ON c.cipher_uuid = p.uuid
WHERE c.cipher_uuid IS NOT NULL AND p.uuid IS NULL
UNION ALL
SELECT 'folders_ciphers.folder_uuid' AS reference, count(*) AS orphans
FROM folders_ciphers c LEFT JOIN folders p ON c.folder_uuid = p.uuid
WHERE c.folder_uuid IS NOT NULL AND p.uuid IS NULL
UNION ALL
SELECT 'groups.organizations_uuid' AS reference, count(*) AS orphans
FROM groups c LEFT JOIN organizations p ON c.organizations_uuid = p.uuid
WHERE c.organizations_uuid IS NOT NULL AND p.uuid IS NULL
UNION ALL
SELECT 'groups_users.groups_uuid' AS reference, count(*) AS orphans
FROM groups_users c LEFT JOIN groups p ON c.groups_uuid = p.uuid
WHERE c.groups_uuid IS NOT NULL AND p.uuid IS NULL
UNION ALL
SELECT 'groups_users.users_organizations_uuid' AS reference, count(*) AS orphans
FROM groups_users c LEFT JOIN users_organizations p ON c.users_organizations_uuid = p.uuid
WHERE c.users_organizations_uuid IS NOT NULL AND p.uuid IS NULL
UNION ALL
SELECT 'org_policies.org_uuid' AS reference, count(*) AS orphans
FROM org_policies c LEFT JOIN organizations p ON c.org_uuid = p.uuid
WHERE c.org_uuid IS NOT NULL AND p.uuid IS NULL
UNION ALL
SELECT 'organization_api_key.org_uuid' AS reference, count(*) AS orphans
FROM organization_api_key c LEFT JOIN organizations p ON c.org_uuid = p.uuid
WHERE c.org_uuid IS NOT NULL AND p.uuid IS NULL
UNION ALL
SELECT 'sends.user_uuid' AS reference, count(*) AS orphans
FROM sends c LEFT JOIN users p ON c.user_uuid = p.uuid
WHERE c.user_uuid IS NOT NULL AND p.uuid IS NULL
UNION ALL
SELECT 'sso_users.user_uuid' AS reference, count(*) AS orphans
FROM sso_users c LEFT JOIN users p ON c.user_uuid = p.uuid
WHERE c.user_uuid IS NOT NULL AND p.uuid IS NULL
UNION ALL
SELECT 'twofactor.user_uuid' AS reference, count(*) AS orphans
FROM twofactor c LEFT JOIN users p ON c.user_uuid = p.uuid
WHERE c.user_uuid IS NOT NULL AND p.uuid IS NULL
UNION ALL
SELECT 'twofactor_incomplete.user_uuid' AS reference, count(*) AS orphans
FROM twofactor_incomplete c LEFT JOIN users p ON c.user_uuid = p.uuid
WHERE c.user_uuid IS NOT NULL AND p.uuid IS NULL
UNION ALL
SELECT 'users_collections.collection_uuid' AS reference, count(*) AS orphans
FROM users_collections c LEFT JOIN collections p ON c.collection_uuid = p.uuid
WHERE c.collection_uuid IS NOT NULL AND p.uuid IS NULL
UNION ALL
SELECT 'users_collections.user_uuid' AS reference, count(*) AS orphans
FROM users_collections c LEFT JOIN users p ON c.user_uuid = p.uuid
WHERE c.user_uuid IS NOT NULL AND p.uuid IS NULL
UNION ALL
SELECT 'users_organizations.org_uuid' AS reference, count(*) AS orphans
FROM users_organizations c LEFT JOIN organizations p ON c.org_uuid = p.uuid
WHERE c.org_uuid IS NOT NULL AND p.uuid IS NULL
UNION ALL
SELECT 'users_organizations.user_uuid' AS reference, count(*) AS orphans
FROM users_organizations c LEFT JOIN users p ON c.user_uuid = p.uuid
WHERE c.user_uuid IS NOT NULL AND p.uuid IS NULL;
