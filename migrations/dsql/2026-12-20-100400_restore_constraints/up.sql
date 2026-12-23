ALTER TABLE sso_users ADD CONSTRAINT sso_users_required_fields
    CHECK (created_at IS NOT NULL) NOT VALID;

ALTER TABLE users_collections ADD CONSTRAINT users_collections_required_fields
    CHECK (manage IS NOT NULL) NOT VALID;

ALTER TABLE collections_groups ADD CONSTRAINT collections_groups_required_fields
    CHECK (manage IS NOT NULL) NOT VALID;

ALTER TABLE org_policies ADD CONSTRAINT org_policies_required_fields
    CHECK (revision_date IS NOT NULL) NOT VALID;

ALTER TABLE sends ADD CONSTRAINT sends_required_fields
    CHECK (user_uuid IS NOT NULL AND
    auth_type IS NOT NULL AND
    hide_email IS NOT NULL) NOT VALID;

ALTER TABLE users_organizations ADD CONSTRAINT users_organizations_required_fields
    CHECK (manage_users IS NOT NULL AND
    manage_groups IS NOT NULL AND
    manage_policies IS NOT NULL AND
    create_new_collections IS NOT NULL AND
    edit_any_collection IS NOT NULL AND
    delete_any_collection IS NOT NULL AND
    access_event_logs IS NOT NULL AND
    access_import_export IS NOT NULL AND
    access_reports IS NOT NULL AND
    manage_reset_password IS NOT NULL) NOT VALID;

ALTER TABLE archives ADD CONSTRAINT archives_cipher_uuid_fkey
    FOREIGN KEY (cipher_uuid) REFERENCES ciphers(uuid) ON DELETE CASCADE NOT VALID;

ALTER TABLE archives ADD CONSTRAINT archives_user_uuid_fkey
    FOREIGN KEY (user_uuid) REFERENCES users(uuid) ON DELETE CASCADE NOT VALID;

ALTER TABLE attachments ADD CONSTRAINT attachments_cipher_uuid_fkey
    FOREIGN KEY (cipher_uuid) REFERENCES ciphers(uuid) NOT VALID;

ALTER TABLE auth_requests ADD CONSTRAINT auth_requests_organization_uuid_fkey
    FOREIGN KEY (organization_uuid) REFERENCES organizations(uuid) NOT VALID;

ALTER TABLE auth_requests ADD CONSTRAINT auth_requests_user_uuid_fkey
    FOREIGN KEY (user_uuid) REFERENCES users(uuid) NOT VALID;

ALTER TABLE ciphers ADD CONSTRAINT ciphers_organization_uuid_fkey
    FOREIGN KEY (organization_uuid) REFERENCES organizations(uuid) NOT VALID;

ALTER TABLE ciphers ADD CONSTRAINT ciphers_user_uuid_fkey
    FOREIGN KEY (user_uuid) REFERENCES users(uuid) NOT VALID;

ALTER TABLE ciphers_collections ADD CONSTRAINT ciphers_collections_cipher_uuid_fkey
    FOREIGN KEY (cipher_uuid) REFERENCES ciphers(uuid) NOT VALID;

ALTER TABLE ciphers_collections ADD CONSTRAINT ciphers_collections_collection_uuid_fkey
    FOREIGN KEY (collection_uuid) REFERENCES collections(uuid) NOT VALID;

ALTER TABLE collections ADD CONSTRAINT collections_org_uuid_fkey
    FOREIGN KEY (org_uuid) REFERENCES organizations(uuid) NOT VALID;

ALTER TABLE collections_groups ADD CONSTRAINT collections_groups_collections_uuid_fkey
    FOREIGN KEY (collections_uuid) REFERENCES collections(uuid) NOT VALID;

ALTER TABLE collections_groups ADD CONSTRAINT collections_groups_groups_uuid_fkey
    FOREIGN KEY (groups_uuid) REFERENCES groups(uuid) NOT VALID;

ALTER TABLE devices ADD CONSTRAINT devices_user_uuid_fkey
    FOREIGN KEY (user_uuid) REFERENCES users(uuid) NOT VALID;

ALTER TABLE emergency_access ADD CONSTRAINT emergency_access_grantee_uuid_fkey
    FOREIGN KEY (grantee_uuid) REFERENCES users(uuid) NOT VALID;

ALTER TABLE emergency_access ADD CONSTRAINT emergency_access_grantor_uuid_fkey
    FOREIGN KEY (grantor_uuid) REFERENCES users(uuid) NOT VALID;

ALTER TABLE favorites ADD CONSTRAINT favorites_cipher_uuid_fkey
    FOREIGN KEY (cipher_uuid) REFERENCES ciphers(uuid) NOT VALID;

ALTER TABLE favorites ADD CONSTRAINT favorites_user_uuid_fkey
    FOREIGN KEY (user_uuid) REFERENCES users(uuid) NOT VALID;

ALTER TABLE folders ADD CONSTRAINT folders_user_uuid_fkey
    FOREIGN KEY (user_uuid) REFERENCES users(uuid) NOT VALID;

ALTER TABLE folders_ciphers ADD CONSTRAINT folders_ciphers_cipher_uuid_fkey
    FOREIGN KEY (cipher_uuid) REFERENCES ciphers(uuid) NOT VALID;

ALTER TABLE folders_ciphers ADD CONSTRAINT folders_ciphers_folder_uuid_fkey
    FOREIGN KEY (folder_uuid) REFERENCES folders(uuid) NOT VALID;

ALTER TABLE groups ADD CONSTRAINT groups_organizations_uuid_fkey
    FOREIGN KEY (organizations_uuid) REFERENCES organizations(uuid) NOT VALID;

ALTER TABLE groups_users ADD CONSTRAINT groups_users_groups_uuid_fkey
    FOREIGN KEY (groups_uuid) REFERENCES groups(uuid) NOT VALID;

ALTER TABLE groups_users ADD CONSTRAINT groups_users_users_organizations_uuid_fkey
    FOREIGN KEY (users_organizations_uuid) REFERENCES users_organizations(uuid) NOT VALID;

ALTER TABLE org_policies ADD CONSTRAINT org_policies_org_uuid_fkey
    FOREIGN KEY (org_uuid) REFERENCES organizations(uuid) NOT VALID;

ALTER TABLE organization_api_key ADD CONSTRAINT organization_api_key_org_uuid_fkey
    FOREIGN KEY (org_uuid) REFERENCES organizations(uuid) NOT VALID;

ALTER TABLE sends ADD CONSTRAINT sends_user_uuid_fkey
    FOREIGN KEY (user_uuid) REFERENCES users(uuid) NOT VALID;

ALTER TABLE sso_users ADD CONSTRAINT sso_users_user_uuid_fkey
    FOREIGN KEY (user_uuid) REFERENCES users(uuid) ON UPDATE CASCADE ON DELETE CASCADE NOT VALID;

ALTER TABLE twofactor ADD CONSTRAINT twofactor_user_uuid_fkey
    FOREIGN KEY (user_uuid) REFERENCES users(uuid) NOT VALID;

ALTER TABLE twofactor_incomplete ADD CONSTRAINT twofactor_incomplete_user_uuid_fkey
    FOREIGN KEY (user_uuid) REFERENCES users(uuid) NOT VALID;

ALTER TABLE users_collections ADD CONSTRAINT users_collections_collection_uuid_fkey
    FOREIGN KEY (collection_uuid) REFERENCES collections(uuid) NOT VALID;

ALTER TABLE users_collections ADD CONSTRAINT users_collections_user_uuid_fkey
    FOREIGN KEY (user_uuid) REFERENCES users(uuid) NOT VALID;

ALTER TABLE users_organizations ADD CONSTRAINT users_organizations_org_uuid_fkey
    FOREIGN KEY (org_uuid) REFERENCES organizations(uuid) NOT VALID;

ALTER TABLE users_organizations ADD CONSTRAINT users_organizations_user_uuid_fkey
    FOREIGN KEY (user_uuid) REFERENCES users(uuid) NOT VALID;
