-- On MariaDB these indexes back the foreign keys created from the inline REFERENCES,
-- and dropping them is refused with error 1553 while the constraints are enforced.
SET FOREIGN_KEY_CHECKS = 0;

DROP INDEX idx_ciphers_user_uuid ON ciphers;
DROP INDEX idx_ciphers_organization_uuid ON ciphers;
DROP INDEX idx_attachments_cipher_uuid ON attachments;
DROP INDEX idx_folders_user_uuid ON folders;
DROP INDEX idx_folders_ciphers_folder_uuid ON folders_ciphers;
DROP INDEX idx_ciphers_collections_collection_uuid ON ciphers_collections;
DROP INDEX idx_favorites_cipher_uuid ON favorites;
DROP INDEX idx_devices_user_uuid ON devices;
DROP INDEX idx_users_collections_collection_uuid ON users_collections;
DROP INDEX idx_users_organizations_org_uuid ON users_organizations;
DROP INDEX idx_groups_organizations_uuid ON `groups`;
DROP INDEX idx_groups_users_users_organizations_uuid ON groups_users;
DROP INDEX idx_collections_groups_groups_uuid ON collections_groups;
DROP INDEX idx_event_org_uuid_event_date ON event;
DROP INDEX idx_event_cipher_uuid_event_date ON event;
DROP INDEX idx_event_event_date ON event;
DROP INDEX idx_sends_user_uuid ON sends;
DROP INDEX idx_auth_requests_user_uuid ON auth_requests;
DROP INDEX idx_emergency_access_grantor_uuid ON emergency_access;
DROP INDEX idx_emergency_access_grantee_uuid ON emergency_access;
DROP INDEX idx_event_send_uuid_event_date ON event;
DROP INDEX idx_organization_api_key_org_uuid ON organization_api_key;
