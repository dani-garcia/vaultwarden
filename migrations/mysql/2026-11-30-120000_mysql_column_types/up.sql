-- Align the MySQL and MariaDB column types with SQLite and PostgreSQL. Changing a column's type rebuilds its table, so
-- each table gets one statement with all of its columns.
--
-- Timestamps: `DATETIME` and `TIMESTAMP` without a precision keep whole seconds, while SQLite and PostgreSQL keep
-- microseconds. A device created and saved again within the same second still looked new on its next login.
--
-- Text: the columns rows are looked up by (email addresses, SSO identifiers, Directory Connector ids, passkey credential
-- ids) compare exactly, as on SQLite and PostgreSQL, instead of following the database's default collation.

-- Email lookups lowercase the address they search for, so lowercase the stored ones (an email change keeps the address
-- as sent). IGNORE leaves an address as it is where its lowercase form already exists.
UPDATE IGNORE users SET email = LOWER(email);
UPDATE IGNORE invitations SET email = LOWER(email);
UPDATE emergency_access SET email = LOWER(email) WHERE email IS NOT NULL;

ALTER TABLE archives
    MODIFY archived_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6);

ALTER TABLE auth_requests
    MODIFY creation_date DATETIME(6) NOT NULL,
    MODIFY response_date DATETIME(6) NULL,
    MODIFY authentication_date DATETIME(6) NULL;

ALTER TABLE ciphers
    MODIFY created_at DATETIME(6) NOT NULL,
    MODIFY updated_at DATETIME(6) NOT NULL,
    MODIFY deleted_at DATETIME(6) NULL;

ALTER TABLE collections
    MODIFY external_id TEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NULL;

ALTER TABLE devices
    MODIFY created_at DATETIME(6) NOT NULL,
    MODIFY updated_at DATETIME(6) NOT NULL;

ALTER TABLE emergency_access
    MODIFY email VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NULL,
    MODIFY recovery_initiated_at DATETIME(6) NULL,
    MODIFY last_notification_at DATETIME(6) NULL,
    MODIFY updated_at DATETIME(6) NOT NULL,
    MODIFY created_at DATETIME(6) NOT NULL;

ALTER TABLE event
    MODIFY event_date DATETIME(6) NOT NULL;

ALTER TABLE folders
    MODIFY created_at DATETIME(6) NOT NULL,
    MODIFY updated_at DATETIME(6) NOT NULL;

ALTER TABLE `groups`
    MODIFY external_id VARCHAR(300) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NULL,
    MODIFY creation_date DATETIME(6) NOT NULL,
    MODIFY revision_date DATETIME(6) NOT NULL;

ALTER TABLE invitations
    MODIFY email VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL;

ALTER TABLE org_policies
    MODIFY revision_date DATETIME(6) NOT NULL DEFAULT '1970-01-01 00:00:00';

ALTER TABLE organization_api_key
    MODIFY revision_date DATETIME(6) NOT NULL;

ALTER TABLE sends
    MODIFY creation_date DATETIME(6) NOT NULL,
    MODIFY revision_date DATETIME(6) NOT NULL,
    MODIFY expiration_date DATETIME(6) NULL,
    MODIFY deletion_date DATETIME(6) NOT NULL;

ALTER TABLE sends_otp
    MODIFY email VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    MODIFY creation_date DATETIME(6) NOT NULL,
    MODIFY revision_date DATETIME(6) NOT NULL,
    MODIFY expiration_date DATETIME(6) NOT NULL;

ALTER TABLE sso_auth
    MODIFY created_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    MODIFY updated_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6);

ALTER TABLE sso_users
    MODIFY identifier VARCHAR(768) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    MODIFY created_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6);

ALTER TABLE twofactor_incomplete
    MODIFY login_time DATETIME(6) NOT NULL;

ALTER TABLE user_signature_key_pairs
    MODIFY created_at DATETIME(6) NOT NULL,
    MODIFY updated_at DATETIME(6) NOT NULL;

ALTER TABLE users
    MODIFY created_at DATETIME(6) NOT NULL,
    MODIFY updated_at DATETIME(6) NOT NULL,
    MODIFY email VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    MODIFY verified_at DATETIME(6) NULL,
    MODIFY last_verifying_at DATETIME(6) NULL;

ALTER TABLE users_organizations
    MODIFY external_id TEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NULL;

ALTER TABLE webauthn_credentials
    MODIFY credential_id VARCHAR(256) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
    MODIFY created_at DATETIME(6) NOT NULL,
    MODIFY updated_at DATETIME(6) NOT NULL;
