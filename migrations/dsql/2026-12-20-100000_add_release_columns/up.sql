ALTER TABLE sso_auth
    ADD COLUMN IF NOT EXISTS code_response_error TEXT;

ALTER TABLE sso_users
    ADD COLUMN IF NOT EXISTS created_at TIMESTAMP;

ALTER TABLE devices
    ADD COLUMN IF NOT EXISTS encrypted_private_key TEXT,
    ADD COLUMN IF NOT EXISTS encrypted_public_key TEXT,
    ADD COLUMN IF NOT EXISTS encrypted_user_key TEXT;

ALTER TABLE sends
    ADD COLUMN IF NOT EXISTS auth_type INTEGER,
    ADD COLUMN IF NOT EXISTS emails TEXT;

ALTER TABLE collections
    ADD COLUMN IF NOT EXISTS default_user_uuid TEXT,
    ADD COLUMN IF NOT EXISTS default_user_collection_email TEXT;

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS signed_public_key TEXT,
    ADD COLUMN IF NOT EXISTS security_state TEXT,
    ADD COLUMN IF NOT EXISTS security_version INTEGER,
    ADD COLUMN IF NOT EXISTS v2_upgrade_token TEXT;

ALTER TABLE users_organizations
    ADD COLUMN IF NOT EXISTS manage_users BOOLEAN,
    ADD COLUMN IF NOT EXISTS manage_groups BOOLEAN,
    ADD COLUMN IF NOT EXISTS manage_policies BOOLEAN,
    ADD COLUMN IF NOT EXISTS create_new_collections BOOLEAN,
    ADD COLUMN IF NOT EXISTS edit_any_collection BOOLEAN,
    ADD COLUMN IF NOT EXISTS delete_any_collection BOOLEAN,
    ADD COLUMN IF NOT EXISTS access_event_logs BOOLEAN,
    ADD COLUMN IF NOT EXISTS access_import_export BOOLEAN,
    ADD COLUMN IF NOT EXISTS access_reports BOOLEAN,
    ADD COLUMN IF NOT EXISTS manage_reset_password BOOLEAN,
    ADD COLUMN IF NOT EXISTS v2_upgrade_token TEXT;

ALTER TABLE event
    ADD COLUMN IF NOT EXISTS send_uuid CHAR(36);

ALTER TABLE organizations
    ADD COLUMN IF NOT EXISTS key_id TEXT;

CREATE TABLE IF NOT EXISTS sends_otp (
    send_uuid       TEXT NOT NULL   REFERENCES sends(uuid) ON DELETE CASCADE ON UPDATE CASCADE,
    email           TEXT NOT NULL,
    code            TEXT NOT NULL,

    creation_date     TIMESTAMP NOT NULL,
    revision_date     TIMESTAMP NOT NULL,
    expiration_date   TIMESTAMP NOT NULL,

    PRIMARY KEY(send_uuid, email)
);

CREATE TABLE IF NOT EXISTS user_signature_key_pairs (
    uuid                CHAR(36) NOT NULL PRIMARY KEY,
    user_uuid           CHAR(36) NOT NULL UNIQUE REFERENCES users (uuid) ON DELETE CASCADE,
    signature_algorithm INTEGER  NOT NULL, -- 0 = ed25519, 1 = mldsa44
    signing_key         TEXT     NOT NULL,
    verifying_key       TEXT     NOT NULL,
    created_at          TIMESTAMP NOT NULL,
    updated_at          TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS webauthn_credentials (
    uuid                     CHAR(36)  NOT NULL PRIMARY KEY,
    user_uuid                CHAR(36)  NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    name                     TEXT      NOT NULL,
    credential_id            TEXT      NOT NULL,
    credential               TEXT      NOT NULL,
    supports_prf             BOOLEAN   NOT NULL,
    encrypted_user_key       TEXT,
    encrypted_public_key     TEXT,
    encrypted_private_key    TEXT,
    last_challenge_issued_at BIGINT,
    created_at               TIMESTAMP NOT NULL,
    updated_at               TIMESTAMP NOT NULL,
    UNIQUE (user_uuid, credential_id)
);
