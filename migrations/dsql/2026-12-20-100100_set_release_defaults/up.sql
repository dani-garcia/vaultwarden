ALTER TABLE sso_users
    ALTER COLUMN created_at SET DEFAULT now();

ALTER TABLE users_collections
    ALTER COLUMN manage SET DEFAULT FALSE;

ALTER TABLE collections_groups
    ALTER COLUMN manage SET DEFAULT FALSE;

ALTER TABLE sends
    ALTER COLUMN auth_type SET DEFAULT 2;

ALTER TABLE users_organizations
    ALTER COLUMN manage_users SET DEFAULT FALSE,
    ALTER COLUMN manage_groups SET DEFAULT FALSE,
    ALTER COLUMN manage_policies SET DEFAULT FALSE,
    ALTER COLUMN create_new_collections SET DEFAULT FALSE,
    ALTER COLUMN edit_any_collection SET DEFAULT FALSE,
    ALTER COLUMN delete_any_collection SET DEFAULT FALSE,
    ALTER COLUMN access_event_logs SET DEFAULT FALSE,
    ALTER COLUMN access_import_export SET DEFAULT FALSE,
    ALTER COLUMN access_reports SET DEFAULT FALSE,
    ALTER COLUMN manage_reset_password SET DEFAULT FALSE;
