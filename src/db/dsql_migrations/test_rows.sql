-- More than one batch of users, memberships and grants.
INSERT INTO users (uuid, created_at, updated_at, email, name, password_hash, salt,
                   password_iterations, akey, security_stamp, equivalent_domains, excluded_globals, key_id)
SELECT 'u' || i, now(), now(), i || '@example.invalid', 'user', '', '', 1, '', '', '', '', 'stale'
FROM generate_series(1, 201) i;

INSERT INTO sso_users (user_uuid, identifier) VALUES ('u1', 'subject');
INSERT INTO organizations (uuid, name, billing_email) VALUES ('org', 'org', 'org@example.invalid');
INSERT INTO users_organizations (uuid, user_uuid, org_uuid, access_all, akey, status, atype)
SELECT 'm' || uuid, uuid, 'org', FALSE, '', 2, 2 FROM users;
INSERT INTO collections (uuid, org_uuid, name) VALUES ('c1', 'org', 'first'), ('c2', 'org', 'second');
INSERT INTO users_collections (user_uuid, collection_uuid, manage)
SELECT uuid, 'c1', CASE WHEN uuid = 'u1' THEN TRUE END FROM users;
INSERT INTO groups (uuid, organizations_uuid, name, access_all, creation_date, revision_date)
VALUES ('group', 'org', 'test', FALSE, now(), now());
INSERT INTO collections_groups (collections_uuid, groups_uuid, read_only, hide_passwords)
VALUES ('c1', 'group', FALSE, FALSE);
INSERT INTO org_policies (uuid, org_uuid, atype, enabled, data, revision_date)
VALUES ('policy', 'org', 1, TRUE, '{}', NULL);

INSERT INTO sends (uuid, user_uuid, name, atype, data, akey, password_hash, access_count,
                   creation_date, revision_date, deletion_date, disabled, hide_email)
VALUES ('protected', 'u1', 'protected', 0, '', '', 'hash', 0, now(), now(), now(), FALSE, TRUE),
       ('open', 'u1', 'open', 0, '', '', NULL, 0, now(), now(), now(), FALSE, NULL),
       ('ownerless', NULL, 'ownerless', 0, '', '', NULL, 0, now(), now(), now(), FALSE, FALSE);
