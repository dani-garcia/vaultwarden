ALTER TABLE users_organizations
    ADD COLUMN invited_email VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT '';
