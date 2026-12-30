ALTER TABLE sends ADD COLUMN auth_type INTEGER NOT NULL DEFAULT 2;
UPDATE sends SET auth_type = 1 WHERE password_hash is NOT NULL;

ALTER TABLE sends ADD COLUMN emails TEXT;

CREATE TABLE sends_otp (
    send_uuid       CHAR(36) NOT NULL,
    email           VARCHAR(255) NOT NULL,
    code            TEXT NOT NULL,

    creation_date     DATETIME NOT NULL,
    revision_date     DATETIME NOT NULL,
    expiration_date   DATETIME NOT NULL,

    PRIMARY KEY(send_uuid, email)
);

ALTER TABLE sends_otp ADD CONSTRAINT fk_send_uuid FOREIGN KEY (send_uuid) REFERENCES sends(uuid) ON DELETE CASCADE ON UPDATE CASCADE;

DELETE FROM sends where user_uuid IS NULL;
UPDATE sends SET hide_email = false WHERE hide_email IS NULL;

-- MySQL before 9.0 ignored the inline REFERENCES of `2021-03-11-190243_add_sends`, so the key may not exist
SELECT IFNULL(
    (SELECT CONCAT('ALTER TABLE sends DROP FOREIGN KEY `', CONSTRAINT_NAME, '`')
        FROM information_schema.key_column_usage
            WHERE TABLE_SCHEMA = DATABASE()
                AND TABLE_NAME = 'sends'
                AND COLUMN_NAME = 'organization_uuid'
                AND REFERENCED_TABLE_NAME IS NOT NULL
        LIMIT 1)
    ,'SELECT "info: FK on sends.organization_uuid does not exist."'
) INTO @drop_stmt;
PREPARE drop_stmt FROM @drop_stmt;
EXECUTE drop_stmt;
DEALLOCATE PREPARE drop_stmt;

ALTER TABLE sends DROP COLUMN organization_uuid;
ALTER TABLE sends MODIFY user_uuid CHAR(36) NOT NULL;
ALTER TABLE sends MODIFY hide_email BOOLEAN NOT NULL;
