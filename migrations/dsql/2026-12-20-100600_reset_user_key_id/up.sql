UPDATE users SET key_id = NULL
WHERE uuid IN (SELECT uuid FROM users WHERE key_id IS NOT NULL LIMIT 100);
