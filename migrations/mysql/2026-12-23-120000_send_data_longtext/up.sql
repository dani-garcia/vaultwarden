-- An Item Send keeps a whole vault item in `data`, up to 500,000 characters, so the 64 KiB of TEXT is too small.
-- See `2026-10-08-120000_cipher_data_longtext`.
ALTER TABLE sends MODIFY data LONGTEXT NOT NULL;
