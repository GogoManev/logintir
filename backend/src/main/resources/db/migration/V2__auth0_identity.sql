ALTER TABLE app_users
    DROP COLUMN password_hash,
    DROP CONSTRAINT app_users_email_key,
    ADD COLUMN issuer VARCHAR(255) NOT NULL,
    ADD COLUMN subject VARCHAR(255) NOT NULL,
    ADD COLUMN created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    ADD CONSTRAINT app_users_identity_unique UNIQUE (issuer, subject);
