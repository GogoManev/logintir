# Authentication

Accounts are provisioned by an operator directly in PostgreSQL. Email addresses must be trimmed and lowercase. Passwords must be at most 72 bytes in UTF-8 (not necessarily 72 characters); reject longer passwords before generating a hash, because bcrypt truncates input beyond that limit. Choose a strong password and enter it interactively; do not put it in a shell command or SQL history.

Generate a bcrypt hash with cost 12 using Apache `htpasswd`:

```sh
htpasswd -nBC 12 account
```

Copy the hash after `account:` and insert the account using `psql` variables, so neither the hash nor the email needs to be placed in SQL history:

```sql
\prompt 'Normalized email: ' email
\prompt 'Bcrypt hash: ' password_hash
INSERT INTO app_users (id, email, password_hash)
VALUES (gen_random_uuid(), lower(btrim(:'email')), :'password_hash');
\unset password_hash
```

The application uses secure session cookies by default. For local HTTP development only, activate the `local` Spring profile (for example, `SPRING_PROFILES_ACTIVE=local`).

Clients should fetch `GET /api/auth/csrf` before posting form-encoded credentials to `/api/auth/login`, sending the returned token in the returned header. Fetch a fresh token after login and logout, since authentication changes clear the previous token. All other routes require authentication, including Actuator endpoints.
