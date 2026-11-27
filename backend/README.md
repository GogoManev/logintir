# Authentication

Accounts are provisioned by an operator directly in PostgreSQL. Email addresses must be trimmed and lowercase. Passwords must be at most 72 bytes in UTF-8 (not necessarily 72 characters); reject longer passwords before generating a hash, because bcrypt truncates input beyond that limit. Choose a strong password and enter it interactively; do not put it in a shell command or SQL history.

Generate a bcrypt hash with cost 12 using Apache `htpasswd`:

```sh
htpasswd -nBC 12 account
```

Copy the hash after `account:`. If you use the project's running Compose database, open `psql` from the `backend` directory:

```sh
docker compose exec postgres psql -U myuser -d mydatabase
```

Insert the account in the database the backend uses. Use `psql` variables to keep the hash and email out of SQL history:

```sql
\prompt 'Normalized email: ' email
\prompt 'Bcrypt hash: ' password_hash
INSERT INTO app_users (id, email, password_hash)
VALUES (gen_random_uuid(), lower(btrim(:'email')), :'password_hash');
\unset password_hash
```

The application uses secure session cookies by default. For local HTTP development only, activate the `local` Spring profile (for example, `SPRING_PROFILES_ACTIVE=local`).

Clients should fetch `GET /api/auth/csrf` before posting form-encoded credentials to `/api/auth/login`, sending the returned token in the returned header. Fetch a fresh token after login and logout, since authentication changes clear the previous token. `/api/auth/me` and Actuator endpoints require authentication.

## Local API documentation

With the `local` profile active, open `/swagger-ui.html` on the backend origin. The OpenAPI specification is also available at `/v3/api-docs` (JSON) and `/v3/api-docs.yaml` (YAML).

Provision an account using the steps above. In Swagger UI, execute `GET /api/auth/csrf` and paste the returned `token` into the `X-CSRF-TOKEN` field of `POST /api/auth/login`. Enter the account email and the original password you used to generate its hash. A successful login returns `204`, and the browser sends the session cookie when you execute `GET /api/auth/me`. Fetch a fresh CSRF token before executing `POST /api/auth/logout`.

On login, `401 Invalid credentials` means the email or password failed authentication. Check that the account was inserted into the database the backend uses and that you entered the original password. `403 Access denied` indicates a missing or invalid CSRF token. Fetch a token and submit it from the same Swagger UI session.
