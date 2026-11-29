# Authentication

The application uses secure session cookies by default. For local HTTP development, activate the `local` Spring profile with `SPRING_PROFILES_ACTIVE=local`.

## Register, log in, and log out

1. Call `GET /api/auth/csrf` and keep the session cookie.
2. In the same session, call `POST /api/auth/register` with the returned `token` in the `X-CSRF-TOKEN` header. Send `email` and `password` in a JSON body. The endpoint normalizes the email to lowercase and accepts passwords up to 72 UTF-8 bytes. It returns `201` with the new account ID and email, `400` for invalid input, `403` for a missing or invalid token, or `409` for a duplicate email.
3. Call `POST /api/auth/login` with form-encoded `email` and `password`. It returns `204` and establishes the authenticated session, or `401` if the credentials are invalid. Call `GET /api/auth/me` in that session to verify the login.
4. Call `POST /api/auth/logout` to end the session. It returns `204`.

Same-origin login and logout, including calls from Swagger UI, work without a CSRF token. Direct clients such as `curl` can also omit the token for those two requests. Fetch a fresh token if you need to register after a login or logout.

## Local API documentation

With the `local` profile active, open `/swagger-ui.html` on the backend origin. The OpenAPI specification is available at `/v3/api-docs` (JSON) and `/v3/api-docs.yaml` (YAML).

Use **Try it out** for each operation. Paste `token` from the CSRF response into the registration header field and enter the email and password in the JSON editor. The browser handles the session cookie for all requests on the same origin.

## Manual account provisioning

Operators can also provision accounts directly in PostgreSQL. Email addresses must be trimmed and lowercase. Passwords must be at most 72 bytes in UTF-8. Choose a strong password and enter it interactively to keep it out of shell and SQL history.

Generate a bcrypt hash with cost 12 using Apache `htpasswd`.

```sh
htpasswd -nBC 12 account
```

Copy the hash after `account:`. If you use the project's running Compose database, run this command from the `backend` directory to open `psql`.

```sh
docker compose exec postgres psql -U myuser -d mydatabase
```

Insert the account in the database the backend uses. The `psql` prompts below keep the hash and email out of SQL history.

```sql
\prompt 'Normalized email: ' email
\prompt 'Bcrypt hash: ' password_hash
INSERT INTO app_users (id, email, password_hash)
VALUES (gen_random_uuid(), lower(btrim(:'email')), :'password_hash');
\unset password_hash
```
