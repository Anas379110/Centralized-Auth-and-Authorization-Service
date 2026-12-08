# Centralized Authentication & Authorization Microservice
Category: Backend

A standalone, multi-tenant authentication and authorization service: OAuth2 Authorization Code flow with PKCE, short-lived JWT access tokens, rotating refresh tokens, role-based and attribute-based access decisions, brute-force protection and an audit log.

## What is built (in `web/`)
- **Multi-tenant**: every user, client, role and token belongs to a tenant; a user of one tenant cannot sign in to another, and a resource from another tenant is always denied.
- **OAuth2 Authorization Code + PKCE (S256)**: `GET/POST /oauth/authorize` (login form, exact-match redirect URIs, one-time codes that expire in 2 minutes) and `POST /oauth/token`.
- **Tokens**: HS256 JWT access tokens (10 minutes) carrying tenant, role, department and permissions; refresh tokens are stored hashed, rotated on every use, and reuse of an old one revokes the whole session family.
- **RBAC + ABAC**: roles map to permissions per tenant; `POST /api/authorize/check` decides a permission for a resource, with attribute rules (`...:own` needs the subject to own the resource, `...:department` needs the same department, `*` for admins).
- **Brute-force protection**: after N failed sign-ins (default 5) the account is locked for 15 minutes, even for the right password.
- **Audit log**: sign-ins, failures, locks, token issue/refresh/reuse, authorization decisions and admin changes, read through `GET /api/audit`.
- **Admin API** (header `X-Admin-Token`): create tenants, users, OAuth clients (public, PKCE) and role permissions.
- Passwords are hashed with scrypt; codes and refresh tokens are stored as SHA-256 hashes.

## Honest limits
- This is a **separate implementation in Python (FastAPI + SQLAlchemy)**, not the ASP.NET Core / SQL Server / Redis / Serilog / xUnit stack named in the original description. The database is PostgreSQL (Neon in the hosted instance); there is no Redis cache and no confidential-client secrets (clients are public, PKCE only).
- JWTs are signed with a shared secret (HS256); there is no JWKS endpoint, so resource servers call `/api/authorize/check` or share the secret.
- Rate limiting is per account (lockout), not per IP.
- The claim of serving 8+ internal systems in the project description is not demonstrated by this repository.

## Run locally
```bash
cd web
pip install -r requirements.txt -r requirements-dev.txt
python -m pytest -q tests          # 10 tests, SQLite by default
ADMIN_TOKEN=change-me uvicorn app.main:app --port 8000
```
`web/main.py` is a small launcher that re-exports the ASGI app for hosts that run `uvicorn main:app` (the SnapDeploy zip deploy uses it).
Set `DATABASE_URL` for PostgreSQL (`postgresql://...`). Docker: `docker build -t auth-service web && docker run -p 8000:8000 -e ADMIN_TOKEN=... -e DATABASE_URL=... auth-service`.

## Tests and CI
GitHub Actions runs the same 10 tests on SQLite and on PostgreSQL, then builds the Docker image, runs it next to a PostgreSQL container and calls it (health, admin token required, tenant creation).

## Documents
[ARCHITECTURE.md](./ARCHITECTURE.md) · [DECISIONS.md](./DECISIONS.md) · [TECHSTACK.md](./TECHSTACK.md) (describes the original design; see the limits above for what this repository implements).
