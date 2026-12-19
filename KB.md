# Knowledge Base

## KB-001: IDCS JWKS and non-email SSO subjects

ID tokens are verified using the IDCS JWKS, trusted issuer and audience before
provisioning. UserInfo is accepted only when its subject matches the verified
token. When no email-like claim is available, a deterministic SHA-256 subject
identifier at `idcs.local` satisfies the local email schema; it is not a real
mailbox. Existing accounts are looked up by email. Inactive users are denied.
Use synthetic subjects when testing; never publish tokens or identity data.

## KB-002: Dialect-aware is_active upsert

SSO inserts bind `is_active` with `ActiveFlag("users")`. This accommodates the
configured PostgreSQL boolean or legacy integer flag as well as SQLite and Oracle
semantics. Run `python3 -m pytest -q tests/test_postgres_boolean_queries.py` to
exercise dialect compilation and SQLite-backed behavior. These tests do not prove
a live database connection.

## KB-003: OCTO_PLATFORM_STATUS_TARGETS

`OCTO_PLATFORM_STATUS_TARGETS` accepts comma-separated `name=url` overrides.
An empty value for a named service disables its probe. Optional workshop services
are disabled by default; the default CRM target uses its documented service port
80. A probe response indicates reachability, not end-to-end service acceptance.
Run `python3 -m pytest -q tests/test_platform_status.py` for local checks.
