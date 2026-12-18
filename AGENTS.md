# Project agent guidance

## Local KAG Lookup (DevVisualization)

Before investigation, query the local DevVisualization service at
`http://127.0.0.1:8000` with `PROJECT_NAME=octo-drone-shop-e2e`.
Resolve the project through `/api/kag/scopes`, query `/api/kag/graph-first`,
and check `/api/kag/kb`. Use bounded timeouts and continue with source inspection
if the service is slow or unavailable. Treat results as navigation, not proof.

## Security and operations

- Never put secrets, raw OCIDs, tenant IP addresses, or private credentials in
  project instructions, knowledge entries, logs, or shared artifacts.
- On ARM Macs, do not build `linux/amd64` images locally. Use an approved native
  builder for the target architecture.
- Do not deploy, push, merge, or alter cloud resources without explicit authority.

## Verification

- Python suite: `python3 -m pytest -q`.
- SSO and status: `python3 -m pytest -q tests/test_sso_issuer.py tests/test_postgres_boolean_queries.py tests/test_platform_status.py`.
- Full local gate and prerequisites: `docs/local-ci-gate.md`.
- Browser tests: `npm run test:e2e`; these require an appropriate running app.
- Keep local test evidence distinct from live provider and release acceptance.
