# HANDOVER.md - adibirzu/octo-drone-shop

## 2026-12-07 status snapshot

Verified against origin/main at `aa00fdb05314` on 2026-12-07.

## Development workflow

Start from a fresh checkout of `main`. Follow the repository's validation instructions and submit changes for review. Use synthetic data for examples and live validation.

## Authoritative files

| File | Purpose |
| --- | --- |
| [README.md](README.md) | Project overview |
| [docs/install-guide.md](docs/install-guide.md) | Install sequence and `/ready` verification |
| [docs/local-ci-gate.md](docs/local-ci-gate.md) | Local verification |
| [docs/api-error-contracts.md](docs/api-error-contracts.md) | API error responses |
| [docs/technical-architecture.md](docs/technical-architecture.md) | Application boundaries |

## Recently landed on main

- #40 hardened out-of-box Shop readiness.
- #36 added dependency-update test coverage.
- #15 tightened readiness and write authorization.

## Currently open PRs

Open at verification time. The list shows recent dependency updates.

- [#43](https://github.com/adibirzu/octo-drone-shop/pull/43), [#42](https://github.com/adibirzu/octo-drone-shop/pull/42), [#41](https://github.com/adibirzu/octo-drone-shop/pull/41), [#39](https://github.com/adibirzu/octo-drone-shop/pull/39), [#37](https://github.com/adibirzu/octo-drone-shop/pull/37), [#31](https://github.com/adibirzu/octo-drone-shop/pull/31), [#30](https://github.com/adibirzu/octo-drone-shop/pull/30).

## What remains to be done

- Verify the ready and live endpoints and run a synthetic checkout after installation.
- Review dependency updates against the Python and frontend test suites.

## 2026-12-10 status snapshot

- The Kubernetes security-context branch was rebased onto main at `a6a44a9` (#45), following #40. Its manifest checks are local evidence only; a deployed workload and writable runtime paths still require verification in an authorized environment.
- The 2026-11-23 S1 validation report recorded 257 root tests and 68 focused SSO/PostgreSQL tests passing at its then-current base. Database checks used synthetic sessions or SQLite; they did not verify a live PostgreSQL or Oracle connection. Those counts are historical, not current acceptance.
- S1 identified selective legacy follow-ups, including walletless connection options, generic configuration aliases and a dynamic backend label. Compare them with current main before implementing; do not replay the legacy branch wholesale or replace existing secret precedence and portable SQL behavior. The readiness 503 and metadata probe findings have since been addressed on main.
- The S1 dependency audit, documentation build and offline gateway verification failed or were unavailable at that time. Re-run the current local gate for present results; a source inventory or local health smoke does not establish provider verification or release acceptance.
- Legacy dirty workspace changes and identifier-bearing history remain outside this branch's scope. Preserve them and perform a separate privacy review before sharing any historical content.

## 2026-12-11 Spec 6 working branch

- SSO supports subject-only IDCS profiles with a stable synthetic local address,
  distinct generated usernames and inactive-account denial. Focused tests use
  signed synthetic tokens, bound UserInfo and SQLite-backed persistence.
- CRM status defaults to the documented Kubernetes service port 80. Override
  probes with `OCTO_PLATFORM_STATUS_TARGETS`; see [KB.md](KB.md).
- Local KAG lookup and verification instructions are in [AGENTS.md](AGENTS.md).
  Local tests do not establish live IDCS, database, deployment or release acceptance.

## 2026-12-18 status snapshot

- Main at `237505b` passed root pytest locally: 432 passed, 1 skipped. This is local test evidence, not provider or release acceptance.
- PR #57 adds IDCS SSO changes and this KB; PR #58 repairs hosted security-gate configuration. At the time, both awaited independent review and full runner verification.
- PR #52 was closed as superseded by this handover. Review current GitHub state before taking action on dependency updates.
- The full local gate was unavailable in the restricted worker: nested Seatbelt returned `sandbox_apply: Operation not permitted`, and the documented TFLint and Semgrep rule prerequisites were absent. Run the gate on an equipped runner.
- `npm run test:e2e:health` contacts configured Shop and CRM endpoints, and `scripts/demo/cap_smoke.sh` invokes live HTTP and kubectl; neither is an offline gate.
