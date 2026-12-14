# HANDOFF: octo-drone-shop

Updated: 2026-12-14 from `main` at `83b1009c8135bb93b2429744a0fd55ba6fec7969`. Facts below were read from the repo and GitHub on that date; anything not found is marked unknown.

## Purpose
- OCTO Drone Shop - Demo e-commerce app with OCI observability
- Repo: adibirzu/octo-drone-shop (public); default branch `main`.

## Done
- Latest commit on `main`: 2026-12-10 fix(sso): use dialect-aware active flag parameter for user upsert on PostgreSQL (OCD-840) (#50)
- Recent history:
  - 83b1009 2026-12-10 fix(sso): use dialect-aware active flag parameter for user upsert on PostgreSQL (OCD-840) (#50)
  - fccae68 2026-12-10 fix(sso,status): support IDCS userinfo email fallback and OKE platform status targets (OCD-840) (#49)
  - 644659a 2026-12-10 fix(csp): remove inline event handlers (#48)
  - 2b92cc3 2026-12-10 feat(deploy): delegate ARM builds to working-tenant builder with PQC SSH (OCD-840) (#47)
  - 6dd7fc8 2026-12-10 fix(k8s): harden service containers (OCD-840) (#46)

## Next
1. Review and land or close the 15 open PR(s) listed below.

## Branch and PR
- Base: `main` at `83b1009c8135bb93b2429744a0fd55ba6fec7969`.
- Open PRs:
  - #51 chore(deps): bump the minor-and-patch group across 1 directory with 18 updates (`dependabot/pip/minor-and-patch-3389e6a1d7`) https://github.com/adibirzu/octo-drone-shop/pull/51
  - #42 chore(deps-dev): bump @types/node from 25.9.1 to 26.6.11 (`dependabot/npm_and_yarn/types/node-26.6.11`) https://github.com/adibirzu/octo-drone-shop/pull/42
  - #41 chore(deps-dev): bump @playwright/test from 1.60.0 to 1.65.2 in the minor-and-patch group across 1 directory (`dependabot/npm_and_yarn/minor-and-patch-4235aa6bed`) https://github.com/adibirzu/octo-drone-shop/pull/41
  - #39 chore(deps-dev): update playwright requirement from <2.0,>=1.59.0 to >=1.65.2,<2.0 (`dependabot/pip/playwright-gte-1.65.2-and-lt-2.0`) https://github.com/adibirzu/octo-drone-shop/pull/39
  - #37 chore(deps): bump the minor-and-patch group across 1 directory with 6 updates (`dependabot/go_modules/services/workflow-gateway/minor-and-patch-d54a14a742`) https://github.com/adibirzu/octo-drone-shop/pull/37
  - #31 chore(deps-dev): bump typescript from 6.0.3 to 7.0.2 (`dependabot/npm_and_yarn/typescript-7.0.2`) https://github.com/adibirzu/octo-drone-shop/pull/31
  - #30 chore(deps-dev): update pytest-asyncio requirement from <2.0,>=1.3.0 to >=1.5.0,<2.0 (`dependabot/pip/pytest-asyncio-gte-1.5.0-and-lt-2.0`) https://github.com/adibirzu/octo-drone-shop/pull/30
  - #28 chore(deps): update redis requirement from <8.0,>=7.4.0 to >=8.2.0,<9.0 (`dependabot/pip/redis-gte-8.2.0-and-lt-9.0`) https://github.com/adibirzu/octo-drone-shop/pull/28
  - #24 chore(deps-dev): update pytest-mock requirement from <4.0,>=3.15.1 to >=3.17.0,<4.0 (`dependabot/pip/pytest-mock-gte-3.17.0-and-lt-4.0`) https://github.com/adibirzu/octo-drone-shop/pull/24
  - #22 chore(deps): bump actions/upload-pages-artifact from 3 to 5 (`dependabot/github_actions/actions/upload-pages-artifact-5`) https://github.com/adibirzu/octo-drone-shop/pull/22
  - #21 chore(deps): bump hashicorp/setup-terraform from 3 to 4 (`dependabot/github_actions/hashicorp/setup-terraform-4`) https://github.com/adibirzu/octo-drone-shop/pull/21
  - #20 chore(deps): bump aquasecurity/trivy-action from 0.24.0 to 0.36.0 (`dependabot/github_actions/aquasecurity/trivy-action-0.36.0`) https://github.com/adibirzu/octo-drone-shop/pull/20
  - #19 chore(deps): bump actions/setup-node from 4 to 7 (`dependabot/github_actions/actions/setup-node-7`) https://github.com/adibirzu/octo-drone-shop/pull/19
  - #18 chore(deps): bump golang from 1.25 to 1.27 in /services/workflow-gateway (`dependabot/docker/services/workflow-gateway/golang-1.27`) https://github.com/adibirzu/octo-drone-shop/pull/18
  - #17 chore(deps): bump actions/deploy-pages from 4 to 5 (`dependabot/github_actions/actions/deploy-pages-5`) https://github.com/adibirzu/octo-drone-shop/pull/17
- Open issues (up to 10):
  - none

## Resume
```sh
git clone https://github.com/adibirzu/octo-drone-shop.git && cd octo-drone-shop
npm ci
python3 -m pytest
```
- CI workflows: docs.yml, mkdocs-deploy.yml, security-gates.yml.

## Do not repeat
- unknown: no record of failed attempts or already-green checks was found in the repo.

## Model or lane
- Follow fleet policy: the author and the reviewer come from different model families; Adi decides merges and deploys.
- Repo-specific model rules: unknown (no AGENTS.md or CLAUDE.md).

## Pointers
- Status owner: unknown.
- Other state files present: none.
- Re-check with `python3 -I tools/hl-handoff-audit.py --check --repo .` from harness-library.
