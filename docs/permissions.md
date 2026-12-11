---
title: Token Permissions
description: GitHub controls evaluated by the DevOps Shield v6 GitHub provider, the API each one reads, and the minimum read permission it needs
ms.date: 2026-12-11
ms.topic: reference
---

## How Permissions Affect Results

The DevOps Shield v6 scanner reads organization and repository settings through the GitHub REST and GraphQL APIs. Only the up-front organization access check (`GET /orgs/{org}`, then `GET /users/{org}`) stops the scan. Every other `401` or `403` is logged inside the container and skipped, so a token that lacks a permission produces a successful scan with fewer observations and no error. The scanner does not report how many calls it skipped.

> [!IMPORTANT]
> An absent observation is not evidence that a control is satisfied. Grant the permissions below before you rely on a clean result.

When the token cannot read anything the scanner evaluates, the scanner writes no report at all. The action treats that case as a failure and points here.

Source: static analysis of the DevOps Shield v6 GitHub provider at release `v6.0.374` and GitHub's [permissions required for fine-grained personal access tokens](https://docs.github.com/en/rest/authentication/permissions-required-for-fine-grained-personal-access-tokens) (checked 2026-12-11). The mapping has not been verified by a live scan yet; rows marked "Unassessed" need confirmation.

## Supported Tokens

| Token | Supported | Notes |
|---|---|---|
| GitHub App installation token | Yes (recommended) | Read-only permissions below. `GET /user/orgs` fails for installation tokens; the scanner logs it and continues because the organization is named explicitly. Tokens expire after one hour, so keep `timeout-minutes` at or below 55. |
| Fine-grained personal access token | Yes | Resource owner is the organization; repository access "All repositories". The organization may require approval. |
| Classic personal access token | Works, not recommended | Broad scopes; see [Classic Token Scopes](#classic-token-scopes). |
| Actions `GITHUB_TOKEN` | No | Scoped to one repository; it cannot read organization settings, members, secrets or other repositories. |

GitHub Enterprise Server and GHE.com data residency hosts are not supported: the scanner calls `https://api.github.com` only.

## Evaluated Controls

The default GitHub assignments evaluate 36 controls from four initiatives: `GH_Actions_BestPractices` (6), `GH_Organization_BestPractices` (8), `GH_Repository_BestPractices` (14) and `GH_Repository_DevSecOps_BestPractices` (8). Permission names are the fine-grained token names, which match GitHub App permission names.

| Data | API calls | Minimum read permission | Status | Controls |
|---|---|---|---|---|
| Organization settings | REST `GET /orgs/{org}` | Endpoint needs no permission, but policy fields (`two_factor_requirement_enabled`, `members_can_create_*`, `default_repository_permission`, `members_can_fork_private_repositories`, pages flags) are returned only to organization owners. Expected: Organization Administration (read) | Unassessed | DOS4010, DOS4015, DOS4025, DOS4030, DOS4035, DOS4040, DOS4210, DOS4510 |
| Actions policies | REST `GET /orgs/{org}/actions/permissions`, `/actions/permissions/workflow`, `/actions/permissions/selected-actions` | Organization Administration (read) | Verified in GitHub docs | DOS4300, DOS4320, DOS4330 |
| Organization Actions secrets | REST `GET /orgs/{org}/actions/secrets`, `/actions/secrets/{name}/repositories` | Organization Secrets (read) | Verified in GitHub docs | DOS4375, DOS4380, DOS4381 |
| Repositories | GraphQL `repositoryOwner.repositories`; REST `GET /orgs/{org}/repos` | Repository Metadata (read) | Verified for REST; whether `allow_auto_merge`, `allow_update_branch` and `delete_branch_on_merge` populate without admin access is Unassessed | DOS5010, DOS5015, DOS5020, DOS5030, DOS5040, DOS5050, DOS5060, DOS5065, DOS5070 |
| Branch protection rules | GraphQL `repositories.branchProtectionRules` | Repository Administration (read) | Inferred from the REST equivalent | DOS5600 |
| Dependabot alerts | GraphQL `repositories.vulnerabilityAlerts` | Repository Dependabot alerts (read) | Inferred from the REST equivalent | DOS5500, DOS5525, DOS5550, DOS5575 |
| Workflows and security features | GraphQL `object(expression: "HEAD:.github/workflows/")`; REST `GET /orgs/{org}/repos` `security_and_analysis` | Repository Contents (read). `security_and_analysis` is visible to repository admins and security managers; expected Repository Administration (read) | Contents inferred; `security_and_analysis` Unassessed | DOS6710, DOS6720, DOS6730, DOS6740, DOS6750, DOS6760, DOS6770, DOS6780 |

## Calls Without an Evaluated Control

The scanner also loads the following data on every run. These controls are not assigned in headless mode, but missing permissions still produce `403` responses that the scanner skips.

| Data | API call | Permission |
|---|---|---|
| Organization discovery | `GET /user/orgs` | User context; fails for installation tokens (non-fatal) |
| Members and admins | `GET /orgs/{org}/members`, `?role=admin`, `?filter=2fa_disabled` | Organization Members (read); `2fa_disabled` is owner-only |
| Outside collaborators | `GET /orgs/{org}/outside_collaborators` | Organization Members (read) |
| Credential authorizations | `GET /orgs/{org}/credential-authorizations` | Classic token only (`read:org`, owner, SAML single sign-on) |
| Organization Dependabot secrets | `GET /orgs/{org}/dependabot/secrets` | Organization Dependabot secrets (read) |
| Organization Actions variables | `GET /orgs/{org}/actions/variables` | Organization Variables (read). Variable values are returned in clear text |
| Organization Codespaces secrets | `GET /orgs/{org}/codespaces/secrets` | Organization Codespaces secrets (read) |
| Codespaces | `GET /orgs/{org}/codespaces` | Organization Codespaces (read) |
| Languages and branches | GraphQL `languages`, `refs(refPrefix: "refs/heads/")` | Repository Metadata and Contents (read), inferred |

Rulesets, environments, repository collaborators, repository secrets and repository variables are loaded only when the scanner runs with `GH_RULESETS_PREVIEW` or `GH_DEEP_REPO_SCAN`, which this action does not set.

## Recommended GitHub App Permissions

Create a GitHub App owned by the organization, install it on all repositories, and grant read access only:

Organization permissions:

* Administration: Read-only
* Secrets: Read-only
* Members: Read-only

Repository permissions:

* Metadata: Read-only (mandatory)
* Contents: Read-only
* Administration: Read-only
* Dependabot alerts: Read-only

Optional: organization Variables: Read-only stops `403` noise from the variables call, but GitHub returns variable values in clear text. No default control evaluates variables, so leave it off unless the noise matters more than that exposure.

Grant no write permission. In headless mode the scanner's DevSecOps automation acts only on scheduled AppSec resources, and a fresh scanner database has none, so no write call is expected. A read-only token is what guarantees that.

## Classic Token Scopes

If you must use a classic personal access token, it needs `read:org` and `repo` (for private repositories), and the token owner must be an organization owner (`admin:org`) to receive organization policy fields and Actions policies. That combination grants write access to every repository the owner can reach. Prefer a GitHub App. The `security_events` scope is not needed: this action does not upload to code scanning.
