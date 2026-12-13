---
title: Run the Action with Your Own Read-Only GitHub App
description: How a customer creates a read-only GitHub App, stores its key in an environment, mints a short-lived installation token, and runs the DevOps Shield action on a schedule
ms.date: 2026-12-12
ms.topic: how-to
---

## Overview

DevOps Shield does not operate a hosted GitHub App. Instead, you create a GitHub App in your own organization and use it only as an identity: a workflow in your organization mints a one-hour installation token from the App and passes it to this action. The scan runs on your runners, and reports stay in your storage.

This pattern gives you:

* A token that cannot write, because the App holds read-only permissions only
* No personal account behind the token and no long-lived credential in the workflow
* Scheduled scans that show drift between runs
* Repository selection through the App installation

## Step 1: Create the App

Create the App under **Organization settings > Developer settings > GitHub Apps > New GitHub App**, owned by the organization you scan.

* GitHub App name: any unique name, for example `contoso-devopsshield-reader`
* Homepage URL: your organization or repository URL
* Webhook: clear **Active**. The pattern uses no webhooks.
* Where can this GitHub App be installed: **Only on this account**

Grant exactly these permissions and nothing else. They match the App that the action's own end-to-end tests use (`devopsshield-scan-e2e-reader`, checked with `gh api /apps/devopsshield-scan-e2e-reader --jq .permissions` on 2026-12-12).

| Settings page name | API name | Access | Needed for |
|---|---|---|---|
| Organization > Administration | `organization_administration` | Read-only | Actions policies (DOS4300, DOS4320, DOS4330); organization policy fields (unassessed) |
| Organization > Secrets | `organization_secrets` | Read-only | Organization Actions secrets (DOS4375, DOS4380, DOS4381) |
| Organization > Members | `members` | Read-only | Member loaders; avoids `403` noise, no evaluated control |
| Repository > Metadata | `metadata` | Read-only | Mandatory; repository inventory |
| Repository > Contents | `contents` | Read-only | Workflow file controls (DOS6710 to DOS6780) |
| Repository > Administration | `administration` | Read-only | Branch protection (DOS5600) and `security_and_analysis` |
| Repository > Dependabot alerts | `vulnerability_alerts` | Read-only | Dependabot alert controls (DOS5500 to DOS5575) |

Subscribe to no events. See [permissions.md](permissions.md) for the API call behind each control.

Least-privilege notes:

* Grant no write permission. The action does not upload to code scanning or create check runs, so `checks` and `security_events` are not needed.
* Leave organization Variables, Dependabot secrets, Codespaces secrets and Codespaces off. The scanner calls them on every run, but no default control evaluates them, and GitHub returns variable values in clear text. Missing permissions only produce skipped `403` calls.
* A missing permission does not fail the scan. It silently removes the controls that need it, so an absent observation is not evidence of compliance.

## Step 2: Install the App

Install the App on the organization from the App's **Install App** page.

* **All repositories** gives the most complete observation and is the recommended choice.
* **Only select repositories** limits the private repositories the token can read. Organization-level controls are still evaluated because the App has organization permissions.

Repository selection limits what the token can read; it is not a scan scope. The action still scans the whole organization with that token, so repositories outside the selection produce fewer observations or none, and public repositories may still be listed through public metadata (unassessed). Treat a report from a selected-repository installation as partial for the organization.

## Step 3: Store the Key in an Environment

1. Generate a private key on the App settings page and download the `.pem` file.
2. In the repository that will run the scan, create an environment, for example `devopsshield`, with required reviewers or a deployment branch policy limited to the default branch.
3. Add the App client ID as the environment variable `DEVOPSSHIELD_APP_CLIENT_ID` and the full `.pem` content as the environment secret `DEVOPSSHIELD_APP_PRIVATE_KEY`.
4. Delete the downloaded `.pem` file. Rotate the key by generating a new one, updating the secret, and deleting the old key on the App settings page.

Keep the key out of organization-wide secrets so that only the scan workflow can read it.

## Step 4: Schedule the Scan

The workflow below scans weekly and on demand. Pin the action by the full commit SHA of a release you reviewed, and keep `actions/create-github-app-token` pinned to the SHA shown.

```yaml
name: DevOps Shield scan

on:
  schedule:
    - cron: '17 3 * * 1'
  workflow_dispatch:

permissions: {}

concurrency:
  group: devopsshield-scan
  cancel-in-progress: false

jobs:
  scan:
    runs-on: ubuntu-24.04
    timeout-minutes: 60
    environment: devopsshield
    permissions:
      contents: read
    steps:
      - name: Mint a read-only installation token
        id: app-token
        uses: actions/create-github-app-token@f418cff399f7aef4c2f0ad47e25ca7a6abbdd6fc # v3.4.0
        with:
          client-id: ${{ vars.DEVOPSSHIELD_APP_CLIENT_ID }}
          private-key: ${{ secrets.DEVOPSSHIELD_APP_PRIVATE_KEY }}
          owner: ${{ github.repository_owner }}

      - name: Scan the organization
        id: scan
        uses: devopsabcs-engineering/devopsshield-scan-action@<full-sha> # v1.0.0
        with:
          organization: ${{ github.repository_owner }}
          token: ${{ steps.app-token.outputs.token }}
          timeout-minutes: 55
```

Mint the token in the step directly before the scan. `create-github-app-token` revokes it in its post step.

### Down-Scope the Token (Optional)

The token gets every permission the installation holds. To make the workflow state them explicitly, add all seven `permission-*` inputs. Never add a subset: a token without one of them silently drops the controls that need it.

```yaml
        with:
          client-id: ${{ vars.DEVOPSSHIELD_APP_CLIENT_ID }}
          private-key: ${{ secrets.DEVOPSSHIELD_APP_PRIVATE_KEY }}
          owner: ${{ github.repository_owner }}
          permission-organization-administration: read
          permission-organization-secrets: read
          permission-members: read
          permission-metadata: read
          permission-contents: read
          permission-administration: read
          permission-vulnerability-alerts: read
```

The `repositories` input narrows the token to named repositories of the owner. It has the same partial-observation effect as a selected-repository installation.

### Token Expiry

Installation tokens expire one hour after they are minted, and the scanner cannot refresh them. Keep the action's `timeout-minutes` at or below 55 so the container stops before the token expires. If a scan of a large organization does not finish in that time, the run fails at the deadline; split the work across organizations rather than raising the timeout.

## Step 5: Track Drift

Each scheduled run is a point-in-time observation. To see drift, keep the reports from each run (see [Keep the Reports](../README.md#keep-the-reports-opt-in)) and compare consecutive successful runs:

* A finding present in the new run and absent in the previous one is new.
* A finding absent in the new run is resolved only if the new run read everything the previous run read. A run with fewer permissions, fewer repositories or an earlier failure proves nothing about resolution.
* A failed or timed-out run is a gap in coverage, not a clean result. Alert on it.

Record triage in your own system of record, such as GitHub issues or Azure DevOps work items, with an owner and a due date per finding. DevOps Shield does not store triage state for this pattern.

## Not Supported

* A DevOps Shield-hosted, multi-tenant GitHub App. There is no vendor service that installs into your organization, receives webhooks or stores your data.
* Webhook-driven onboarding. Adding a repository to the installation takes effect at the next scheduled run.
* Repository scope selectors. The scanner always scans the whole organization with whatever the token can read.
* Token refresh during a scan; see [Token Expiry](#token-expiry).
* Running on `pull_request` from forks or on `pull_request_target`. A fork could exfiltrate the token.
* GitHub Enterprise Server and GHE.com.
