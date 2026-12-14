---
title: DevOps Shield Security Scan
description: GitHub Action that runs the digest-pinned DevOps Shield v6 scanner against a GitHub organization, verifies its scan receipt and writes validated SARIF and CSV reports
ms.date: 2026-12-13
---

> [!WARNING]
> This repository has moved to [devopsshield/devopsshield-scan-action](https://github.com/devopsshield/devopsshield-scan-action). Use `devopsshield/devopsshield-scan-action` in new workflows. This copy receives no further updates.

## Overview

The action runs the DevOps Shield v6 scanner container against one GitHub organization on github.com, validates its SARIF 2.1.0 and CSV reports, and writes them to a fresh folder under `$RUNNER_TEMP`. Version 2 also verifies the scanner's coverage receipt, so a scan that could not read part of the organization fails instead of looking clean. See [docs/permissions.md](docs/permissions.md) for the token permissions each control needs.

> [!IMPORTANT]
> v2 needs a scanner release that writes `DevOpsShield-SecurityScanner-Receipt.json`. The pinned scanner (v6.0.374) predates receipts, so with the defaults every v2 scan currently ends `incomplete` with reason `receiptMissing` and fails. v2 is not released until a receipt-bearing scanner is pinned. Until then use v1, or set `require-receipt: false` to keep v1's observation behavior.

What the action does:

* Pulls `docker.io/devopsshield/devopsshield` by a qualified digest (v6.0.374, recorded in [pin-evidence.json](pin-evidence.json)); tags are never used
* Passes the token and a per-run nonce to Docker by environment variable name only
* Stops and removes its container at the deadline, on cancellation, and again in a post step that touches only containers labelled with the current run's owner id
* Rejects reports that contain the token, are not SARIF 2.1.0, or sit next to unexpected files
* Verifies the scan receipt (v2): bound to this run's nonce, organization and SARIF run, report hashes and record counts, inventory and per-control completeness
* Writes a job summary with the scan status, reasons, severity counts of a complete scan, the scanner image digest and version

What the action does not do:

* Upload to code scanning. With `code-scanning-sarif: true` it writes a filtered SARIF that you upload in a separate step (see [Code Scanning](#code-scanning-opt-in)).
* Run on Windows or macOS runners. Only a Linux image is pinned; the action fails fast elsewhere.
* Scan GitHub Enterprise Server or GHE.com. The scanner calls `https://api.github.com` only.
* Work with the Actions `GITHUB_TOKEN`, which is scoped to one repository and cannot read organization settings

## Version 2

### Scan Receipt

The action generates a random nonce for every run and passes it to the scanner as `dosRunNonce`. A receipt-bearing scanner writes `DevOpsShield-SecurityScanner-Receipt.json` (schema `devopsshield.scan-receipt/v1`) next to its reports. The action verifies it with `verifyReceipt` from the vendored scanner-core and sets `scan-status`:

| `scan-status` | Meaning | Step result |
|---|---|---|
| `complete` | The receipt is bound to this run and every completeness rule passed | Succeeds unless `fail-on-severity` fails |
| `incomplete` | A coverage gap: missing receipt, authorization failures, rate limits, capped scope, controls not evaluated | Fails with `Scan incomplete`, no counts reported |
| `invalid` | The receipt is not evidence of this run: wrong nonce, tampered report, schema violation | Fails with `Scan incomplete`, no counts reported |

`incomplete-reasons` lists the reason codes; producer codes are UPPER_CASE and action codes camelCase. The receipt identifies resources only by SHA-256 hashes (decision D-08) and is written next to the reports (`receipt-file`).

### Migrating From v1

* Every v1 output keeps its meaning. `sarif-file` and `csv-file` are set whenever the reports validate; `results-count` and `error-count` are set only for a complete scan (or with `require-receipt: false` and no receipt).
* Incomplete and invalid scans now fail the step. This is the breaking change behind the major version.
* Findings do not fail the step by default (`fail-on-severity: none`). Set a threshold to gate on the receipt's severity counts, which keep Critical and High apart.
* An `image-digest` override must point to a scanner that writes receipts.
* `require-receipt: false` keeps v1's observation behavior for scanners without receipts: the step succeeds with `scan-status: incomplete` and `incomplete-reasons: receiptMissing`. A receipt that is present is always verified.

### Code Scanning (Opt-In)

With `code-scanning-sarif: true` and a complete scan, the action writes `DevOpsShield-CodeScanning.sarif` with only the findings that have a real repository-relative file and line in the checked-out commit (`properties.commitSha` equal to `GITHUB_SHA`, the file present in `GITHUB_WORKSPACE`). Organization and repository setting findings have no source location and never go to code scanning; they stay in the protected reports. The workflow repository must belong to the scanned organization.

The current scanner emits no file locations, so this file normally contains an empty run. Uploading an empty run of a complete scan closes alerts from earlier uploads of the same category; the action never writes the file for an incomplete scan. Upload it from a separate job or step that holds `security-events: write` but not the scan token:

```yaml
      - name: Upload code-scanning SARIF
        if: steps.scan.outputs.code-scanning-sarif-file != ''
        uses: github/codeql-action/upload-sarif@<full-sha> # vX.Y.Z
        with:
          sarif_file: ${{ steps.scan.outputs.code-scanning-sarif-file }}
          category: devopsshield
```

## Usage

Pin the action by the full commit SHA of a release. Replace `<full-sha>` with the 40-character commit of the release you reviewed.

### GitHub App Installation Token (Recommended)

Create an organization-owned GitHub App with the read-only permissions in [docs/permissions.md](docs/permissions.md), install it on all repositories, and store its client ID as a variable and its private key as a secret in a protected environment. [docs/GITHUB_APP_PATTERN.md](docs/GITHUB_APP_PATTERN.md) walks through creating the App, the exact permission matrix, scheduled drift scans and token expiry.

```yaml
name: DevOps Shield scan

on:
  schedule:
    - cron: '17 3 * * 1'
  workflow_dispatch:

permissions: {}

jobs:
  scan:
    runs-on: ubuntu-24.04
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
          timeout-minutes: 50
```

Installation tokens expire after one hour, so keep `timeout-minutes` below 60 when you use one.

### Fine-Grained Personal Access Token

Create a fine-grained token with the organization as resource owner, access to all repositories, and the read-only permissions in [docs/permissions.md](docs/permissions.md). Store it as an environment secret.

```yaml
permissions: {}

jobs:
  scan:
    runs-on: ubuntu-24.04
    environment: devopsshield
    permissions:
      contents: read
    steps:
      - name: Scan the organization
        uses: devopsabcs-engineering/devopsshield-scan-action@<full-sha> # v1.0.0
        with:
          organization: contoso
          token: ${{ secrets.DEVOPSSHIELD_SCAN_TOKEN }}
```

### Keep the Reports (Opt-In)

Reports describe your organization's security posture. Upload them only when you need them, from a job in a protected environment, to a private repository whose artifact readers you trust, and with a short retention. The receipt carries only hashed resource IDs.

```yaml
      - name: Upload reports
        if: always() && steps.scan.outputs.sarif-file != ''
        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: devopsshield-reports
          path: |
            ${{ steps.scan.outputs.sarif-file }}
            ${{ steps.scan.outputs.csv-file }}
            ${{ steps.scan.outputs.receipt-file }}
          if-no-files-found: error
          retention-days: 7
```

On failure, a sanitized copy of the scanner output is written to `${{ runner.temp }}/devopsshield/<id>-diagnostic.log`, and the log line "Sanitized scanner output written to ..." shows the exact path.

> [!WARNING]
> Never run this action on `pull_request` events from forks or on `pull_request_target` with secrets. A fork can change the workflow or the code it runs and exfiltrate the token. Use `schedule`, `workflow_dispatch`, or `push` to a protected branch, and keep the token in an environment with required reviewers.

## Inputs

| Name | Required | Default | Description |
|---|---|---|---|
| `organization` | Yes | | GitHub organization login (letters, digits and hyphens, 1 to 39 characters) |
| `token` | Yes | | GitHub App installation token or fine-grained personal access token with read-only permissions |
| `timeout-minutes` | No | `60` | Whole minutes from 1 to 360 before the container is stopped and removed |
| `image-digest` | No | | Override in the form `docker.io/devopsshield/devopsshield@sha256:<64 hex>`; tags are rejected. v2 needs a receipt-bearing image |
| `fail-on-severity` | No | `none` | Fail a complete scan with findings at or above `low`, `medium`, `high` or `critical`; unknown severity fails every threshold except `none` |
| `require-receipt` | No | `true` | With `false`, a scan without a receipt reports unverified observations and does not fail |
| `code-scanning-sarif` | No | `false` | Write a code-scanning SARIF with only real-location findings for a complete scan |

## Outputs

| Name | Description |
|---|---|
| `sarif-file` | Absolute path of the validated SARIF 2.1.0 report |
| `csv-file` | Absolute path of the CSV report, or empty when the scanner wrote none |
| `results-count` | Number of SARIF results; empty unless the scan is complete (or `require-receipt: false` without a receipt) |
| `error-count` | Number of SARIF results with level `error`; same condition as `results-count` |
| `scan-status` | `complete`, `incomplete` or `invalid` |
| `incomplete-reasons` | Comma-separated reason codes; empty for a complete scan |
| `receipt-file` | Absolute path of the receipt, or empty when the scanner wrote none |
| `findings-count` | Findings of a complete scan, from the receipt |
| `critical-count`, `high-count`, `medium-count`, `low-count` | Findings of a complete scan by severity |
| `policy-conclusion` | `pass` or `fail` under `fail-on-severity` for a complete scan, otherwise `not-evaluated` |
| `code-scanning-sarif-file` | Absolute path of the filtered code-scanning SARIF, or empty |

The step fails when the scanner exits non-zero, times out, is canceled, exits without writing a SARIF report, when the scan is not `complete` (unless `require-receipt: false` and no receipt was written), or when `fail-on-severity` fails. The v6 scanner writes no report when it collected no evaluation data, which usually means the token could not read the organization.

## Known Limitations

* The pinned scanner (v6.0.374) writes no scan receipt, so v2 scans with the defaults end `incomplete: receiptMissing`. The private E2E workflow asserts exactly that until a receipt-bearing scanner is pinned; its positive leg (`scan-status: complete`) turns on with that pin update.
* The receipt schema requires a GUID-form `effectiveOrganizationId`; the GitHub provider of the producer must map the numeric organization ID accordingly.
* The pinned scanner (v6.0.374) keeps serving its web portal instead of exiting when a headless scan fails, so a failed scan ends at the `timeout-minutes` deadline.
* The scanner reads `GET /user/orgs`, which installation tokens cannot call. The failure is logged inside the container and the scan continues.
* Missing permissions silently omit controls; see [docs/permissions.md](docs/permissions.md).

## Development

The shared runtime, including `verifyReceipt` and the vendored receipt schema, is vendored from `packages/scanner-core` of [devopsshield-scanner-extension](https://github.com/devopsabcs-engineering/devopsshield-scanner-extension). The source commit, source tree and per-file hashes are recorded in [scanner-core.lock.json](scanner-core.lock.json), and a unit test fails on any local edit. Change scanner-core upstream first, then refresh:

```bash
node scripts/vendor-scanner-core.mjs --source ../devopsshield-scanner-extension --commit <40-character sha>
```

Build and test with Node 24:

```bash
npm ci
npm run lint
npm test
npm run package
```

`npm run package` rewrites `dist/index.js` and `dist/cleanup.js`. Commit both; the `check-dist` workflow fails when they differ from the source. `npm test` skips the vendored test `matches the vendored producer schema byte-for-byte`, whose path assumes the scanner-core package layout; `tests/unit/repository.test.ts` checks the same hash.

## Releasing

1. Merge the release changes to `main` with an up-to-date `dist/`.
2. Push an immutable tag `vX.Y.Z` on that commit. The release workflow verifies the source and `dist/`, attests `dist/index.js` and `dist/cleanup.js` with build provenance, and creates a draft GitHub release after approval in the `release` environment.
3. Open the draft release, select **Publish this Action to the GitHub Marketplace** (primary category Security), and publish it. A published release is immutable, so the Marketplace choice cannot be added later.
4. Move the major tag manually after the release is published, and record the commit SHA in the release notes:

   ```bash
   git tag -f v1 vX.Y.Z^{commit}
   git push origin refs/tags/v1 --force
   ```

Enable immutable releases in the repository settings so published `vX.Y.Z` releases and their tags cannot change. Only the plain major tags (`v1`, later `v2`) move. Release v2.0.0 only after a receipt-bearing scanner release is pinned and the E2E positive leg passes.

## License

[MIT](LICENSE)
