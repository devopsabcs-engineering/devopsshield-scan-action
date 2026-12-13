---
title: DevOps Shield Security Scan
description: GitHub Action that runs the digest-pinned DevOps Shield v6 scanner against a GitHub organization and writes validated SARIF and CSV observations
ms.date: 2026-12-11
---

## Overview

The action runs the DevOps Shield v6 scanner container against one GitHub organization on github.com, validates its SARIF 2.1.0 and CSV reports, and writes them to a fresh folder under `$RUNNER_TEMP`. It runs in observation mode: results reflect only what the supplied token could read, and an absent observation is not evidence that a control is satisfied. See [docs/permissions.md](docs/permissions.md) for the token permissions each control needs.

What the action does:

* Pulls `docker.io/devopsshield/devopsshield` by a qualified digest (v6.0.374, recorded in [pin-evidence.json](pin-evidence.json)); tags are never used
* Passes the token to Docker by environment variable name only
* Stops and removes its container at the deadline, on cancellation, and again in a post step that touches only containers labelled with the current run's owner id
* Rejects reports that contain the token, are not SARIF 2.1.0, or sit next to unexpected files
* Writes a job summary with counts by level, the scanner image digest and version

What the action does not do:

* Upload to code scanning. The findings are organization posture observations without source locations.
* Run on Windows or macOS runners. Only a Linux image is pinned; the action fails fast elsewhere.
* Scan GitHub Enterprise Server or GHE.com. The scanner calls `https://api.github.com` only.
* Work with the Actions `GITHUB_TOKEN`, which is scoped to one repository and cannot read organization settings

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

Reports describe your organization's security posture. Upload them only when you need them, to a repository whose artifact readers you trust, and with a short retention.

```yaml
      - name: Upload reports
        if: success()
        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: devopsshield-reports
          path: |
            ${{ steps.scan.outputs.sarif-file }}
            ${{ steps.scan.outputs.csv-file }}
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
| `image-digest` | No | | Override in the form `docker.io/devopsshield/devopsshield@sha256:<64 hex>`; tags are rejected |

## Outputs

| Name | Description |
|---|---|
| `sarif-file` | Absolute path of the validated SARIF 2.1.0 report |
| `csv-file` | Absolute path of the CSV report, or empty when the scanner wrote none |
| `results-count` | Number of SARIF results |
| `error-count` | Number of SARIF results with level `error` |

The step fails when the scanner exits non-zero, times out, is canceled, or exits successfully without writing a SARIF report. The v6 scanner writes no report when it collected no evaluation data, which usually means the token could not read the organization. Findings do not fail the step; use `error-count` in a later step if you want a gate.

## Known Limitations

* The pinned scanner (v6.0.374) keeps serving its web portal instead of exiting when a headless scan fails, so a failed scan ends at the `timeout-minutes` deadline.
* The scanner reads `GET /user/orgs`, which installation tokens cannot call. The failure is logged inside the container and the scan continues.
* Missing permissions silently omit controls; see [docs/permissions.md](docs/permissions.md).

## Development

The shared runtime is vendored from `packages/scanner-core` of [devopsshield-scanner-extension](https://github.com/devopsabcs-engineering/devopsshield-scanner-extension). The source commit and per-file hashes are recorded in [scanner-core.lock.json](scanner-core.lock.json), and a unit test fails on any local edit. Change scanner-core upstream first, then refresh:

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

`npm run package` rewrites `dist/index.js` and `dist/cleanup.js`. Commit both; the `check-dist` workflow fails when they differ from the source.

## Releasing

1. Merge the release changes to `main` with an up-to-date `dist/`.
2. Push an immutable tag `vX.Y.Z` on that commit. The release workflow verifies the source and `dist/`, attests `dist/index.js` and `dist/cleanup.js` with build provenance, and creates a draft GitHub release after approval in the `release` environment.
3. Open the draft release, select **Publish this Action to the GitHub Marketplace** (primary category Security), and publish it. A published release is immutable, so the Marketplace choice cannot be added later.
4. Move the major tag manually after the release is published, and record the commit SHA in the release notes:

   ```bash
   git tag -f v1 vX.Y.Z^{commit}
   git push origin refs/tags/v1 --force
   ```

Enable immutable releases in the repository settings so published `vX.Y.Z` releases and their tags cannot change. Only the plain `v1` tag moves.

## License

[MIT](LICENSE)
