---
title: Security Policy
description: How to report a security vulnerability in the DevOps Shield Security Scan GitHub Action
ms.date: 2026-12-11
---

## Supported Versions

Security fixes ship in the latest `v1.x.y` release, and the moving `v1` tag is updated to point at it. Earlier releases do not receive fixes. Pin the action by the full commit SHA of a release and let Dependabot propose updates.

## Reporting a Vulnerability

Do not open a public GitHub issue, discussion, or pull request for a suspected vulnerability.

Report it privately through GitHub private vulnerability reporting on this repository (Security tab, "Report a vulnerability"), or through the DevOps Shield contact page at <https://www.devopsshield.com/contact>. Include:

* The action version or commit SHA from your workflow file.
* The runner type (GitHub-hosted or self-hosted) and its operating system.
* Steps to reproduce and the observed impact.

Do not include access tokens, private keys, or other secrets in the report. If a workflow log or scan report exposed a secret, revoke it before you contact us.

The DevOps Shield team acknowledges reports through the same channel and coordinates disclosure once a fix is available.

## Security Design

* The scanner image is pinned by digest; tags are rejected, including in the `image-digest` override.
* The token is registered as a secret before any other work and reaches Docker only through the child environment by name, never in the command line.
* Scanner output is never relayed to the job log. On failure, a sanitized copy (token forms masked, workflow command prefixes neutralized) is written to the runner temporary directory.
* Reports are rejected, and nothing is written, when they contain the token or unexpected files.
* The post step removes only the container labelled with the current run's owner id.
