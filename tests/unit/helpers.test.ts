import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { GITHUB_DOT_COM_API, parseImageDigest, parseOrganization, parseTimeoutMinutes, requireGitHubDotCom } from '../../src/inputs';
import { message } from '../../src/messages';
import { neutralizeWorkflowCommands, sanitizeForActions } from '../../src/sanitize';
import { renderSummary } from '../../src/summary';
import { TaskError } from '../../src/vendor/scanner-core/src';
import { tempDir } from '../../src/vendor/scanner-core/tests/support/fakes';
import { findExecutable } from '../../src/which';

function rejects(fn: () => unknown, key: string, label: string): void {
  assert.throws(fn, (error: unknown) => error instanceof TaskError && error.key === key, label);
}

describe('inputs', () => {
  it('accepts GitHub organization logins and trims whitespace', () => {
    for (const login of ['a', 'A1', 'devopsabcs-engineering', 'a-b-c', 'a--b', 'x'.repeat(39)]) {
      assert.equal(parseOrganization(` ${login} `), login);
    }
  });

  it('rejects anything that is not a GitHub login', () => {
    for (const bad of ['', '-a', 'a-', 'x'.repeat(40), 'a_b', 'a.b', 'a/b', 'github.com/a', 'a b', 'a\n::x']) {
      rejects(() => parseOrganization(bad), 'OrganizationInvalid', bad);
    }
  });

  it('parses timeout-minutes between 1 and 360', () => {
    assert.equal(parseTimeoutMinutes(''), 60);
    assert.equal(parseTimeoutMinutes('  '), 60);
    assert.equal(parseTimeoutMinutes('1'), 1);
    assert.equal(parseTimeoutMinutes(' 360 '), 360);
    for (const bad of ['0', '361', '1.5', '-1', '1e2', 'abc', '0x10', '1000']) {
      rejects(() => parseTimeoutMinutes(bad), 'TimeoutInvalid', bad);
    }
  });

  it('accepts only pinned devopsshield digests as image overrides', () => {
    const pinned = `docker.io/devopsshield/devopsshield@sha256:${'e'.repeat(64)}`;
    assert.equal(parseImageDigest(''), undefined);
    assert.equal(parseImageDigest(` ${pinned} `), pinned);
    for (const bad of [
      'devopsshield/devopsshield:latest',
      `devopsshield/devopsshield@sha256:${'e'.repeat(64)}`,
      `docker.io/evil/devopsshield@sha256:${'e'.repeat(64)}`,
      `docker.io/devopsshield/devopsshield@sha256:${'E'.repeat(64)}`,
    ]) {
      rejects(() => parseImageDigest(bad), 'ImageOverrideInvalid', bad);
    }
  });

  it('accepts only the github.com REST API', () => {
    requireGitHubDotCom(GITHUB_DOT_COM_API);
    requireGitHubDotCom(`${GITHUB_DOT_COM_API}//`);
    for (const bad of [undefined, '', 'http://api.github.com', 'https://ghes.example.com/api/v3', 'https://api.example.ghe.com']) {
      rejects(() => requireGitHubDotCom(bad), 'GitHubHostUnsupported', String(bad));
    }
    assert.throws(
      () => requireGitHubDotCom(`https://${'x'.repeat(300)}`),
      (error: unknown) => error instanceof TaskError && String(error.args[0]).length === 200,
    );
  });
});

describe('sanitize', () => {
  it('neutralizes GitHub and Azure-style workflow command prefixes anywhere in the text', () => {
    const hostile = '::set-output name=a::b\n  ::add-mask::x\n::::\nok ##[error]y ##vso[task.x]z ####';
    const out = neutralizeWorkflowCommands(hostile);
    assert.ok(!out.includes('::'));
    assert.ok(!out.includes('##'));
    assert.equal(neutralizeWorkflowCommands('plain: text # one'), 'plain: text # one');
  });

  it('masks every secret form before neutralizing', () => {
    const token = 'abc::def';
    const out = sanitizeForActions(`t=${token} b=${Buffer.from(token).toString('base64')} \u0007::warning::x`, [
      token,
      Buffer.from(token).toString('base64'),
    ]);
    assert.equal(out, 't=*** b=*** : :warning: :x');
  });
});

describe('messages and summary', () => {
  it('formats templates and falls back to the key', () => {
    assert.equal(message('ScannerExitCode', '3'), 'The DevOps Shield scanner exited with code 3.');
    assert.equal(message('ScanTimedOut'), 'The scan did not finish within  minutes. The owned scanner container was removed.');
    assert.equal(message('NoSuchKey'), 'NoSuchKey');
    assert.equal(message('NoSuchKey', 1, 'b'), 'NoSuchKey: 1, b');
  });

  it('renders verified severity counts, policy and scanner identity for a complete scan', () => {
    const markdown = renderSummary({
      organization: 'contoso',
      image: 'docker.io/devopsshield/devopsshield@sha256:abc',
      scannerVersion: '6.0.374',
      status: 'complete',
      reasons: [],
      counts: { total: 6, error: 3, warning: 2, note: 1 },
      severity: { total: 6, critical: 1, high: 2, medium: 2, low: 1, unknown: 0 },
      policy: { threshold: 'high', failed: true, matching: 3 },
      codeScanningResults: 0,
    });
    for (const line of [
      'Scan status: **complete**',
      '| critical | 1 |',
      '| **total** | **6** |',
      '| error | 3 |',
      '`fail-on-severity: high` **failed** (3 findings',
      'Code-scanning SARIF: 0 results',
      'Coverage verified by the scan receipt.',
      'Scanner version: 6.0.374',
    ]) {
      assert.ok(markdown.includes(line), line);
    }
    assert.ok(markdown.includes('docs/permissions.md'));
    assert.ok(!markdown.includes('Observation mode'));
  });

  it('lists reasons without counts for an incomplete scan, capping the list', () => {
    const reasons = Array.from({ length: 52 }, (_, i) => `reason${i}`);
    const markdown = renderSummary({ organization: 'contoso', image: 'i', scannerVersion: 'v', status: 'invalid', reasons });
    assert.ok(markdown.includes('Scan status: **invalid**'));
    assert.ok(markdown.includes('* `reason49`'));
    assert.ok(!markdown.includes('reason50'));
    assert.ok(markdown.includes('* ... 2 more'));
    assert.ok(markdown.includes('Counts are not reported'));
    assert.ok(!markdown.includes('| Level |'));
  });
});

describe('findExecutable', () => {
  it('returns the first absolute PATH entry holding the executable', () => {
    const root = tempDir('which');
    try {
      const first = path.join(root, 'first');
      const second = path.join(root, 'second');
      fs.mkdirSync(first);
      fs.mkdirSync(second);
      fs.mkdirSync(path.join(first, 'docker'));
      fs.writeFileSync(path.join(second, 'docker'), '#!/bin/sh\n', { mode: 0o755 });
      const found = findExecutable('docker', ['', 'relative', first, second].join(path.delimiter));
      assert.equal(found, path.join(second, 'docker'));
      assert.equal(findExecutable('docker', first), undefined);
      assert.equal(findExecutable('docker', undefined), undefined);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
});
