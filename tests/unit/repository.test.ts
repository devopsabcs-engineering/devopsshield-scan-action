import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { parse } from 'yaml';
import { DEFAULT_PINS } from '../../src/pins';
import { isPinnedReference } from '../../src/vendor/scanner-core/src';

const ROOT = path.resolve(__dirname, '..', '..', '..');

function readJson(relative: string): Record<string, unknown> {
  return JSON.parse(fs.readFileSync(path.join(ROOT, relative), 'utf8')) as Record<string, unknown>;
}

function readYaml(relative: string): Record<string, unknown> {
  return parse(fs.readFileSync(path.join(ROOT, relative), 'utf8')) as Record<string, unknown>;
}

function listFiles(dir: string, prefix = ''): string[] {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const relative = prefix === '' ? entry.name : `${prefix}/${entry.name}`;
    return entry.isDirectory() ? listFiles(path.join(dir, entry.name), relative) : [relative];
  });
}

describe('vendored scanner-core', () => {
  // Change scanner-core upstream, then refresh with scripts/vendor-scanner-core.mjs.
  it('matches scanner-core.lock.json byte for byte', () => {
    const lock = readJson('scanner-core.lock.json');
    assert.equal(lock.schema, 'devopsshield.vendor-lock/v1');
    assert.equal(lock.sourceRepository, 'https://github.com/devopsabcs-engineering/devopsshield-scanner-extension');
    assert.match(String(lock.sourceCommit), /^[0-9a-f]{40}$/);
    assert.match(String(lock.sourceTree), /^[0-9a-f]{40}$/);
    assert.equal(lock.vendorPath, 'src/vendor/scanner-core');
    const expected = lock.files as Record<string, string>;
    const vendorDir = path.join(ROOT, 'src', 'vendor', 'scanner-core');
    assert.deepEqual(listFiles(vendorDir).sort(), Object.keys(expected).sort());
    for (const [name, hash] of Object.entries(expected)) {
      const digest = createHash('sha256').update(fs.readFileSync(path.join(vendorDir, ...name.split('/')))).digest('hex');
      assert.equal(digest, hash, `${name} differs from ${String(lock.sourceCommit)}`);
    }
  });

  // Replaces the vendored schema test, whose path assumes the scanner-core package layout (skipped in npm test).
  it('carries the producer receipt schema byte for byte', () => {
    const file = path.join(ROOT, 'src', 'vendor', 'scanner-core', 'src', 'schemas', 'scan-receipt.v1.schema.json');
    const lf = fs.readFileSync(file, 'utf8').replace(/\r\n/g, '\n');
    assert.equal(createHash('sha256').update(lf, 'utf8').digest('hex'), '02fdb76fb9c2e7ee8c69b644cefdad94287da4a8dd6c81071e22cb665f3a0e37');
  });
});

describe('image pins', () => {
  it('pins Linux only, to the qualified evidence', () => {
    const evidence = readJson('pin-evidence.json');
    const linux = evidence.linux as Record<string, unknown>;
    const release = evidence.release as Record<string, unknown>;
    assert.equal(DEFAULT_PINS.windows, null);
    assert.ok(DEFAULT_PINS.linux !== null && isPinnedReference(DEFAULT_PINS.linux));
    assert.equal(DEFAULT_PINS.linux, linux.reference);
    assert.equal(DEFAULT_PINS.linux, (evidence.pins as Record<string, unknown>).linux);
    assert.equal(DEFAULT_PINS.releaseId, release.id);
    assert.equal(DEFAULT_PINS.sourceSha, release.targetSha);
    assert.equal(`v${DEFAULT_PINS.version}`, release.tag);
  });
});

describe('action.yml', () => {
  it('declares the node24 runtime, post cleanup and the documented interface', () => {
    const action = readYaml('action.yml');
    assert.deepEqual(action.runs, { using: 'node24', main: 'dist/index.js', post: 'dist/cleanup.js', 'post-if': 'always()' });
    const inputs = action.inputs as Record<string, Record<string, unknown>>;
    assert.deepEqual(Object.keys(inputs), [
      'organization',
      'token',
      'timeout-minutes',
      'image-digest',
      'fail-on-severity',
      'require-receipt',
      'code-scanning-sarif',
    ]);
    assert.equal(inputs.organization.required, true);
    assert.equal(inputs.token.required, true);
    assert.equal(inputs['timeout-minutes'].default, '60');
    assert.equal(inputs['fail-on-severity'].default, 'none');
    assert.equal(inputs['require-receipt'].default, 'true');
    assert.equal(inputs['code-scanning-sarif'].default, 'false');
    assert.deepEqual(Object.keys(action.outputs as object), [
      'sarif-file',
      'csv-file',
      'results-count',
      'error-count',
      'scan-status',
      'incomplete-reasons',
      'receipt-file',
      'findings-count',
      'critical-count',
      'high-count',
      'medium-count',
      'low-count',
      'policy-conclusion',
      'code-scanning-sarif-file',
    ]);
  });
});

describe('workflows', () => {
  const dir = path.join(ROOT, '.github', 'workflows');
  const files = fs.readdirSync(dir).filter((name) => name.endsWith('.yml'));

  it('exist', () => {
    assert.deepEqual(files.sort(), ['check-dist.yml', 'ci.yml', 'codeql.yml', 'e2e.yml', 'release.yml', 'scorecard.yml']);
  });

  for (const file of files) {
    it(`${file} drops default permissions and pins every action by commit`, () => {
      const workflow = readYaml(`.github/workflows/${file}`);
      assert.deepEqual(workflow.permissions, {}, 'top-level permissions must be {}');
      const text = fs.readFileSync(path.join(dir, file), 'utf8');
      for (const match of text.matchAll(/^\s*(?:-\s+)?uses:\s*(\S+)(.*)$/gm)) {
        const [, reference, rest] = match;
        if (reference.startsWith('./')) {
          continue;
        }
        assert.match(reference, /^[\w.-]+\/[\w./-]+@[0-9a-f]{40}$/, `${file}: ${reference}`);
        assert.match(rest, /^\s+# v\d+\.\d+\.\d+$/, `${file}: ${reference} needs a version comment`);
      }
      for (const [name, job] of Object.entries(workflow.jobs as Record<string, Record<string, unknown>>)) {
        assert.ok(job.permissions !== undefined, `${file}: job ${name} must declare permissions`);
      }
    });
  }
});
