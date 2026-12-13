import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { buildCodeScanningSarif, CODE_SCANNING_SARIF_NAME, codeScanningInScope } from '../../src/code-scanning';
import { runAction } from '../../src/main';
import { message } from '../../src/messages';
import { newNonce, withRunNonce } from '../../src/nonce';
import { MAX_RECEIPT_BYTES, RECEIPT_NAME, type ScanReceiptV1 } from '../../src/vendor/scanner-core/src';
import { FakeClock, FakeRunner, hostDirFromArgs, ok, tempDir, TOKEN } from '../../src/vendor/scanner-core/tests/support/fakes';
import { IDS, type MainHarness, mainHarness } from '../support/harness';
import { NONCE, type ScanOptions, type ScanResult, scanSarif, writeScan } from '../support/receipts';

const REPORT_DIR_ID = IDS[1];
const SHA = 'c'.repeat(40);

function scanWith(h: MainHarness, options: ScanOptions): void {
  h.runner.onRun = (call) => {
    writeScan(hostDirFromArgs(call.args), options);
    return Promise.resolve(ok());
  };
}

function reportDir(h: MainHarness): string {
  return path.join(h.runnerTemp, 'devopsshield', REPORT_DIR_ID);
}

const COUNT_OUTPUTS = ['results-count', 'error-count', 'findings-count', 'critical-count', 'high-count', 'medium-count', 'low-count'];

function assertNotVerified(h: MainHarness, status: string, reasons: string[]): void {
  assert.equal(h.core.outputs['scan-status'], status);
  assert.equal(h.core.outputs['incomplete-reasons'], reasons.join(','));
  assert.equal(h.core.outputs['policy-conclusion'], 'not-evaluated');
  for (const name of COUNT_OUTPUTS) {
    assert.equal(h.core.outputs[name], undefined, `${name} must not be reported`);
  }
  assert.ok(fs.statSync(String(h.core.outputs['sarif-file'])).isFile(), 'reports stay available');
  assert.equal(h.summaries.length, 1);
  assert.ok(h.summaries[0].includes(`Scan status: **${status}**`));
  assert.ok(h.summaries[0].includes('Counts are not reported'));
  assert.ok(!h.summaries[0].includes('| Severity |'));
}

describe('v2 receipt verification', () => {
  let root: string;

  beforeEach(() => {
    root = tempDir('v2');
  });

  afterEach(() => {
    fs.rmSync(root, { recursive: true, force: true });
  });

  it('fails an incomplete scan and reports no counts', async () => {
    const h = mainHarness(root);
    scanWith(h, {
      mutate: (receipt) => {
        receipt.inventory.complete = false;
        receipt.inventory.collections[0].authFailures = 2;
        receipt.verdict = { status: 'incomplete', reasonCodes: ['AUTH_DENIED'] };
      },
    });
    await runAction(h.deps);
    const reasons = ['AUTH_DENIED', 'authFailures', 'inventoryIncomplete', 'producerIncomplete'];
    assert.deepEqual(h.core.failures, [message('ScanIncomplete', 'incomplete', reasons.join(', '))]);
    assert.ok(h.core.failures[0].startsWith('Scan incomplete'));
    assertNotVerified(h, 'incomplete', reasons);
    assert.ok(fs.existsSync(path.join(reportDir(h), RECEIPT_NAME)));
  });

  it('fails an invalid receipt: nonce mismatch, malformed JSON, tampered report, wrong schema', async () => {
    const cases: [ScanOptions, string[]][] = [
      [{ nonce: 'x'.repeat(43) }, ['nonceMismatch']],
      [{ mutate: () => '{not json' }, ['malformedJson']],
      [{ mutate: (receipt) => void (receipt.reports[1].sha256 = '0'.repeat(64)) }, ['reportHashMismatch:DevOpsShield-SecurityScanner-Report.sarif']],
      [{ mutate: (receipt) => ({ ...receipt, schema: 'devopsshield.scan-receipt/v0' }) }, ['schemaMismatch']],
      [{ mutate: (receipt) => ({ ...receipt, provider: 'AzureDevOps' }) }, ['providerMismatch']],
    ];
    for (const [options, reasons] of cases) {
      const h = mainHarness(tempDir('v2'));
      try {
        scanWith(h, options);
        await runAction(h.deps);
        assert.deepEqual(h.core.failures, [message('ScanIncomplete', 'invalid', reasons.join(', '))], JSON.stringify(reasons));
        assertNotVerified(h, 'invalid', reasons);
      } finally {
        fs.rmSync(path.dirname(h.runnerTemp), { recursive: true, force: true });
      }
    }
  });

  it('lists at most ten reasons in the failure message', async () => {
    const h = mainHarness(root);
    scanWith(h, {
      mutate: (receipt) => {
        receipt.target.effectiveOrganizationId = null;
        receipt.target.orgIdSynthetic = null;
        receipt.scope.tier = null;
        receipt.stages = null;
        receipt.policy.assignedControlIds = null;
        receipt.inventory.complete = null;
        const collection = receipt.inventory.collections[0];
        Object.assign(collection, { authFailures: 1, rateLimited: 1, failedRequests: 1 });
        receipt.scope.capped = true;
        receipt.verdict = { status: 'incomplete', reasonCodes: ['AUTH_DENIED'] };
      },
    });
    await runAction(h.deps);
    assert.equal(h.core.failures.length, 1);
    assert.match(h.core.failures[0], / and 2 more\./);
  });

  it('treats a missing receipt as incomplete when require-receipt is true (the default)', async () => {
    const h = mainHarness(root);
    scanWith(h, { receipt: false });
    await runAction(h.deps);
    assert.deepEqual(h.core.failures, [message('ScanIncomplete', 'incomplete', 'receiptMissing')]);
    assert.ok(h.core.infos.includes(message('ReceiptMissing')));
    assertNotVerified(h, 'incomplete', ['receiptMissing']);
    assert.equal(h.core.outputs['receipt-file'], '');
  });

  it('reports unverified observations without failing when require-receipt is false', async () => {
    const h = mainHarness(root, { 'require-receipt': 'False' });
    scanWith(h, { receipt: false });
    await runAction(h.deps);
    assert.deepEqual(h.core.failures, []);
    assert.equal(h.core.outputs['scan-status'], 'incomplete');
    assert.equal(h.core.outputs['incomplete-reasons'], 'receiptMissing');
    assert.equal(h.core.outputs['results-count'], 2);
    assert.equal(h.core.outputs['error-count'], 1);
    assert.equal(h.core.outputs['findings-count'], undefined);
    assert.equal(h.core.outputs['policy-conclusion'], 'not-evaluated');
    assert.deepEqual(h.core.warnings, [message('ReceiptMissingObservation')]);
    assert.ok(h.summaries[0].includes('Observation mode'));
    assert.ok(h.summaries[0].includes('| **total** | **2** |'));

    const gated = mainHarness(tempDir('v2'), { 'require-receipt': 'false', 'fail-on-severity': 'high' });
    try {
      scanWith(gated, { receipt: false });
      await runAction(gated.deps);
      assert.deepEqual(gated.core.failures, [message('SeverityGateNeedsReceipt', 'high')]);
    } finally {
      fs.rmSync(path.dirname(gated.runnerTemp), { recursive: true, force: true });
    }
  });

  it('still verifies a present receipt when require-receipt is false', async () => {
    const h = mainHarness(root, { 'require-receipt': 'false' });
    scanWith(h, { nonce: 'y'.repeat(43) });
    await runAction(h.deps);
    assert.deepEqual(h.core.failures, [message('ScanIncomplete', 'invalid', 'nonceMismatch')]);
  });

  it('rejects an oversized receipt as invalid and a receipt directory as an unexpected entry', async () => {
    const h = mainHarness(root);
    scanWith(h, { mutate: () => ' '.repeat(MAX_RECEIPT_BYTES + 1) });
    await runAction(h.deps);
    assert.deepEqual(h.core.failures, [message('ScanIncomplete', 'invalid', 'receiptUnreadable')]);
    assert.equal(h.core.outputs['receipt-file'], '');

    const dir = mainHarness(tempDir('v2'));
    try {
      dir.runner.onRun = (call) => {
        const host = hostDirFromArgs(call.args);
        writeScan(host, { receipt: false });
        fs.mkdirSync(path.join(host, RECEIPT_NAME));
        return Promise.resolve(ok());
      };
      await runAction(dir.deps);
      assert.deepEqual(dir.core.failures, [message('ReportUnexpectedEntries', 1)]);
      assert.deepEqual(dir.core.outputs, {});
    } finally {
      fs.rmSync(path.dirname(dir.runnerTemp), { recursive: true, force: true });
    }
  });

  it('writes no reports when the receipt contains the token', async () => {
    const h = mainHarness(root);
    scanWith(h, { mutate: (receipt) => void (receipt.scope.label = TOKEN) });
    await runAction(h.deps);
    assert.deepEqual(h.core.failures, [message('ReportContainsSecret')]);
    assert.deepEqual(h.core.outputs, {});
  });
});

describe('v2 fail-on-severity', () => {
  const findings = (receipt: ScanReceiptV1, bySeverity: ScanReceiptV1['findings']['bySeverity']): void => {
    receipt.findings.bySeverity = bySeverity;
  };
  // Two findings: one high, one medium by default.
  const cases: [string, ScanOptions['mutate'], string][] = [
    ['none', undefined, 'pass'],
    ['', undefined, 'pass'],
    ['critical', undefined, 'pass'],
    [' HIGH ', undefined, 'fail'],
    ['medium', undefined, 'fail'],
    ['low', undefined, 'fail'],
    ['critical', (r) => findings(r, { critical: 0, high: 0, medium: 0, low: 1, unknown: 1 }), 'fail'],
    ['high', (r) => findings(r, { critical: 0, high: 0, medium: 0, low: 2, unknown: 0 }), 'pass'],
    ['none', (r) => findings(r, { critical: 2, high: 0, medium: 0, low: 0, unknown: 0 }), 'pass'],
  ];

  for (const [threshold, mutate, conclusion] of cases) {
    it(`fail-on-severity '${threshold}' ${conclusion === 'fail' ? 'fails' : 'passes'}${mutate ? ' (custom counts)' : ''}`, async () => {
      const root = tempDir('v2');
      try {
        const h = mainHarness(root, { 'fail-on-severity': threshold });
        scanWith(h, { mutate });
        await runAction(h.deps);
        assert.equal(h.core.outputs['scan-status'], 'complete');
        assert.equal(h.core.outputs['policy-conclusion'], conclusion);
        assert.equal(h.core.outputs['results-count'], 2);
        assert.equal(h.core.failures.length, conclusion === 'fail' ? 1 : 0);
        if (conclusion === 'fail') {
          assert.match(h.core.failures[0], /^Policy failed: \d+ findings at or above fail-on-severity (low|medium|high|critical)\.$/);
          assert.ok(h.summaries[0].includes('**failed**'));
        } else {
          assert.ok(h.summaries[0].includes(threshold.trim() === '' || threshold === 'none' ? '`fail-on-severity: none`' : '**passed**'));
        }
      } finally {
        fs.rmSync(root, { recursive: true, force: true });
      }
    });
  }

  it('rejects invalid policy inputs before starting Docker', async () => {
    const root = tempDir('v2');
    try {
      for (const [inputs, expected] of [
        [{ 'fail-on-severity': 'urgent' }, message('SeverityThresholdInvalid', 'urgent')],
        [{ 'require-receipt': 'yes' }, message('BooleanInputInvalid', 'require-receipt')],
        [{ 'code-scanning-sarif': '1' }, message('BooleanInputInvalid', 'code-scanning-sarif')],
      ] as const) {
        const h = mainHarness(root, inputs);
        await runAction(h.deps);
        assert.deepEqual(h.core.failures, [expected]);
        assert.equal(h.createdRunners, 0);
      }
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
});

describe('v2 code-scanning SARIF', () => {
  let root: string;
  let workspace: string;

  const located = (uri: string, startLine: number, extra: Record<string, unknown> = {}): ScanResult => ({
    level: 'error',
    ruleId: 'DOS6730',
    message: { text: 'Workflow grants write-all' },
    locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine } } }],
    properties: { commitSha: SHA },
    ...extra,
  });

  beforeEach(() => {
    root = tempDir('v2cs');
    workspace = path.join(root, 'workspace');
    fs.mkdirSync(path.join(workspace, '.github', 'workflows'), { recursive: true });
    fs.writeFileSync(path.join(workspace, '.github', 'workflows', 'ci.yml'), 'name: ci\non: push\npermissions: write-all\njobs: {}\n');
  });

  afterEach(() => {
    fs.rmSync(root, { recursive: true, force: true });
  });

  function harness(inputs: Record<string, string> = { 'code-scanning-sarif': 'true' }, repository = 'Contoso/app'): MainHarness {
    return mainHarness(root, inputs, { GITHUB_REPOSITORY: repository, GITHUB_SHA: SHA, GITHUB_WORKSPACE: workspace });
  }

  it('keeps only results with a real file and line of the checked-out commit', async () => {
    const h = harness();
    scanWith(h, {
      results: [
        located('.github/workflows/ci.yml', 3),
        // Posture finding as the v6 scanner writes it today.
        located('github.com/contoso/app', 1, { locations: [{ physicalLocation: { artifactLocation: { uri: 'github.com/contoso/app', uriBaseId: 'file:///' }, region: { startLine: 1 } } }] }),
        located('.github/workflows/ci.yml', 3, { properties: { commitSha: 'd'.repeat(40) } }),
        located('.github/workflows/ci.yml', 5),
        located('../outside.yml', 1),
        located('.github/workflows/missing.yml', 1),
        { level: 'warning' },
      ],
    });
    await runAction(h.deps);
    assert.deepEqual(h.core.failures, []);
    const file = String(h.core.outputs['code-scanning-sarif-file']);
    assert.equal(file, path.join(reportDir(h), CODE_SCANNING_SARIF_NAME));
    const sarif = JSON.parse(fs.readFileSync(file, 'utf8')) as { runs: { automationDetails: { id: string }; results: Record<string, unknown>[] }[] };
    assert.equal(sarif.runs.length, 1);
    assert.equal(sarif.runs[0].automationDetails.id, 'devopsshield/github/contoso/');
    assert.equal(sarif.runs[0].results.length, 1);
    const [result] = sarif.runs[0].results;
    assert.deepEqual(result.locations, [{ physicalLocation: { artifactLocation: { uri: '.github/workflows/ci.yml' }, region: { startLine: 3 } } }]);
    assert.match(String((result.partialFingerprints as Record<string, string>)['devopsshield/v1']), /^[0-9a-f]{64}$/);
    assert.ok(h.core.infos.includes(message('CodeScanningWritten', 1, 6)));
    assert.ok(h.summaries[0].includes('Code-scanning SARIF: 1 results'));
  });

  it('writes an empty run for a complete scan with posture findings only (the v6 scanner today)', async () => {
    const h = harness();
    await runAction(h.deps);
    const sarif = JSON.parse(fs.readFileSync(String(h.core.outputs['code-scanning-sarif-file']), 'utf8')) as { runs: { results: unknown[] }[] };
    assert.deepEqual(sarif.runs[0].results, []);
  });

  it('is off by default, skipped for incomplete scans and for repositories outside the organization', async () => {
    const off = harness({});
    await runAction(off.deps);
    assert.equal(off.core.outputs['code-scanning-sarif-file'], '');
    assert.ok(!fs.readdirSync(reportDir(off)).includes(CODE_SCANNING_SARIF_NAME));

    const incomplete = mainHarness(tempDir('v2cs'), { 'code-scanning-sarif': 'true' }, { GITHUB_REPOSITORY: 'contoso/app', GITHUB_SHA: SHA, GITHUB_WORKSPACE: workspace });
    try {
      scanWith(incomplete, { receipt: false });
      await runAction(incomplete.deps);
      assert.equal(incomplete.core.outputs['code-scanning-sarif-file'], '');
      assert.ok(incomplete.core.infos.includes(message('CodeScanningSkipped')));
    } finally {
      fs.rmSync(path.dirname(incomplete.runnerTemp), { recursive: true, force: true });
    }

    const foreign = mainHarness(tempDir('v2cs'), { 'code-scanning-sarif': 'true' }, { GITHUB_REPOSITORY: 'fabrikam/app', GITHUB_SHA: SHA, GITHUB_WORKSPACE: workspace });
    try {
      await runAction(foreign.deps);
      assert.deepEqual(foreign.core.failures, []);
      assert.equal(foreign.core.outputs['code-scanning-sarif-file'], '');
      assert.deepEqual(foreign.core.warnings, [message('CodeScanningOutOfScope')]);
    } finally {
      fs.rmSync(path.dirname(foreign.runnerTemp), { recursive: true, force: true });
    }
  });

  it('scopes to a repository of the organization with a known commit and absolute workspace', () => {
    const base = { organization: 'contoso', repository: 'contoso/app', sha: SHA, workspace };
    assert.equal(codeScanningInScope(base), true);
    for (const change of [
      { repository: 'fabrikam/app' },
      { repository: 'contoso/' },
      { repository: 'contoso' },
      { repository: 'contoso/app/x' },
      { sha: '' },
      { workspace: '' },
      { workspace: 'relative/dir' },
    ]) {
      assert.equal(codeScanningInScope({ ...base, ...change }), false, JSON.stringify(change));
    }
  });

  it('rejects absolute, schemed, encoded-traversal and Windows paths, symlinks and bad regions', () => {
    const context = { organization: 'contoso', repository: 'contoso/app', sha: SHA, workspace };
    fs.writeFileSync(path.join(workspace, 'empty.txt'), '');
    fs.writeFileSync(path.join(workspace, 'one.txt'), 'single line without newline');
    let linked = false;
    try {
      fs.symlinkSync(path.join(workspace, 'one.txt'), path.join(workspace, 'link.txt'));
      linked = true;
    } catch {
      // Symlinks need privileges on some Windows hosts.
    }
    const bad = [
      located('/etc/passwd', 1),
      located('file:///etc/passwd', 1),
      located('a\\b.yml', 1),
      located('%2e%2e/outside.yml', 1),
      located('%E0%A4%A', 1),
      located('./one.txt', 1),
      located('one.txt?x', 1),
      located('one.txt', 0),
      located('one.txt', 1.5),
      located('empty.txt', 1),
      located('one.txt', 2),
      located('one.txt', 1, { locations: [{ physicalLocation: { artifactLocation: { uri: 'one.txt', uriBaseId: 'SRC' }, region: { startLine: 1 } } }] }),
      located('one.txt', 1, { locations: [{ physicalLocation: { artifactLocation: { uri: 'one.txt' } } }] }),
      located('one.txt', 1, { properties: {} }),
      located('one.txt', 1, { ruleId: 7 }),
      located('.github', 1),
      ...(linked ? [located('link.txt', 1)] : []),
    ];
    const good = [
      located('one.txt', 1, { level: 'bogus', message: 'not an object' }),
      located('one.txt', 1, { locations: [{ physicalLocation: { artifactLocation: { uri: 'one.txt', uriBaseId: '%SRCROOT%' }, region: { startLine: 1 } } }] }),
    ];
    const document = scanSarif([...bad, ...good]);
    (document.runs as Record<string, unknown>[]).push('not a run' as unknown as Record<string, unknown>, { results: 'none' });
    ((document.runs as Record<string, unknown>[])[0].tool as { driver: Record<string, unknown> }).driver.rules = [{ id: 'DOS6730', name: 'WorkflowPermissions' }];
    const built = buildCodeScanningSarif(document, context);
    assert.equal(built.kept, 2);
    assert.equal(built.dropped, bad.length);
    const sarif = JSON.parse(built.bytes.toString('utf8')) as { runs: { tool: { driver: { rules: unknown[] } }; results: Record<string, unknown>[] }[] };
    assert.deepEqual(sarif.runs[0].tool.driver.rules, [{ id: 'DOS6730', name: 'WorkflowPermissions' }]);
    assert.equal(sarif.runs[0].results[0].level, 'warning');
    assert.deepEqual(sarif.runs[0].results[0].message, { text: 'DOS6730' });

    const unknownRule = buildCodeScanningSarif(scanSarif([located('one.txt', 1, { ruleId: 'DOS9999' })]), context);
    const parsed = JSON.parse(unknownRule.bytes.toString('utf8')) as { runs: { tool: { driver: { rules: unknown[] } } }[] };
    assert.deepEqual(parsed.runs[0].tool.driver.rules, [{ id: 'DOS9999' }]);
  });
});

describe('run nonce', () => {
  it('generates 256-bit base64url nonces that match the receipt schema', () => {
    const a = newNonce();
    assert.match(a, /^[A-Za-z0-9_-]{43}$/);
    assert.notEqual(a, newNonce());
  });

  it('adds the nonce name before the image and its value only to the child environment', async () => {
    const runner = new FakeRunner(new FakeClock());
    const wrapped = withRunNonce(runner, NONCE);
    await wrapped.run(['run', '-e', 'dosPatToken', 'image@sha256:x'], { secretEnv: { dosPatToken: TOKEN } });
    await wrapped.pull('image', {});
    await wrapped.inspect('c', {});
    await wrapped.stop('c', 1, {});
    await wrapped.kill('c', {});
    await wrapped.remove('c', {});
    const run = runner.calls.find((call) => call.op === 'run');
    assert.deepEqual(run?.args, ['run', '-e', 'dosPatToken', '-e', 'dosRunNonce', 'image@sha256:x']);
    assert.deepEqual(run?.options.secretEnv, { dosPatToken: TOKEN, dosRunNonce: NONCE });
    assert.deepEqual(runner.ops(), ['run', 'pull', 'inspect', 'stop', 'kill', 'remove']);
  });
});
