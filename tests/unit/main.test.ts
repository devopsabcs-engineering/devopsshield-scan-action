import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { STATE_OWNER, STATE_PRIVATE_DIR } from '../../src/core-api';
import { defaultMainDeps, runAction } from '../../src/main';
import { message, PERMISSIONS_URL } from '../../src/messages';
import { DEFAULT_PINS } from '../../src/pins';
import { CSV_NAME, OWNER_LABEL, RECEIPT_NAME, SARIF_NAME, secretForms } from '../../src/vendor/scanner-core/src';
import {
  exited,
  hostDirFromArgs,
  INJECTED_TEXT,
  ok,
  ownerFromArgs,
  sarifDocument,
  tempDir,
  TOKEN,
  writeReports,
} from '../../src/vendor/scanner-core/tests/support/fakes';
import { DOCKER_PATH, FakeCore, GITHUB_COMMAND, IDS, type MainHarness, mainHarness } from '../support/harness';
import { NONCE, writeScan } from '../support/receipts';

const [OWNER, REPORT_ID] = IDS;

function assertNoLeak(h: MainHarness): void {
  const text = h.core.everything() + JSON.stringify(h.summaries);
  assert.ok(!text.includes(TOKEN), 'token leaked to the job log');
  assert.ok(!text.includes('set-output'), 'child output leaked to the job log');
  assert.ok(!text.includes('task.setvariable'), 'child output leaked to the job log');
  for (const call of h.runner.calls) {
    assert.ok(!call.args.some((arg) => arg.includes(TOKEN)), 'token in docker argv');
    assert.ok(!call.args.some((arg) => arg.includes(NONCE)), 'nonce in docker argv');
  }
}

function assertNotStarted(h: MainHarness): void {
  assert.equal(h.createdRunners, 0);
  assert.deepEqual(h.runner.calls, []);
  assert.deepEqual(h.core.outputs, {});
  assert.equal(h.core.state[STATE_OWNER], undefined);
}

function assertNoOutputs(h: MainHarness): void {
  assert.deepEqual(h.core.outputs, {});
  assert.deepEqual(h.summaries, []);
  assert.deepEqual(fs.readdirSync(path.join(h.runnerTemp, 'devopsshield')).filter((name) => !name.endsWith('-diagnostic.log')), []);
}

describe('runAction', () => {
  let root: string;

  beforeEach(() => {
    root = tempDir('action');
  });

  afterEach(() => {
    fs.rmSync(root, { recursive: true, force: true });
  });

  it('scans a GitHub organization and writes validated reports to a fresh RUNNER_TEMP folder', async () => {
    const h = mainHarness(root);
    let listeners = -1;
    const scan = h.runner.onRun;
    h.runner.onRun = (call) => {
      listeners = h.signals.listenerCount('SIGINT') + h.signals.listenerCount('SIGTERM');
      return scan(call);
    };
    await runAction(h.deps);

    assert.deepEqual(h.core.failures, []);
    assert.deepEqual(h.core.secrets, [...secretForms(TOKEN), NONCE]);
    assert.equal(h.core.secrets[0], TOKEN);
    assert.equal(listeners, 2);
    assert.equal(h.signals.listenerCount('SIGINT') + h.signals.listenerCount('SIGTERM'), 0);

    assert.deepEqual(h.runner.ops().slice(0, 2), ['pull', 'run']);
    assert.equal(h.runner.calls[0].target, DEFAULT_PINS.linux);
    const run = h.runner.calls.find((call) => call.op === 'run');
    assert.ok(run);
    const privateDir = path.join(h.runnerTemp, 'devopsshield', OWNER);
    assert.equal(run.args[run.args.length - 1], DEFAULT_PINS.linux);
    assert.equal(hostDirFromArgs(run.args), privateDir);
    assert.equal(ownerFromArgs(run.args), OWNER);
    assert.ok(run.args.includes(`${OWNER_LABEL}=${OWNER}`));
    const typeIndex = run.args.indexOf('dosType=GitHub');
    assert.ok(typeIndex > 0 && run.args[typeIndex - 1] === '-e');
    assert.deepEqual(run.options.secretEnv, { dosPatToken: TOKEN, dosOrganizationName: 'contoso', dosRunNonce: NONCE });
    const nonceIndex = run.args.indexOf('dosRunNonce');
    assert.ok(nonceIndex > 0 && run.args[nonceIndex - 1] === '-e' && nonceIndex < run.args.length - 1);
    assert.deepEqual(h.core.state, { [STATE_OWNER]: OWNER, [STATE_PRIVATE_DIR]: privateDir });

    const reportDir = path.join(h.runnerTemp, 'devopsshield', REPORT_ID);
    assert.deepEqual(h.core.outputs, {
      'scan-status': 'complete',
      'incomplete-reasons': '',
      'sarif-file': path.join(reportDir, SARIF_NAME),
      'csv-file': path.join(reportDir, CSV_NAME),
      'receipt-file': path.join(reportDir, RECEIPT_NAME),
      'code-scanning-sarif-file': '',
      'results-count': 2,
      'error-count': 1,
      'findings-count': 2,
      'critical-count': 0,
      'high-count': 1,
      'medium-count': 1,
      'low-count': 0,
      'policy-conclusion': 'pass',
    });
    assert.deepEqual(fs.readdirSync(reportDir).sort(), [CSV_NAME, RECEIPT_NAME, SARIF_NAME].sort());
    const sarif = fs.readFileSync(path.join(reportDir, SARIF_NAME), 'utf8');
    assert.ok(!sarif.includes('toolExecutionNotifications'));
    assert.ok(!sarif.includes('- Logs:'));
    assert.equal(fs.existsSync(privateDir), false);
    assert.equal(fs.existsSync(`${privateDir}-diagnostic.log`), false);

    assert.ok(h.core.infos.includes(message('ImageSelected', DEFAULT_PINS.linux ?? '')));
    assert.ok(h.core.infos.includes(message('SarifFieldsRedacted', 3)));
    assert.ok(h.core.infos.includes(message('VerifiedScanSummary', 2, 0, 1, 1, 0, 0)));
    assert.ok(h.core.infos.includes(message('ScanVerification', 'complete', '')));
    assert.equal(h.summaries.length, 1);
    const [summary] = h.summaries;
    assert.ok(summary.includes('Scan status: **complete**'));
    assert.ok(summary.includes('| high | 1 |'));
    assert.ok(summary.includes('| error | 1 |'));
    assert.ok(summary.includes('| warning | 1 |'));
    assert.ok(summary.includes('| **total** | **2** |'));
    assert.ok(summary.includes(`Scanner version: ${DEFAULT_PINS.version}`));
    assert.ok(summary.includes(`\`${DEFAULT_PINS.linux}\``));
    assert.ok(summary.includes(PERMISSIONS_URL));
    assertNoLeak(h);
  });

  it('sets an empty csv-file output when the scanner wrote no CSV', async () => {
    const h = mainHarness(root);
    h.runner.onRun = (call) => {
      writeScan(hostDirFromArgs(call.args), { results: [], csv: null, logs: false });
      return Promise.resolve(ok());
    };
    await runAction(h.deps);
    assert.deepEqual(h.core.failures, []);
    assert.equal(h.core.outputs['csv-file'], '');
    assert.equal(h.core.outputs['results-count'], 0);
    assert.equal(h.core.outputs['error-count'], 0);
    assert.ok(!h.core.infos.some((line) => line.startsWith('Removed')));
  });

  it('accepts a pinned image-digest override and reports an unknown scanner version', async () => {
    const override = `docker.io/devopsshield/devopsshield@sha256:${'d'.repeat(64)}`;
    const h = mainHarness(root, { 'image-digest': ` ${override} `, 'timeout-minutes': '360' });
    await runAction(h.deps);
    assert.deepEqual(h.core.failures, []);
    assert.equal(h.runner.calls[0].target, override);
    assert.ok(h.summaries[0].includes('Scanner version: unknown (image-digest override)'));
  });

  it('fails on an image pull failure without starting the scanner', async () => {
    const h = mainHarness(root);
    h.runner.onPull = () => Promise.resolve(exited(1, `denied ${TOKEN}`));
    await runAction(h.deps);
    assert.deepEqual(h.core.failures, [message('ImagePullFailed', '1')]);
    assert.ok(!h.runner.ops().includes('run'));
    assertNoOutputs(h);
    assertNoLeak(h);
  });

  it('fails on a non-zero scanner exit and keeps only a sanitized, neutralized diagnostic', async () => {
    const h = mainHarness(root);
    h.runner.onRun = (call) =>
      Promise.resolve(exited(2, `${INJECTED_TEXT}\n${GITHUB_COMMAND}\n  ::error::x\n##[warning]y\nTOKEN=${call.options.secretEnv?.dosPatToken ?? ''}\n`));
    await runAction(h.deps);
    assert.deepEqual(h.core.failures, [message('ScannerExitCode', '2')]);
    assertNoOutputs(h);
    const diagnostic = `${path.join(h.runnerTemp, 'devopsshield', OWNER)}-diagnostic.log`;
    const text = fs.readFileSync(diagnostic, 'utf8');
    assert.ok(!text.includes(TOKEN));
    assert.ok(text.includes('TOKEN=***'));
    assert.ok(!text.includes('::'));
    assert.ok(!text.includes('##'));
    assert.ok(text.includes(': :set-output name=injected: :pwned'));
    assert.ok(h.core.infos.includes(message('DiagnosticWritten', diagnostic)));
    assertNoLeak(h);
  });

  it('fails on timeout after removing the owned container', async () => {
    const h = mainHarness(root, { 'timeout-minutes': '1' });
    h.runner.onRun = (call) => {
      h.runner.containers.set(call.target, ownerFromArgs(call.args));
      return h.runner.hang(call.options);
    };
    await runAction(h.deps);
    assert.deepEqual(h.core.failures, [message('ScanTimedOut', 1)]);
    assert.ok(h.runner.ops().includes('stop'));
    assert.equal(h.runner.containers.size, 0);
    assertNoOutputs(h);
  });

  it('cancels on SIGTERM, kills and removes the owned container within 5 seconds and writes nothing', async () => {
    const h = mainHarness(root);
    let canceledAt = 0;
    h.runner.onRun = (call) => {
      h.runner.containers.set(call.target, ownerFromArgs(call.args));
      queueMicrotask(() => {
        canceledAt = h.clock.now();
        h.signals.emit('SIGTERM');
        h.signals.emit('SIGINT');
      });
      return h.runner.hang(call.options);
    };
    await runAction(h.deps);
    assert.deepEqual(h.core.failures, [message('ScanCanceled')]);
    const kills = h.runner.calls.filter((call) => call.op === 'kill');
    const remove = h.runner.calls.find((call) => call.op === 'remove');
    assert.equal(kills.length, 1);
    assert.ok(remove && remove.at - canceledAt <= 5_000);
    assert.equal(h.runner.containers.size, 0);
    assertNoOutputs(h);
    assert.equal(fs.existsSync(path.join(h.runnerTemp, 'devopsshield', OWNER)), false);
  });

  it('treats a successful exit without SARIF as a failure that points at token permissions', async () => {
    const h = mainHarness(root);
    h.runner.onRun = () => Promise.resolve(ok());
    await runAction(h.deps);
    assert.equal(h.core.failures.length, 1);
    assert.ok(h.core.failures[0].includes('no report when it collected no evaluation data'));
    assert.ok(h.core.failures[0].includes(PERMISSIONS_URL));
    assertNoOutputs(h);
  });

  it('fails without writing reports when a report contains the token', async () => {
    const h = mainHarness(root);
    h.runner.onRun = (call) => {
      writeReports(hostDirFromArgs(call.args), sarifDocument([], { properties: { header: `Bearer ${TOKEN}` } }));
      return Promise.resolve(ok());
    };
    await runAction(h.deps);
    assert.deepEqual(h.core.failures, [message('ReportContainsSecret')]);
    assertNoOutputs(h);
  });

  it('masks the token and neutralizes workflow commands in unexpected errors', async () => {
    const h = mainHarness(root);
    h.deps.createRunner = () => {
      throw new Error(`boom ${TOKEN}\n${GITHUB_COMMAND}\n${INJECTED_TEXT}`);
    };
    await runAction(h.deps);
    assert.equal(h.core.failures.length, 1);
    const [failure] = h.core.failures;
    assert.ok(failure.startsWith('Unexpected error: boom ***'));
    assert.ok(!failure.includes('::'));
    assert.ok(!failure.includes('##'));
    // The error text itself is relayed, but inert and without the token.
    assert.ok(!h.core.everything().includes(TOKEN));

    const plain = mainHarness(tempDir('action'));
    try {
      plain.deps.createRunner = () => {
        // eslint-disable-next-line @typescript-eslint/only-throw-error -- exercises the non-Error branch
        throw 'plain';
      };
      await runAction(plain.deps);
      assert.deepEqual(plain.core.failures, ['Unexpected error: plain']);
    } finally {
      fs.rmSync(path.dirname(plain.runnerTemp), { recursive: true, force: true });
    }
  });

  it('validates inputs before starting Docker', async () => {
    const cases: [Record<string, string>, string][] = [
      [{ organization: '' }, message('OrganizationInvalid')],
      [{ organization: '-contoso' }, message('OrganizationInvalid')],
      [{ organization: 'contoso/repo' }, message('OrganizationInvalid')],
      [{ organization: 'https://github.com/contoso' }, message('OrganizationInvalid')],
      [{ organization: 'a'.repeat(40) }, message('OrganizationInvalid')],
      [{ 'timeout-minutes': '0' }, message('TimeoutInvalid')],
      [{ 'timeout-minutes': '361' }, message('TimeoutInvalid')],
      [{ 'image-digest': 'devopsshield/devopsshield:latest' }, message('ImageOverrideInvalid')],
      [{ token: '' }, message('TokenMissing')],
    ];
    for (const [inputs, expected] of cases) {
      const h = mainHarness(root, inputs);
      await runAction(h.deps);
      assert.deepEqual(h.core.failures, [expected], JSON.stringify(inputs));
      assertNotStarted(h);
    }
  });

  it('fails fast on Windows and macOS runners after masking the token', async () => {
    for (const platform of ['win32', 'darwin'] as const) {
      const h = mainHarness(root);
      h.deps.platform = platform;
      await runAction(h.deps);
      assert.deepEqual(h.core.failures, [message('PlatformUnsupported', platform)]);
      assert.equal(h.core.secrets[0], TOKEN);
      assert.ok(!h.core.reads.includes('organization'));
      assertNotStarted(h);
    }
  });

  it('fails fast on GitHub Enterprise Server, GHE.com and unset API URLs', async () => {
    for (const [apiUrl, shown] of [
      ['https://ghes.contoso.com/api/v3', 'https://ghes.contoso.com/api/v3'],
      ['https://api.contoso.ghe.com', 'https://api.contoso.ghe.com'],
      [undefined, '(unset)'],
    ] as const) {
      const h = mainHarness(root, {}, { GITHUB_API_URL: apiUrl });
      await runAction(h.deps);
      assert.deepEqual(h.core.failures, [message('GitHubHostUnsupported', shown)]);
      assertNotStarted(h);
    }
    const slash = mainHarness(root, {}, { GITHUB_API_URL: 'https://api.github.com/' });
    await runAction(slash.deps);
    assert.deepEqual(slash.core.failures, []);
  });

  it('fails when RUNNER_TEMP or docker is missing', async () => {
    const noTemp = mainHarness(root, {}, { RUNNER_TEMP: '' });
    await runAction(noTemp.deps);
    assert.deepEqual(noTemp.core.failures, [message('RunnerTempMissing')]);
    assertNotStarted(noTemp);

    const noDocker = mainHarness(root);
    noDocker.deps.findDocker = () => undefined;
    await runAction(noDocker.deps);
    assert.deepEqual(noDocker.core.failures, [message('DockerNotFound')]);
    assertNotStarted(noDocker);
  });

  it('keeps a successful scan successful when the job summary cannot be written', async () => {
    const h = mainHarness(root);
    h.deps.writeSummary = () => Promise.reject(new Error('GITHUB_STEP_SUMMARY is not set'));
    await runAction(h.deps);
    assert.deepEqual(h.core.failures, []);
    assert.ok(h.core.infos.includes(message('SummaryFailed', 'GITHUB_STEP_SUMMARY is not set')));
    assert.equal(h.core.outputs['results-count'], 2);

    const nonError = mainHarness(tempDir('action'));
    try {
      nonError.deps.writeSummary = () => {
        // eslint-disable-next-line @typescript-eslint/prefer-promise-reject-errors -- exercises the non-Error branch
        return Promise.reject('plain');
      };
      await runAction(nonError.deps);
      assert.ok(nonError.core.infos.includes(message('SummaryFailed', 'plain')));
    } finally {
      fs.rmSync(path.dirname(nonError.runnerTemp), { recursive: true, force: true });
    }
  });

  it('isolates parallel runs in one job', async () => {
    const runs = [mainHarness(root), mainHarness(root), mainHarness(root)];
    runs.forEach((h, index) => {
      let next = 0;
      h.deps.newId = () => `00000000-0000-4000-8000-${String(index * 10 + next++).padStart(12, '0')}`;
    });
    await Promise.all(runs.map((h) => runAction(h.deps)));
    const sarifFiles = runs.map((h) => String(h.core.outputs['sarif-file']));
    assert.equal(new Set(sarifFiles).size, runs.length);
    for (const h of runs) {
      assert.deepEqual(h.core.failures, []);
    }
  });

  it('wires production dependencies', async () => {
    const core = new FakeCore();
    const summaries: string[] = [];
    const deps = defaultMainDeps(core, (markdown) => {
      summaries.push(markdown);
      return Promise.resolve();
    });
    assert.equal(deps.core, core);
    assert.equal(deps.platform, process.platform);
    assert.equal(deps.env, process.env);
    assert.equal(deps.signals, process);
    assert.match(deps.newId(), /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
    assert.match(deps.newNonce(), /^[A-Za-z0-9_-]{43}$/);
    assert.ok(deps.createRunner(DOCKER_PATH));
    assert.equal(deps.findDocker(''), undefined);
    await deps.clock.sleep(1);
    await deps.writeSummary('x');
    assert.deepEqual(summaries, ['x']);
  });
});
