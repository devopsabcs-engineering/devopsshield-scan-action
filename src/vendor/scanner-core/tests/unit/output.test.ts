import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { TaskError } from '../../src/errors';
import {
  collectReports,
  containsSecret,
  createPrivateDir,
  CSV_NAME,
  diagnosticPath,
  MAX_REPORT_BYTES,
  parseSarif,
  redactSarifLogs,
  removePrivateDir,
  SARIF_NAME,
  validateReports,
  writePublishFolder,
} from '../../src/output';
import { sarifDocument, sarifWithLogs, tempDir, TOKEN, writeReports } from '../support/fakes';

function throwsKey(action: () => unknown, key: string): void {
  assert.throws(action, (error: unknown) => error instanceof TaskError && error.key === key);
}

/** Creates a link to `target`; returns a skip reason when this host cannot create one. */
function link(target: string, linkPath: string, kind: 'file' | 'dir'): string | undefined {
  try {
    fs.symlinkSync(target, linkPath, kind);
    return undefined;
  } catch (error) {
    if (process.platform !== 'win32') {
      throw error;
    }
  }
  if (kind === 'dir') {
    fs.symlinkSync(target, linkPath, 'junction');
    return undefined;
  }
  return 'file symlinks need Developer Mode or SeCreateSymbolicLinkPrivilege on Windows';
}

describe('output validation', () => {
  let root: string;
  let dir: string;

  beforeEach(() => {
    root = tempDir('out');
    dir = createPrivateDir(root, 'run-1');
  });

  afterEach(() => {
    fs.rmSync(root, { recursive: true, force: true });
  });

  it('creates a private parent and a fresh, empty, writable run directory', () => {
    assert.equal(dir, path.join(root, 'devopsshield', 'run-1'));
    assert.deepEqual(fs.readdirSync(dir), []);
    assert.equal(diagnosticPath(dir), `${dir}-diagnostic.log`);
    if (process.platform !== 'win32') {
      assert.equal(fs.statSync(path.dirname(dir)).mode & 0o777, 0o700);
      assert.equal(fs.statSync(dir).mode & 0o777, 0o777);
    }
    assert.throws(() => createPrivateDir(root, 'run-1'), /EEXIST/);
  });

  it('removes the run directory', () => {
    writeReports(dir);
    assert.equal(removePrivateDir(dir), true);
    assert.equal(fs.existsSync(dir), false);
    assert.equal(removePrivateDir(dir), true);
  });

  it('accepts valid SARIF and CSV, counts levels and removes log fields', () => {
    writeReports(dir);
    const reports = validateReports(dir, TOKEN);
    assert.deepEqual(reports.counts, { total: 2, error: 1, warning: 1, note: 0 });
    assert.equal(reports.redactedFields, 3);
    assert.deepEqual(
      reports.files.map((file) => file.name),
      [SARIF_NAME, CSV_NAME],
    );
    const published = JSON.parse(reports.files[0].bytes.toString('utf8')) as { runs: Record<string, unknown>[] };
    const run = published.runs[0] as { invocations: Record<string, unknown>[]; automationDetails: { description: Record<string, string> } };
    assert.equal('toolExecutionNotifications' in run.invocations[0], false);
    assert.equal(run.automationDetails.description.text, 'Overview');
    assert.equal(run.automationDetails.description.markdown, '**Overview**');
    assert.ok(!reports.files[0].bytes.toString('utf8').includes('Logs:'));
  });

  it('keeps original bytes when nothing is redacted and the CSV is optional', () => {
    const raw = `\uFEFF${JSON.stringify(sarifDocument([{ level: 'note' }, {}, { level: 'none' }]))}`;
    writeReports(dir, raw, null);
    const reports = validateReports(dir, TOKEN);
    assert.deepEqual(reports.counts, { total: 3, error: 0, warning: 1, note: 1 });
    assert.equal(reports.redactedFields, 0);
    assert.equal(reports.files.length, 1);
    assert.equal(reports.files[0].bytes.toString('utf8'), raw);
  });

  it('fails when the SARIF is missing', () => {
    writeReports(dir, undefined, 'a,b\n');
    fs.rmSync(path.join(dir, SARIF_NAME));
    throwsKey(() => validateReports(dir, TOKEN), 'ReportSarifMissing');
  });

  it('ignores a stale SARIF in parent directories', () => {
    writeReports(path.dirname(dir));
    writeReports(root);
    throwsKey(() => validateReports(dir, TOKEN), 'ReportSarifMissing');
  });

  it('rejects extra files and directories', () => {
    writeReports(dir);
    fs.writeFileSync(path.join(dir, 'assessment.db'), 'x');
    fs.mkdirSync(path.join(dir, 'logs'));
    assert.throws(
      () => collectReports(dir),
      (error: unknown) => error instanceof TaskError && error.key === 'ReportUnexpectedEntries' && error.args[0] === 2,
    );
  });

  it('rejects a directory carrying the report name', () => {
    fs.mkdirSync(path.join(dir, SARIF_NAME));
    throwsKey(() => collectReports(dir), 'ReportUnexpectedEntries');
  });

  it('rejects a SARIF file symlink pointing outside the run directory', function () {
    const outside = path.join(root, 'outside.sarif');
    fs.writeFileSync(outside, JSON.stringify(sarifDocument([])));
    const reason = link(outside, path.join(dir, SARIF_NAME), 'file');
    if (reason !== undefined) {
      console.warn(`      skipped: ${reason}`);
      this.skip();
    }
    throwsKey(() => collectReports(dir), 'ReportUnexpectedEntries');
  });

  it('rejects a directory link or junction carrying the report name', () => {
    const outside = path.join(root, 'outside');
    fs.mkdirSync(outside);
    writeReports(outside);
    link(outside, path.join(dir, SARIF_NAME), 'dir');
    assert.equal(fs.lstatSync(path.join(dir, SARIF_NAME)).isSymbolicLink(), true);
    throwsKey(() => collectReports(dir), 'ReportUnexpectedEntries');
  });

  it('rejects oversized reports', () => {
    writeReports(dir);
    fs.truncateSync(path.join(dir, CSV_NAME), MAX_REPORT_BYTES + 1);
    assert.throws(
      () => collectReports(dir),
      (error: unknown) => error instanceof TaskError && error.key === 'ReportTooLarge' && error.args[0] === CSV_NAME,
    );
  });

  it('rejects JSON written to the CSV', () => {
    writeReports(dir, sarifDocument([]), '  [{"Id":1}]');
    throwsKey(() => validateReports(dir, TOKEN), 'ReportCsvInvalid');
    writeReports(dir, sarifDocument([]), '\uFEFF{"Id":1}');
    throwsKey(() => validateReports(dir, TOKEN), 'ReportCsvInvalid');
  });

  const tokenForms: [string, string][] = [
    ['raw', TOKEN],
    ['base64', Buffer.from(TOKEN).toString('base64')],
    ['PAT basic header', Buffer.from(`:${TOKEN}`).toString('base64')],
  ];
  for (const [label, form] of tokenForms) {
    it(`fails without publishing when a report contains the ${label} token`, () => {
      writeReports(dir, sarifDocument([], { properties: { leaked: form } }));
      throwsKey(() => validateReports(dir, TOKEN), 'ReportContainsSecret');
      writeReports(dir, sarifDocument([]), `a,b\n${form},x\n`);
      throwsKey(() => validateReports(dir, TOKEN), 'ReportContainsSecret');
    });
  }

  it('detects URL-encoded tokens that differ from the raw form', () => {
    const special = 'tok/en+==';
    assert.equal(containsSecret(Buffer.from(`x=${encodeURIComponent(special)}`), special), true);
    assert.equal(containsSecret(Buffer.from('clean'), special), false);
    assert.equal(containsSecret(Buffer.from('anything'), ''), false);
  });

  const invalidSarif: [string, string][] = [
    ['not JSON', '{'],
    ['wrong version', JSON.stringify({ version: '2.0.0', runs: [{}] })],
    ['no runs', JSON.stringify({ version: '2.1.0', runs: [] })],
    ['runs not array', JSON.stringify({ version: '2.1.0', runs: {} })],
    ['array document', '[]'],
    ['run not object', JSON.stringify({ version: '2.1.0', runs: [1] })],
    ['results not array', JSON.stringify({ version: '2.1.0', runs: [{ results: {} }] })],
    ['result not object', JSON.stringify({ version: '2.1.0', runs: [{ results: ['x'] }] })],
    ['unknown level', JSON.stringify({ version: '2.1.0', runs: [{ results: [{ level: 'critical' }] }] })],
    ['non-string level', JSON.stringify({ version: '2.1.0', runs: [{ results: [{ level: 3 }] }] })],
  ];
  for (const [label, text] of invalidSarif) {
    it(`rejects SARIF that is ${label}`, () => {
      throwsKey(() => parseSarif(Buffer.from(text)), 'ReportSarifInvalid');
    });
  }

  it('accepts runs without results', () => {
    assert.deepEqual(parseSarif(Buffer.from(JSON.stringify({ version: '2.1.0', runs: [{}] }))).counts, {
      total: 0,
      error: 0,
      warning: 0,
      note: 0,
    });
  });

  it('redacts only log-bearing fields', () => {
    const document = sarifDocument([], {
      invocations: [{ executionSuccessful: true }, 'odd'],
      automationDetails: { description: { text: 'No logs here', markdown: 7 } },
    });
    assert.equal(redactSarifLogs(document), 0);
    const logged = sarifDocument([], { automationDetails: { description: { text: '- Logs: everything' } } });
    assert.equal(redactSarifLogs(logged), 1);
    assert.equal(redactSarifLogs(sarifDocument([], { automationDetails: 'x' })), 0);
  });

  it('publishes into a fresh per-run folder only', () => {
    const staging = path.join(root, 'staging');
    fs.mkdirSync(staging);
    writeReports(staging);
    writeReports(dir);
    const reports = validateReports(dir, TOKEN);
    const destination = writePublishFolder(staging, 'run-1', reports.files);
    assert.equal(destination, path.join(staging, 'devopsshield', 'run-1'));
    assert.deepEqual(fs.readdirSync(destination).sort(), [CSV_NAME, SARIF_NAME].sort());
    assert.deepEqual(fs.readFileSync(path.join(destination, SARIF_NAME)), reports.files[0].bytes);
    assert.throws(() => writePublishFolder(staging, 'run-1', reports.files), /EEXIST/);
  });
});

describe('output fixtures', () => {
  it('builds SARIF with logs for the scanner exporter shape', () => {
    assert.equal(redactSarifLogs(sarifWithLogs()), 3);
  });
});
