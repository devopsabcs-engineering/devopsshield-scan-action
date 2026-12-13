import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { TaskError } from '../../src/errors';
import { CSV_NAME, MAX_REPORT_BYTES, SARIF_NAME } from '../../src/output';
import {
  MAX_RECEIPT_BYTES,
  RECEIPT_SCHEMA_ID,
  ReceiptReportInput,
  ScanReceiptV1,
  severityGate,
  SeverityCounts,
  SeverityThreshold,
  validateReceiptSchema,
  verifyReceipt,
  VerifyReceiptOptions,
} from '../../src/receipt';
import { tempDir } from '../support/fakes';

const NONCE = 'n'.repeat(40);
const GUID = '0f8fad5b-d9cb-469f-a165-70867728950e';
const ORG = 'contoso';

function sha256(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex');
}

function sarifBytes(results: number, guid = GUID, runs = 1): Buffer {
  const run = { automationDetails: { guid }, results: Array.from({ length: results }, () => ({ level: 'error' })) };
  return Buffer.from(JSON.stringify({ version: '2.1.0', runs: Array.from({ length: runs }, () => run) }), 'utf8');
}

const CSV = Buffer.from('Policy,Resource\nDOS1,a\nDOS1,b\nDOS1,c\n', 'utf8');
const EMPTY_SARIF = sarifBytes(0);
const EMPTY_REPORTS: ReceiptReportInput[] = [
  { name: SARIF_NAME, bytes: EMPTY_SARIF },
  { name: CSV_NAME, bytes: CSV },
];

function completeReceipt(sarif: Buffer = sarifBytes(3)): ScanReceiptV1 {
  const ids = ['a', 'b', 'c', 'd', 'e'].map((id) => sha256(Buffer.from(id)));
  return {
    schema: RECEIPT_SCHEMA_ID,
    nonce: NONCE,
    assessmentId: GUID.toUpperCase(),
    producer: { product: 'DevOps Shield', version: '6.0.400', sourceSha: null, imageDigest: null, platform: 'linux/amd64' },
    provider: 'AzureDevOps',
    target: {
      requestedOrganization: 'https://dev.azure.com/Contoso',
      normalizedOrganization: 'Contoso',
      effectiveOrganizationId: GUID,
      orgIdSynthetic: false,
    },
    scope: { declared: 'visibleScope', label: 'visible', tier: 'licensed', includedQuantityCap: null, capped: false, resourcesExcludedByCap: 0 },
    policy: { revision: sha256(Buffer.from('policy')), assignedControlIds: ['DOS1'] },
    stages: [{ name: 'PolicyEvaluation', status: 'Completed', startedUtc: '2026-12-12T00:00:00Z', durationSeconds: 3 }],
    inventory: {
      complete: true,
      evaluatedResources: 5,
      collections: [
        { resourceType: 'Repository', evaluatedResources: 5, resourceIdSha256: ids, authFailures: 0, rateLimited: 0, failedRequests: 0, complete: true },
      ],
    },
    controls: [
      {
        controlId: 'DOS1',
        assigned: true,
        severity: 'high',
        evaluatorRan: true,
        applicable: 5,
        compliant: 2,
        nonCompliant: 3,
        skipped: 0,
        skipReasons: { tierRequired: 0, featureDisabled: 0, rateLimited: 0, unknown: 0 },
        notEvaluated: 0,
        failed: 0,
        excludedByCap: 0,
      },
    ],
    findings: { count: 3, bySeverity: { critical: 1, high: 1, medium: 1, low: 0, unknown: 0 } },
    reports: [
      { name: CSV_NAME, sha256: sha256(CSV), bytes: CSV.length, records: 3 },
      { name: SARIF_NAME, sha256: sha256(sarif), bytes: sarif.length, records: 3 },
    ],
    timing: { startedUtc: '2026-12-12T00:00:00Z', endedUtc: '2026-12-12T00:01:00Z' },
    verdict: { status: 'complete', reasonCodes: [] },
  };
}

function options(receipt: unknown, overrides: Partial<VerifyReceiptOptions> = {}, sarif: Buffer = sarifBytes(3)): VerifyReceiptOptions {
  return {
    receipt: Buffer.from(JSON.stringify(receipt), 'utf8'),
    expectedNonce: NONCE,
    expectedProvider: 'AzureDevOps',
    expectedOrganization: ` ${ORG} `,
    sarifRunGuid: GUID,
    reports: [
      { name: SARIF_NAME, bytes: sarif },
      { name: CSV_NAME, bytes: CSV },
    ],
    ...overrides,
  };
}

function incomplete(receipt: ScanReceiptV1, ...codes: string[]): ScanReceiptV1 {
  receipt.verdict = { status: 'incomplete', reasonCodes: codes };
  return receipt;
}

type Case = [name: string, mutate: (r: ScanReceiptV1) => unknown, overrides: Partial<VerifyReceiptOptions>, status: string, reasons: string[]];

describe('verifyReceipt', () => {
  it('accepts a complete receipt bound to this run and returns its severity counts', () => {
    const result = verifyReceipt(options(completeReceipt()));
    assert.deepEqual(result.reasons, []);
    assert.equal(result.status, 'complete');
    assert.deepEqual(result.counts, { total: 3, critical: 1, high: 1, medium: 1, low: 0, unknown: 0 });
    assert.equal(result.receipt?.assessmentId, GUID.toUpperCase());
  });

  it('accepts the receipt as JSON text with a BOM-free string, a BOM-prefixed buffer, or a parsed object', () => {
    const receipt = completeReceipt();
    assert.equal(verifyReceipt(options(receipt, { receipt: JSON.stringify(receipt) })).status, 'complete');
    const bom = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(JSON.stringify(receipt))]);
    assert.equal(verifyReceipt(options(receipt, { receipt: bom })).status, 'complete');
    assert.equal(verifyReceipt(options(receipt, { receipt })).status, 'complete');
  });

  const cases: Case[] = [
    // Incomplete: coverage gaps
    ['missing expected nonce', (r) => r, { expectedNonce: undefined }, 'incomplete', ['nonceMissing']],
    ['null receipt nonce', (r) => { r.nonce = null; return incomplete(r, 'NONCE_MISSING'); }, {}, 'incomplete', ['NONCE_MISSING', 'nonceMissing', 'producerIncomplete']],
    ['no SARIF run GUID from the consumer', (r) => r, { sarifRunGuid: undefined }, 'incomplete', ['assessmentIdUnverified']],
    ['capped scope', (r) => { r.scope.capped = true; return r; }, {}, 'incomplete', ['capped']],
    ['freemium tier', (r) => { r.scope.tier = 'freemium'; return incomplete(r, 'CAPPED_TIER'); }, {}, 'incomplete', ['CAPPED_TIER', 'capped', 'producerIncomplete']],
    ['resources excluded by cap', (r) => { r.scope.resourcesExcludedByCap = 2; return r; }, {}, 'incomplete', ['capped']],
    ['control excluded by cap', (r) => { r.controls[0].excludedByCap = 1; return r; }, {}, 'incomplete', ['capped']],
    ['unknown tier', (r) => { r.scope.tier = null; return r; }, {}, 'incomplete', ['evidenceUnavailable:scope.tier']],
    ['synthetic organization ID', (r) => { r.target.orgIdSynthetic = true; return r; }, {}, 'incomplete', ['orgIdSynthetic']],
    ['unknown org ID provenance', (r) => { r.target.orgIdSynthetic = null; return r; }, {}, 'incomplete', ['evidenceUnavailable:target.orgIdSynthetic']],
    ['missing effective org ID', (r) => { r.target.effectiveOrganizationId = null; return r; }, {}, 'incomplete', ['evidenceUnavailable:target.effectiveOrganizationId']],
    ['auth failures', (r) => { r.inventory.collections[0].authFailures = 2; return r; }, {}, 'incomplete', ['authFailures']],
    ['rate limited collection', (r) => { r.inventory.collections[0].rateLimited = 1; return r; }, {}, 'incomplete', ['rateLimited']],
    ['failed requests', (r) => { r.inventory.collections[0].failedRequests = 1; return r; }, {}, 'incomplete', ['requestFailed']],
    ['diagnostics unavailable', (r) => { r.inventory.collections[0].authFailures = null; return r; }, {}, 'incomplete', ['evidenceUnavailable:diagnostics']],
    ['incomplete collection', (r) => { r.inventory.collections[0].complete = false; return r; }, {}, 'incomplete', ['inventoryIncomplete']],
    ['inventory completeness unknown', (r) => { r.inventory.complete = null; return r; }, {}, 'incomplete', ['inventoryIncomplete']],
    ['inventory totals disagree', (r) => { r.inventory.evaluatedResources = 6; return r; }, {}, 'incomplete', ['inventoryInconsistent']],
    ['collection count disagrees with hashes', (r) => { r.inventory.collections[0].resourceIdSha256.pop(); return r; }, {}, 'incomplete', ['inventoryInconsistent']],
    ['failed stage', (r) => { r.stages![0].status = 'Failed'; return r; }, {}, 'incomplete', ['stageNotCompleted']],
    ['stages unavailable', (r) => { r.stages = null; return r; }, {}, 'incomplete', ['evidenceUnavailable:stages']],
    ['assigned control missing', (r) => { r.policy.assignedControlIds = ['DOS1', 'DOS2']; return r; }, {}, 'incomplete', ['controlNotEvaluated']],
    ['evaluator did not run', (r) => { r.controls[0].evaluatorRan = false; return r; }, {}, 'incomplete', ['controlNotEvaluated']],
    ['rows not evaluated', (r) => { r.controls[0].notEvaluated = 1; r.controls[0].compliant = 1; return r; }, {}, 'incomplete', ['controlNotEvaluated']],
    ['evaluator unknown', (r) => { r.controls[0].evaluatorRan = null; return r; }, {}, 'incomplete', ['controlNotEvaluated', 'evidenceUnavailable:diagnostics']],
    ['control evaluation threw', (r) => { r.controls[0].failed = 1; return r; }, {}, 'incomplete', ['controlFailed']],
    ['skip as rate limited', (r) => setSkip(r, 'rateLimited'), {}, 'incomplete', ['CONTROL_SKIP_DISALLOWED', 'RATE_LIMITED', 'controlSkipDisallowed', 'producerIncomplete', 'rateLimited']],
    ['skip for unknown reason', (r) => setSkip(r, 'unknown'), {}, 'incomplete', ['CONTROL_SKIP_DISALLOWED', 'controlSkipDisallowed', 'producerIncomplete']],
    ['allowed tier skip', (r) => setSkip(r, 'tierRequired'), {}, 'complete', []],
    ['allowed feature skip', (r) => setSkip(r, 'featureDisabled'), {}, 'complete', []],
    ['skip reasons disagree', (r) => { setSkip(r, 'tierRequired'); r.controls[0].skipReasons.tierRequired = 0; return r; }, {}, 'incomplete', ['controlCountsInconsistent']],
    ['no assigned controls', (r) => { r.policy.assignedControlIds = []; r.controls[0].assigned = false; return r; }, {}, 'incomplete', ['noAssignedControls']],
    ['assigned controls unavailable', (r) => { r.policy.assignedControlIds = null; return r; }, {}, 'incomplete', ['evidenceUnavailable:policy.assignedControlIds']],
    ['zero inventory', (r) => emptyScope(r), { reports: EMPTY_REPORTS }, 'incomplete', ['ZERO_INVENTORY', 'producerIncomplete', 'zeroInventory']],
    ['zero inventory with allowEmptyScope', (r) => emptyScope(r), { reports: EMPTY_REPORTS, allowEmptyScope: true }, 'complete', []],
    ['producer says incomplete', (r) => incomplete(r, 'REQUEST_FAILED'), {}, 'incomplete', ['REQUEST_FAILED', 'producerIncomplete']],
    ['SARIF records disagree with findings', (r) => { r.findings = { count: 2, bySeverity: { critical: 1, high: 1, medium: 0, low: 0, unknown: 0 } }; return r; }, {}, 'incomplete', ['findingsCountMismatch']],
    // Invalid: not bound to this run, or not the bytes it describes
    ['nonce mismatch', (r) => r, { expectedNonce: 'x'.repeat(40) }, 'invalid', ['nonceMismatch']],
    ['GUID mismatch', (r) => r, { sarifRunGuid: '11111111-1111-1111-1111-111111111111' }, 'invalid', ['assessmentIdMismatch']],
    ['receipt assessment differs from the SARIF', (r) => { r.assessmentId = '22222222-2222-2222-2222-222222222222'; return r; }, {}, 'invalid', ['assessmentIdMismatch']],
    ['provider mismatch', (r) => r, { expectedProvider: 'GitHub' }, 'invalid', ['providerMismatch']],
    ['organization mismatch', (r) => r, { expectedOrganization: 'fabrikam' }, 'invalid', ['organizationMismatch']],
    ['image digest mismatch', (r) => { r.producer.imageDigest = `sha256:${'a'.repeat(64)}`; return r; }, { expectedImageDigest: `sha256:${'b'.repeat(64)}` }, 'invalid', ['imageDigestMismatch']],
    ['image digest match', (r) => { r.producer.imageDigest = `sha256:${'a'.repeat(64)}`; return r; }, { expectedImageDigest: `sha256:${'A'.repeat(64)}` }, 'complete', []],
    ['null image digest is not a mismatch', (r) => r, { expectedImageDigest: `sha256:${'b'.repeat(64)}` }, 'complete', []],
    ['CSV hash mismatch', (r) => { r.reports[0].sha256 = 'f'.repeat(64); return r; }, {}, 'invalid', [`reportHashMismatch:${CSV_NAME}`]],
    ['CSV size mismatch', (r) => { r.reports[0].bytes += 1; return r; }, {}, 'invalid', [`reportSizeMismatch:${CSV_NAME}`]],
    ['SARIF hash mismatch', (r) => r, { reports: [{ name: SARIF_NAME, bytes: Buffer.from(JSON.stringify(JSON.parse(sarifBytes(3).toString('utf8')), null, 2)) }, { name: CSV_NAME, bytes: CSV }] }, 'invalid', [`reportHashMismatch:${SARIF_NAME}`, `reportSizeMismatch:${SARIF_NAME}`]],
    ['report listed but not provided', (r) => r, { reports: [{ name: SARIF_NAME, bytes: sarifBytes(3) }] }, 'invalid', [`reportMissing:${CSV_NAME}`]],
    ['report provided but not listed', (r) => { r.reports.shift(); return r; }, {}, 'invalid', [`reportNotInReceipt:${CSV_NAME}`]],
    ['no SARIF anywhere', (r) => { r.reports.pop(); return r; }, { reports: [{ name: CSV_NAME, bytes: CSV }] }, 'invalid', [`reportMissing:${SARIF_NAME}`]],
    ['unexpected report name', (r) => r, { reports: [{ name: SARIF_NAME, bytes: sarifBytes(3) }, { name: CSV_NAME, bytes: CSV }, { name: 'x.json', bytes: CSV }] }, 'invalid', ['reportUnexpected']],
    ['report provided twice', (r) => r, { reports: [{ name: SARIF_NAME, bytes: sarifBytes(3) }, { name: CSV_NAME, bytes: CSV }, { name: CSV_NAME, bytes: CSV }] }, 'invalid', [`reportDuplicate:${CSV_NAME}`]],
    ['report listed twice', (r) => { r.reports.push({ ...r.reports[0] }); return r; }, {}, 'invalid', [`reportDuplicate:${CSV_NAME}`]],
    ['report without bytes or path', (r) => r, { reports: [{ name: SARIF_NAME, bytes: sarifBytes(3) }, { name: CSV_NAME }] }, 'invalid', [`reportUnreadable:${CSV_NAME}`]],
    ['severity counts disagree with count', (r) => { r.findings.bySeverity.low = 1; return r; }, {}, 'invalid', ['findingsSeverityMismatch']],
    ['duplicate control', (r) => { r.controls.push({ ...r.controls[0] }); return r; }, {}, 'invalid', ['controlDuplicate']],
    ['control assignment disagrees with policy', (r) => { r.controls[0].assigned = false; return r; }, {}, 'invalid', ['controlAssignmentMismatch']],
    ['unknown field', (r) => ({ ...r, extra: 1 }), {}, 'invalid', ['unknownField:extra']],
    ['unknown nested field with hostile key', (r) => { (r.scope as Record<string, unknown>)['##vso[x]'] = true; return r; }, {}, 'invalid', ['unknownField:scope.??vso?x?']],
    ['unknown reason code', (r) => incomplete(r, 'BRAND_NEW'), {}, 'invalid', ['unknownReasonCode:verdict.reasonCodes[0]']],
    ['complete verdict with reason codes', (r) => { r.verdict.reasonCodes = ['RATE_LIMITED']; return r; }, {}, 'invalid', ['schemaViolation:verdict.reasonCodes']],
    ['incomplete verdict without reason codes', (r) => incomplete(r), {}, 'invalid', ['schemaViolation:verdict.reasonCodes']],
    ['wrong schema version', (r) => ({ ...r, schema: 'devopsshield.scan-receipt/v2' }), {}, 'invalid', ['schemaMismatch']],
    ['not an object', () => [1], {}, 'invalid', ['schemaMismatch']],
    ['missing required field', (r) => { delete (r as Partial<ScanReceiptV1>).timing; return r; }, {}, 'invalid', ['schemaViolation:timing']],
    ['wrong type', (r) => { (r.findings as Record<string, unknown>).count = '3'; return r; }, {}, 'invalid', ['schemaViolation:findings.count']],
    ['malformed nonce', (r) => { r.nonce = 'short'; return r; }, {}, 'invalid', ['schemaViolation:nonce']],
    ['negative count', (r) => { r.controls[0].skipped = -1; return r; }, {}, 'invalid', ['schemaViolation:controls[0].skipped']],
    ['empty stage list', (r) => { r.stages = []; return r; }, {}, 'invalid', ['schemaViolation:stages']],
    ['duplicate assigned IDs', (r) => { r.policy.assignedControlIds = ['DOS1', 'DOS1']; return r; }, {}, 'invalid', ['schemaViolation:policy.assignedControlIds']],
    ['empty end time', (r) => { r.timing.endedUtc = ''; return r; }, {}, 'invalid', ['schemaViolation:timing.endedUtc']],
  ];

  for (const [name, mutate, overrides, status, reasons] of cases) {
    it(`${status}: ${name}`, () => {
      const result = verifyReceipt(options(mutate(completeReceipt()), overrides));
      assert.deepEqual(result.reasons, reasons);
      assert.equal(result.status, status);
      assert.equal(result.counts === undefined, status === 'invalid');
    });
  }

  it('treats SARIF content that disagrees with the receipt as invalid', () => {
    const twoRuns = sarifBytes(3, GUID, 2);
    const result = verifyReceipt(options(completeReceipt(twoRuns), {}, twoRuns));
    assert.deepEqual(result.reasons, ['reportRecordsMismatch:' + SARIF_NAME, 'sarifRunCount']);
    assert.equal(result.status, 'invalid');

    const otherGuid = sarifBytes(3, '33333333-3333-3333-3333-333333333333');
    assert.deepEqual(verifyReceipt(options(completeReceipt(otherGuid), {}, otherGuid)).reasons, ['assessmentIdMismatch']);

    const noGuid = Buffer.from(JSON.stringify({ version: '2.1.0', runs: [{ results: [{}, {}, {}] }] }));
    assert.deepEqual(verifyReceipt(options(completeReceipt(noGuid), {}, noGuid)).reasons, ['assessmentIdMismatch']);

    const broken = Buffer.from('{not sarif');
    assert.deepEqual(verifyReceipt(options(completeReceipt(broken), {}, broken)).reasons, ['sarifInvalid']);
  });

  it('rejects malformed and oversized receipts', () => {
    const receipt = completeReceipt();
    assert.deepEqual(verifyReceipt(options(receipt, { receipt: Buffer.from('{"schema":') })).reasons, ['malformedJson']);
    assert.deepEqual(verifyReceipt(options(receipt, { receipt: '' })).reasons, ['malformedJson']);
    const big = JSON.stringify({ ...receipt, padding: 'x'.repeat(MAX_RECEIPT_BYTES) });
    assert.deepEqual(verifyReceipt(options(receipt, { receipt: big })).reasons, ['oversized']);
    assert.deepEqual(verifyReceipt(options(receipt, { receipt: Buffer.from(big) })).reasons, ['oversized']);
    assert.deepEqual(verifyReceipt(options(receipt, { receipt: { ...receipt, padding: 'x'.repeat(MAX_RECEIPT_BYTES) } })).reasons, ['oversized']);
    const cyclic: Record<string, unknown> = {};
    cyclic.self = cyclic;
    assert.deepEqual(verifyReceipt(options(receipt, { receipt: cyclic })).reasons, ['malformedJson']);
    assert.deepEqual(verifyReceipt(options(receipt, { receipt: { toJSON: () => undefined } })).reasons, ['malformedJson']);
    assert.equal(verifyReceipt(options(receipt, { receipt: Buffer.from('[]') })).status, 'invalid');
  });

  describe('report paths', () => {
    let dir: string;

    beforeEach(() => {
      dir = tempDir('receipt');
    });

    afterEach(() => {
      fs.rmSync(dir, { recursive: true, force: true });
    });

    function write(name: string, bytes: Buffer): ReceiptReportInput {
      const file = path.join(dir, name);
      fs.writeFileSync(file, bytes);
      return { name, path: file };
    }

    it('hashes reports read from regular files', () => {
      const reports = [write(SARIF_NAME, sarifBytes(3)), write(CSV_NAME, CSV)];
      assert.equal(verifyReceipt(options(completeReceipt(), { reports })).status, 'complete');
    });

    it('refuses a missing path, a directory and an oversized file', () => {
      const sarif = write(SARIF_NAME, sarifBytes(3));
      const missing = verifyReceipt(options(completeReceipt(), { reports: [sarif, { name: CSV_NAME, path: path.join(dir, 'nope') }] }));
      assert.deepEqual(missing.reasons, [`reportUnreadable:${CSV_NAME}`]);
      const directory = verifyReceipt(options(completeReceipt(), { reports: [sarif, { name: CSV_NAME, path: dir }] }));
      assert.deepEqual(directory.reasons, [`reportUnreadable:${CSV_NAME}`]);
      const huge = path.join(dir, 'huge.csv');
      fs.writeFileSync(huge, '');
      fs.truncateSync(huge, MAX_REPORT_BYTES + 1);
      const oversized = verifyReceipt(options(completeReceipt(), { reports: [sarif, { name: CSV_NAME, path: huge }] }));
      assert.deepEqual(oversized.reasons, [`reportUnreadable:${CSV_NAME}`]);
    });
  });
});

function setSkip(receipt: ScanReceiptV1, reason: keyof ScanReceiptV1['controls'][number]['skipReasons']): ScanReceiptV1 {
  const control = receipt.controls[0];
  control.compliant = 1;
  control.skipped = 1;
  control.skipReasons[reason] = 1;
  if (reason === 'rateLimited') return incomplete(receipt, 'CONTROL_SKIP_DISALLOWED', 'RATE_LIMITED');
  if (reason === 'unknown') return incomplete(receipt, 'CONTROL_SKIP_DISALLOWED');
  return receipt;
}

function emptyScope(receipt: ScanReceiptV1): ScanReceiptV1 {
  receipt.inventory = { complete: true, evaluatedResources: 0, collections: [] };
  receipt.controls[0] = { ...receipt.controls[0], applicable: 0, compliant: 0, nonCompliant: 0 };
  receipt.findings = { count: 0, bySeverity: { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 } };
  receipt.reports[1] = { name: SARIF_NAME, sha256: sha256(EMPTY_SARIF), bytes: EMPTY_SARIF.length, records: 0 };
  return incomplete(receipt, 'ZERO_INVENTORY');
}

describe('validateReceiptSchema', () => {
  it('reports keywords it does not implement instead of ignoring them', () => {
    assert.deepEqual(validateReceiptSchema(1, { maximum: 0 }), ['schemaUnsupported:$#maximum']);
    assert.deepEqual(validateReceiptSchema({}, { additionalProperties: true }), ['schemaUnsupported:$']);
  });

  it('supports number types and rejects unknown type names', () => {
    assert.deepEqual(validateReceiptSchema(1.5, { type: 'number' }), []);
    assert.deepEqual(validateReceiptSchema(1.5, { type: 'decimal' }), ['schemaViolation:$']);
  });

  it('fails on unresolvable references', () => {
    assert.throws(() => validateReceiptSchema(1, { $ref: '#/$defs/missing' }), /Unresolvable schema reference/);
  });

  it('stops after a bounded number of errors', () => {
    const errors = validateReceiptSchema(Object.fromEntries(Array.from({ length: 50 }, (_, i) => [`k${i}`, i])), { additionalProperties: false, minLength: 1 });
    assert.equal(errors.length, 20);
  });

  it('matches the vendored producer schema byte-for-byte', () => {
    const file = path.join(__dirname, '..', '..', '..', 'src', 'schemas', 'scan-receipt.v1.schema.json');
    const lf = fs.readFileSync(file, 'utf8').replace(/\r\n/g, '\n');
    assert.equal(sha256(Buffer.from(lf, 'utf8')), '02fdb76fb9c2e7ee8c69b644cefdad94287da4a8dd6c81071e22cb665f3a0e37');
  });
});

describe('severityGate', () => {
  const zero: SeverityCounts = { total: 0, critical: 0, high: 0, medium: 0, low: 0, unknown: 0 };
  const table: [counts: Partial<SeverityCounts>, threshold: SeverityThreshold, failed: boolean, matching: number][] = [
    [{ critical: 5 }, 'none', false, 0],
    [{ low: 1 }, 'low', true, 1],
    [{ low: 1 }, 'medium', false, 0],
    [{ medium: 2, low: 1 }, 'medium', true, 2],
    [{ medium: 2 }, 'high', false, 0],
    [{ high: 1, medium: 2 }, 'high', true, 1],
    [{ high: 1 }, 'critical', false, 0],
    [{ critical: 1, high: 1 }, 'critical', true, 1],
    [{ critical: 1, high: 2, medium: 3, low: 4 }, 'low', true, 10],
    [{ unknown: 1 }, 'critical', true, 1],
    [{ unknown: 1 }, 'none', false, 0],
    [{}, 'low', false, 0],
  ];

  for (const [counts, threshold, failed, matching] of table) {
    it(`${threshold} with ${JSON.stringify(counts)} -> ${failed ? 'fail' : 'pass'}`, () => {
      assert.deepEqual(severityGate({ ...zero, ...counts }, threshold), { failed, matching });
    });
  }

  it('rejects an unknown threshold', () => {
    assert.throws(
      () => severityGate(zero, 'severe' as SeverityThreshold),
      (error: unknown) => error instanceof TaskError && error.key === 'SeverityThresholdInvalid',
    );
  });
});
