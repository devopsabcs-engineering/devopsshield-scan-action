import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { CSV_NAME, RECEIPT_NAME, RECEIPT_SCHEMA_ID, SARIF_NAME, type ScanReceiptV1 } from '../../src/vendor/scanner-core/src';
import { sarifDocument, type SarifResult } from '../../src/vendor/scanner-core/tests/support/fakes';

export const NONCE = 'run-nonce-0123456789abcdefghijklmnopqrstuv';
export const RUN_GUID = '3f2504e0-4f89-41d3-9a0c-0305e82c3301';
export const CSV_TEXT = 'Id,Title\n1,Observation\n';

const sha256 = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex');

export type ScanResult = SarifResult & Record<string, unknown>;

/** Scanner SARIF bound to RUN_GUID, with the log-bearing fields the v6 scanner emits. */
export function scanSarif(results: ScanResult[] = [{ level: 'error' }, { level: 'warning' }], guid = RUN_GUID, logs = true): Record<string, unknown> {
  if (!logs) {
    return sarifDocument(results, { automationDetails: { guid } });
  }
  return sarifDocument(results, {
    invocations: [{ executionSuccessful: true, toolExecutionNotifications: [{ message: { text: 'log line' } }] }],
    automationDetails: { guid, description: { text: 'Overview\n- Logs: secret log body', markdown: '**Overview**\n- Logs: body' } },
  });
}

/** A complete GitHub receipt for the given report bytes: one high and one medium finding per two results. */
export function githubReceipt(sarif: Buffer, csv: Buffer | undefined, findings: number, nonce: string | null = NONCE): ScanReceiptV1 {
  const ids = ['r1', 'r2', 'r3'].map((id) => sha256(Buffer.from(id)));
  const high = Math.ceil(findings / 2);
  const reports: ScanReceiptV1['reports'] = [{ name: SARIF_NAME, sha256: sha256(sarif), bytes: sarif.length, records: findings }];
  if (csv !== undefined) {
    reports.unshift({ name: CSV_NAME, sha256: sha256(csv), bytes: csv.length, records: 1 });
  }
  return {
    schema: RECEIPT_SCHEMA_ID,
    nonce,
    assessmentId: RUN_GUID,
    producer: { product: 'DevOps Shield', version: '6.1.0', sourceSha: null, imageDigest: null, platform: 'linux/amd64' },
    provider: 'GitHub',
    // The v1 schema requires a GUID-form organization ID for every provider.
    target: {
      requestedOrganization: 'contoso',
      normalizedOrganization: 'Contoso',
      effectiveOrganizationId: '9b2e8d4a-1c3f-4e5a-8b7c-6d5e4f3a2b1c',
      orgIdSynthetic: false,
    },
    scope: { declared: 'visibleScope', label: 'visible', tier: 'licensed', includedQuantityCap: null, capped: false, resourcesExcludedByCap: 0 },
    policy: { revision: sha256(Buffer.from('policy')), assignedControlIds: ['DOS6730'] },
    stages: [{ name: 'PolicyEvaluation', status: 'Completed', startedUtc: '2026-12-12T00:00:00Z', durationSeconds: 3 }],
    inventory: {
      complete: true,
      evaluatedResources: 3,
      collections: [
        { resourceType: 'Repository', evaluatedResources: 3, resourceIdSha256: ids, authFailures: 0, rateLimited: 0, failedRequests: 0, complete: true },
      ],
    },
    controls: [
      {
        controlId: 'DOS6730',
        assigned: true,
        severity: 'high',
        evaluatorRan: true,
        applicable: 3,
        compliant: 3 - Math.min(findings, 3),
        nonCompliant: Math.min(findings, 3),
        skipped: 0,
        skipReasons: { tierRequired: 0, featureDisabled: 0, rateLimited: 0, unknown: 0 },
        notEvaluated: 0,
        failed: 0,
        excludedByCap: 0,
      },
    ],
    findings: { count: findings, bySeverity: { critical: 0, high, medium: findings - high, low: 0, unknown: 0 } },
    reports,
    timing: { startedUtc: '2026-12-12T00:00:00Z', endedUtc: '2026-12-12T00:01:00Z' },
    verdict: { status: 'complete', reasonCodes: [] },
  };
}

export interface ScanOptions {
  results?: ScanResult[];
  /** false: SARIF without the log-bearing fields, so nothing is redacted. */
  logs?: boolean;
  csv?: string | null;
  nonce?: string | null;
  /** Edits the receipt before it is written; return a string to write raw text. */
  mutate?: (receipt: ScanReceiptV1) => unknown;
  /** false: write no receipt. */
  receipt?: boolean;
}

/** Writes the reports and a receipt bound to them, the way a receipt-bearing scanner would. */
export function writeScan(dir: string, options: ScanOptions = {}): void {
  const results = options.results ?? [{ level: 'error' }, { level: 'warning' }];
  const sarif = Buffer.from(JSON.stringify(scanSarif(results, RUN_GUID, options.logs ?? true)), 'utf8');
  const csv = options.csv === null ? undefined : Buffer.from(options.csv ?? CSV_TEXT, 'utf8');
  fs.writeFileSync(path.join(dir, SARIF_NAME), sarif);
  if (csv !== undefined) {
    fs.writeFileSync(path.join(dir, CSV_NAME), csv);
  }
  if (options.receipt === false) {
    return;
  }
  const receipt = githubReceipt(sarif, csv, results.length, options.nonce === undefined ? NONCE : options.nonce);
  const edited = options.mutate?.(receipt) ?? receipt;
  fs.writeFileSync(path.join(dir, RECEIPT_NAME), typeof edited === 'string' ? edited : JSON.stringify(edited));
}
