import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import { TaskError } from './errors';
import { CSV_NAME, MAX_REPORT_BYTES, parseSarif, SARIF_NAME } from './output';
import receiptSchema from './schemas/scan-receipt.v1.schema.json';

export const RECEIPT_NAME = 'DevOpsShield-SecurityScanner-Receipt.json';
export const RECEIPT_SCHEMA_ID = 'devopsshield.scan-receipt/v1';
export const MAX_RECEIPT_BYTES = 1024 * 1024;

export type ReceiptStatus = 'complete' | 'incomplete' | 'invalid';
export type ReceiptProvider = 'AzureDevOps' | 'GitHub' | 'GitLab';
export type SeverityThreshold = 'none' | 'low' | 'medium' | 'high' | 'critical';

export interface SeverityCounts {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  unknown: number;
}

type Count = number;
type OptionalCount = number | null;

/** Shape of `devopsshield.scan-receipt/v1`; only trusted after `verifyReceipt` validated it against the schema. */
export interface ScanReceiptV1 {
  schema: typeof RECEIPT_SCHEMA_ID;
  nonce: string | null;
  assessmentId: string;
  producer: { product: string; version: string | null; sourceSha: string | null; imageDigest: string | null; platform: string };
  provider: ReceiptProvider;
  target: {
    requestedOrganization: string;
    normalizedOrganization: string;
    effectiveOrganizationId: string | null;
    orgIdSynthetic: boolean | null;
  };
  scope: {
    declared: 'visibleScope';
    label: string;
    tier: 'freemium' | 'licensed' | null;
    includedQuantityCap: number | null;
    capped: boolean;
    resourcesExcludedByCap: number | null;
  };
  policy: { revision: string | null; assignedControlIds: string[] | null };
  stages: { name: string; status: string; startedUtc: string | null; durationSeconds: number | null }[] | null;
  inventory: {
    complete: boolean | null;
    evaluatedResources: Count;
    collections: {
      resourceType: string;
      evaluatedResources: Count;
      resourceIdSha256: string[];
      authFailures: OptionalCount;
      rateLimited: OptionalCount;
      failedRequests: OptionalCount;
      complete: boolean | null;
    }[];
  };
  controls: {
    controlId: string;
    assigned: boolean;
    severity: 'critical' | 'high' | 'medium' | 'low' | null;
    evaluatorRan: boolean | null;
    applicable: Count;
    compliant: Count;
    nonCompliant: Count;
    skipped: Count;
    skipReasons: { tierRequired: Count; featureDisabled: Count; rateLimited: Count; unknown: Count };
    notEvaluated: Count;
    failed: OptionalCount;
    excludedByCap: OptionalCount;
  }[];
  findings: { count: Count; bySeverity: Omit<SeverityCounts, 'total'> };
  reports: { name: string; sha256: string; bytes: Count; records: Count }[];
  timing: { startedUtc: string; endedUtc: string };
  verdict: { status: 'complete' | 'incomplete'; reasonCodes: string[] };
}

/** A report the consumer collected itself, as bytes or as a path read here (no symlinks, bounded). */
export interface ReceiptReportInput {
  name: string;
  bytes?: Uint8Array;
  path?: string;
}

export interface VerifyReceiptOptions {
  /** Receipt as raw bytes, JSON text, or an already parsed value. */
  receipt: Uint8Array | string | object;
  /** Nonce the consumer generated and passed as `dosRunNonce`. */
  expectedNonce: string | undefined;
  expectedProvider: ReceiptProvider;
  /** Organization as the consumer normalized it; compared case-insensitively. */
  expectedOrganization: string;
  /** Digest the consumer pulled; checked only when the receipt states one (v1 producers write null). */
  expectedImageDigest?: string;
  /** `runs[0].automationDetails.guid` of the SARIF the consumer validated. */
  sarifRunGuid: string | undefined;
  /** Every report the consumer collected, before any redaction. */
  reports: ReceiptReportInput[];
  /** Accept a scan that evaluated zero resources (research rule 11). */
  allowEmptyScope?: boolean;
}

export interface ReceiptVerification {
  status: ReceiptStatus;
  /** Sorted, unique. Producer codes are UPPER_CASE; consumer codes are camelCase. */
  reasons: string[];
  /** Receipt severity counts; absent when the receipt is invalid. */
  counts?: SeverityCounts;
  /** Parsed receipt; absent when it failed parsing or schema validation. */
  receipt?: ScanReceiptV1;
}

/** Consumer codes that make a receipt invalid: it is not trustworthy evidence of this run. */
const INVALID_REASON =
  /^(malformedJson|oversized|schemaMismatch|schemaViolation|schemaUnsupported|unknownField|unknownReasonCode|nonceMismatch|assessmentIdMismatch|providerMismatch|organizationMismatch|imageDigestMismatch|sarifInvalid|sarifRunCount|report[A-Za-z]+|findingsSeverityMismatch|controlDuplicate|controlAssignmentMismatch)(:|$)/;

// --- Minimal JSON Schema (2020-12 subset used by the vendored receipt schema) ---------------------

type SchemaNode = Record<string, unknown>;

const ANNOTATIONS = new Set(['$schema', '$id', 'title', 'description', '$defs']);
const MAX_SCHEMA_ERRORS = 20;

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/** Paths can carry receipt-controlled keys; keep them inert for logs. */
function safeKey(key: string): string {
  return key.replace(/[^A-Za-z0-9_$-]/g, '?').slice(0, 64);
}

function typeMatches(type: string, value: unknown): boolean {
  switch (type) {
    case 'null':
      return value === null;
    case 'boolean':
      return typeof value === 'boolean';
    case 'integer':
      return Number.isInteger(value);
    case 'number':
      return typeof value === 'number' && Number.isFinite(value);
    case 'string':
      return typeof value === 'string';
    case 'array':
      return Array.isArray(value);
    case 'object':
      return isObject(value);
    default:
      return false;
  }
}

class SchemaValidator {
  readonly errors: string[] = [];

  constructor(private readonly root: SchemaNode) {}

  validate(node: SchemaNode, value: unknown, at: string): void {
    for (const [keyword, rule] of Object.entries(node)) {
      if (this.errors.length >= MAX_SCHEMA_ERRORS) {
        return;
      }
      this.apply(keyword, rule, node, value, at);
    }
  }

  private fail(code: string, at: string): void {
    if (this.errors.length < MAX_SCHEMA_ERRORS) this.errors.push(`${code}:${at || '$'}`);
  }

  private matches(node: SchemaNode, value: unknown, at: string): boolean {
    const probe = new SchemaValidator(this.root);
    probe.validate(node, value, at);
    return probe.errors.length === 0;
  }

  private apply(keyword: string, rule: unknown, node: SchemaNode, value: unknown, at: string): void {
    switch (keyword) {
      case 'type': {
        const types = Array.isArray(rule) ? (rule as string[]) : [rule as string];
        if (!types.some((t) => typeMatches(t, value))) this.fail('schemaViolation', at);
        return;
      }
      case 'const':
        if (value !== rule) this.fail('schemaViolation', at);
        return;
      case 'enum':
        if (!(rule as unknown[]).includes(value)) {
          this.fail(/^verdict\.reasonCodes\[\d+\]$/.test(at) ? 'unknownReasonCode' : 'schemaViolation', at);
        }
        return;
      case 'pattern':
        if (typeof value === 'string' && !new RegExp(rule as string, 'u').test(value)) this.fail('schemaViolation', at);
        return;
      case 'minLength':
        if (typeof value === 'string' && [...value].length < (rule as number)) this.fail('schemaViolation', at);
        return;
      case 'minimum':
        if (typeof value === 'number' && value < (rule as number)) this.fail('schemaViolation', at);
        return;
      case 'required':
        if (isObject(value)) {
          for (const key of rule as string[]) {
            if (!Object.prototype.hasOwnProperty.call(value, key)) this.fail('schemaViolation', `${at}${at ? '.' : ''}${key}`);
          }
        }
        return;
      case 'properties':
        if (isObject(value)) {
          for (const [key, child] of Object.entries(rule as Record<string, SchemaNode>)) {
            if (Object.prototype.hasOwnProperty.call(value, key)) this.validate(child, value[key], `${at}${at ? '.' : ''}${key}`);
          }
        }
        return;
      case 'additionalProperties':
        if (rule !== false) {
          this.fail('schemaUnsupported', at);
        } else if (isObject(value)) {
          const known = isObject(node.properties) ? node.properties : {};
          for (const key of Object.keys(value)) {
            if (!Object.prototype.hasOwnProperty.call(known, key)) this.fail('unknownField', `${at}${at ? '.' : ''}${safeKey(key)}`);
          }
        }
        return;
      case 'items':
        if (Array.isArray(value)) value.forEach((item, i) => this.validate(rule as SchemaNode, item, `${at}[${i}]`));
        return;
      case 'uniqueItems':
        if (rule === true && Array.isArray(value) && new Set(value.map((v) => JSON.stringify(v))).size !== value.length) {
          this.fail('schemaViolation', at);
        }
        return;
      case 'minItems':
        if (Array.isArray(value) && value.length < (rule as number)) this.fail('schemaViolation', at);
        return;
      case 'maxItems':
        if (Array.isArray(value) && value.length > (rule as number)) this.fail('schemaViolation', at);
        return;
      case 'oneOf':
        if ((rule as SchemaNode[]).filter((branch) => this.matches(branch, value, at)).length !== 1) this.fail('schemaViolation', at);
        return;
      case '$ref':
        this.validate(this.resolve(rule as string), value, at);
        return;
      case 'if': {
        const branch = this.matches(rule as SchemaNode, value, at) ? node.then : node.else;
        if (isObject(branch)) this.validate(branch, value, at);
        return;
      }
      case 'then':
      case 'else':
        return;
      default:
        // A keyword this subset does not implement must not be silently ignored.
        if (!ANNOTATIONS.has(keyword)) this.fail('schemaUnsupported', `${at || '$'}#${keyword}`);
    }
  }

  private resolve(ref: string): SchemaNode {
    const match = /^#\/\$defs\/([A-Za-z0-9_]+)$/.exec(ref);
    const defs = this.root.$defs;
    const target = match && isObject(defs) ? defs[match[1]] : undefined;
    if (!isObject(target)) {
      throw new Error(`Unresolvable schema reference ${ref}`);
    }
    return target;
  }
}

/** Validates a parsed value against the vendored receipt schema; returns reason codes, empty when valid. */
export function validateReceiptSchema(value: unknown, schema: SchemaNode = receiptSchema): string[] {
  const validator = new SchemaValidator(schema);
  validator.validate(schema, value, '');
  return validator.errors;
}

// --- Verification ---------------------------------------------------------------------------------

function sha256(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex');
}

function decodeText(bytes: Uint8Array): string {
  const text = Buffer.from(bytes).toString('utf8');
  return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
}

function parseReceipt(input: VerifyReceiptOptions['receipt']): { value?: unknown; reason?: string } {
  if (input instanceof Uint8Array || typeof input === 'string') {
    const size = typeof input === 'string' ? Buffer.byteLength(input, 'utf8') : input.byteLength;
    if (size > MAX_RECEIPT_BYTES) {
      return { reason: 'oversized' };
    }
    try {
      return { value: JSON.parse(typeof input === 'string' ? input : decodeText(input)) as unknown };
    } catch {
      return { reason: 'malformedJson' };
    }
  }
  let text: string | undefined;
  try {
    text = JSON.stringify(input);
  } catch {
    return { reason: 'malformedJson' };
  }
  if (text === undefined) {
    return { reason: 'malformedJson' };
  }
  return Buffer.byteLength(text, 'utf8') > MAX_RECEIPT_BYTES ? { reason: 'oversized' } : { value: JSON.parse(text) as unknown };
}

function readReport(report: ReceiptReportInput): Buffer | undefined {
  if (report.bytes !== undefined) {
    return Buffer.from(report.bytes);
  }
  if (report.path === undefined) {
    return undefined;
  }
  try {
    const stat = fs.lstatSync(report.path);
    if (stat.isSymbolicLink() || !stat.isFile() || stat.size > MAX_REPORT_BYTES) {
      return undefined;
    }
    return fs.readFileSync(report.path);
  } catch {
    return undefined;
  }
}

function verifyReports(receipt: ScanReceiptV1, options: VerifyReceiptOptions, reasons: Set<string>): void {
  const listed = new Map<string, ScanReceiptV1['reports'][number]>();
  for (const entry of receipt.reports) {
    if (listed.has(entry.name)) reasons.add(`reportDuplicate:${entry.name}`);
    listed.set(entry.name, entry);
  }
  const provided = new Set<string>();
  for (const report of options.reports) {
    if (report.name !== SARIF_NAME && report.name !== CSV_NAME) {
      reasons.add('reportUnexpected');
      continue;
    }
    if (provided.has(report.name)) {
      reasons.add(`reportDuplicate:${report.name}`);
      continue;
    }
    provided.add(report.name);
    const entry = listed.get(report.name);
    const bytes = readReport(report);
    if (entry === undefined) {
      reasons.add(`reportNotInReceipt:${report.name}`);
      continue;
    }
    if (bytes === undefined) {
      reasons.add(`reportUnreadable:${report.name}`);
      continue;
    }
    if (bytes.length !== entry.bytes) reasons.add(`reportSizeMismatch:${report.name}`);
    if (sha256(bytes) !== entry.sha256) reasons.add(`reportHashMismatch:${report.name}`);
    if (report.name === SARIF_NAME) {
      verifySarif(bytes, entry.records, receipt, options, reasons);
    }
  }
  for (const name of listed.keys()) {
    if (!provided.has(name)) reasons.add(`reportMissing:${name}`);
  }
  if (!listed.has(SARIF_NAME) && !provided.has(SARIF_NAME)) {
    reasons.add(`reportMissing:${SARIF_NAME}`);
  }
}

function verifySarif(bytes: Buffer, records: number, receipt: ScanReceiptV1, options: VerifyReceiptOptions, reasons: Set<string>): void {
  let parsed: ReturnType<typeof parseSarif>;
  try {
    parsed = parseSarif(bytes);
  } catch {
    reasons.add('sarifInvalid');
    return;
  }
  const runs = parsed.document.runs as unknown[];
  if (runs.length !== 1) {
    reasons.add('sarifRunCount');
  }
  const details = isObject(runs[0]) && isObject(runs[0].automationDetails) ? runs[0].automationDetails : {};
  const guid = typeof details.guid === 'string' ? details.guid : undefined;
  if (guid === undefined || !sameGuid(guid, receipt.assessmentId)) {
    reasons.add('assessmentIdMismatch');
  }
  if (options.sarifRunGuid !== undefined && guid !== undefined && !sameGuid(guid, options.sarifRunGuid)) {
    reasons.add('assessmentIdMismatch');
  }
  if (parsed.counts.total !== records) {
    reasons.add(`reportRecordsMismatch:${SARIF_NAME}`);
  }
  if (records !== receipt.findings.count) {
    reasons.add('findingsCountMismatch');
  }
}

function sameGuid(a: string, b: string): boolean {
  return a.toLowerCase() === b.toLowerCase();
}

function verifyBinding(receipt: ScanReceiptV1, options: VerifyReceiptOptions, reasons: Set<string>): void {
  if (options.expectedNonce === undefined || options.expectedNonce === '' || receipt.nonce === null) {
    reasons.add('nonceMissing');
  } else if (receipt.nonce !== options.expectedNonce) {
    reasons.add('nonceMismatch');
  }

  if (options.sarifRunGuid === undefined || options.sarifRunGuid === '') {
    reasons.add('assessmentIdUnverified');
  } else if (!sameGuid(options.sarifRunGuid, receipt.assessmentId)) {
    reasons.add('assessmentIdMismatch');
  }

  if (receipt.provider !== options.expectedProvider) {
    reasons.add('providerMismatch');
  }
  if (receipt.target.normalizedOrganization.toLowerCase() !== options.expectedOrganization.trim().toLowerCase()) {
    reasons.add('organizationMismatch');
  }
  const digest = receipt.producer.imageDigest;
  if (options.expectedImageDigest !== undefined && digest !== null && digest !== options.expectedImageDigest.toLowerCase()) {
    reasons.add('imageDigestMismatch');
  }

  const severity = receipt.findings.bySeverity;
  if (severity.critical + severity.high + severity.medium + severity.low + severity.unknown !== receipt.findings.count) {
    reasons.add('findingsSeverityMismatch');
  }
}

function verifyCompleteness(receipt: ScanReceiptV1, options: VerifyReceiptOptions, reasons: Set<string>): void {
  const producerCodes = receipt.verdict.reasonCodes.filter((code) => !(options.allowEmptyScope === true && code === 'ZERO_INVENTORY'));
  producerCodes.forEach((code) => reasons.add(code));
  if (receipt.verdict.status !== 'complete' && producerCodes.length > 0) {
    reasons.add('producerIncomplete');
  }

  const { target, scope, stages, inventory, policy } = receipt;
  if (target.effectiveOrganizationId === null) reasons.add('evidenceUnavailable:target.effectiveOrganizationId');
  if (target.orgIdSynthetic === null) reasons.add('evidenceUnavailable:target.orgIdSynthetic');
  if (target.orgIdSynthetic === true) reasons.add('orgIdSynthetic');

  if (scope.tier === null) reasons.add('evidenceUnavailable:scope.tier');
  if (scope.capped || scope.tier === 'freemium' || (scope.resourcesExcludedByCap ?? 0) > 0) reasons.add('capped');

  if (stages === null) {
    reasons.add('evidenceUnavailable:stages');
  } else if (stages.some((stage) => stage.status !== 'Completed')) {
    reasons.add('stageNotCompleted');
  }

  if (inventory.complete !== true) reasons.add('inventoryIncomplete');
  let evaluated = 0;
  for (const collection of inventory.collections) {
    evaluated += collection.evaluatedResources;
    if (collection.complete !== true) reasons.add('inventoryIncomplete');
    if (collection.evaluatedResources !== collection.resourceIdSha256.length) reasons.add('inventoryInconsistent');
    if (collection.authFailures === null || collection.rateLimited === null || collection.failedRequests === null) {
      reasons.add('evidenceUnavailable:diagnostics');
    }
    if ((collection.authFailures ?? 0) > 0) reasons.add('authFailures');
    if ((collection.rateLimited ?? 0) > 0) reasons.add('rateLimited');
    if ((collection.failedRequests ?? 0) > 0) reasons.add('requestFailed');
  }
  if (evaluated !== inventory.evaluatedResources) reasons.add('inventoryInconsistent');
  if (inventory.evaluatedResources === 0 && options.allowEmptyScope !== true) reasons.add('zeroInventory');

  verifyControls(receipt, policy.assignedControlIds, reasons);
}

function verifyControls(receipt: ScanReceiptV1, assignedIds: string[] | null, reasons: Set<string>): void {
  const byId = new Map<string, ScanReceiptV1['controls'][number]>();
  for (const control of receipt.controls) {
    if (byId.has(control.controlId)) reasons.add('controlDuplicate');
    byId.set(control.controlId, control);
  }
  if (assignedIds === null) {
    reasons.add('evidenceUnavailable:policy.assignedControlIds');
    return;
  }
  if (assignedIds.length === 0) {
    reasons.add('noAssignedControls');
  }
  const assigned = new Set(assignedIds);
  for (const control of receipt.controls) {
    if (control.assigned !== assigned.has(control.controlId)) reasons.add('controlAssignmentMismatch');
  }
  for (const id of assignedIds) {
    const control = byId.get(id);
    if (control === undefined) {
      reasons.add('controlNotEvaluated');
      continue;
    }
    const skips = control.skipReasons;
    if (control.evaluatorRan === null || control.failed === null || control.excludedByCap === null) {
      reasons.add('evidenceUnavailable:diagnostics');
    }
    if (control.evaluatorRan !== true || control.notEvaluated > 0) reasons.add('controlNotEvaluated');
    if ((control.failed ?? 0) > 0) reasons.add('controlFailed');
    if ((control.excludedByCap ?? 0) > 0) reasons.add('capped');
    // D-02: only tier and feature skips are allowed in a complete run.
    if (skips.rateLimited > 0 || skips.unknown > 0) reasons.add('controlSkipDisallowed');
    if (skips.rateLimited > 0) reasons.add('rateLimited');
    if (
      skips.tierRequired + skips.featureDisabled + skips.rateLimited + skips.unknown !== control.skipped ||
      control.compliant + control.nonCompliant + control.skipped + control.notEvaluated !== control.applicable
    ) {
      reasons.add('controlCountsInconsistent');
    }
  }
}

function finish(reasons: Set<string>, receipt?: ScanReceiptV1): ReceiptVerification {
  const sorted = [...reasons].sort();
  if (receipt === undefined || sorted.some((reason) => INVALID_REASON.test(reason))) {
    return { status: 'invalid', reasons: sorted, receipt };
  }
  return {
    status: sorted.length === 0 ? 'complete' : 'incomplete',
    reasons: sorted,
    counts: { total: receipt.findings.count, ...receipt.findings.bySeverity },
    receipt,
  };
}

/**
 * Verifies a scan receipt fail-closed (research section 2.4). `complete` requires every rule to pass;
 * coverage gaps give `incomplete`; anything that breaks the binding to this run or the report bytes gives `invalid`.
 * The producer's own verdict is advisory: the consumer re-derives completeness and wins.
 */
export function verifyReceipt(options: VerifyReceiptOptions): ReceiptVerification {
  const reasons = new Set<string>();
  const parsed = parseReceipt(options.receipt);
  if (parsed.reason !== undefined) {
    reasons.add(parsed.reason);
    return finish(reasons);
  }
  if (!isObject(parsed.value) || parsed.value.schema !== RECEIPT_SCHEMA_ID) {
    reasons.add('schemaMismatch');
    return finish(reasons);
  }
  const schemaErrors = validateReceiptSchema(parsed.value);
  if (schemaErrors.length > 0) {
    schemaErrors.forEach((error) => reasons.add(error));
    return finish(reasons);
  }
  const receipt = parsed.value as unknown as ScanReceiptV1;
  verifyBinding(receipt, options, reasons);
  verifyReports(receipt, options, reasons);
  verifyCompleteness(receipt, options, reasons);
  return finish(reasons, receipt);
}

const SEVERITY_RANK = { low: 1, medium: 2, high: 3, critical: 4 } as const;

export interface SeverityGateResult {
  failed: boolean;
  /** Findings at or above the threshold, including findings of unknown severity. */
  matching: number;
}

/**
 * Applies a fail-on-severity policy to receipt counts (`findings.bySeverity`, which keeps Critical and High
 * apart where SARIF levels merge them). A finding of unknown severity fails every threshold except `none`.
 */
export function severityGate(counts: SeverityCounts, threshold: SeverityThreshold): SeverityGateResult {
  if (threshold === 'none') {
    return { failed: false, matching: 0 };
  }
  const floor = (SEVERITY_RANK as Record<string, number | undefined>)[threshold];
  if (floor === undefined) {
    throw new TaskError('SeverityThresholdInvalid', [String(threshold)]);
  }
  let matching = counts.unknown;
  for (const [level, rank] of Object.entries(SEVERITY_RANK) as [keyof typeof SEVERITY_RANK, number][]) {
    if (rank >= floor) matching += counts[level];
  }
  return { failed: matching > 0, matching };
}
