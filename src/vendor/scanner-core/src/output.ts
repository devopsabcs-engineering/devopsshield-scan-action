import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { TaskError } from './errors';
import { secretForms } from './sanitize';

export const SARIF_NAME = 'DevOpsShield-SecurityScanner-Report.sarif';
export const CSV_NAME = 'DevOpsShield-SecurityScanner-Report.csv';
export const MAX_REPORT_BYTES = 50 * 1024 * 1024;
export const ARTIFACT_NAME = 'CodeAnalysisLogs';

// The scanner appends "- Logs: <assessment logs>" to runs[].automationDetails.description.
const LOGS_MARKER = /(?:^|\r?\n)- Logs:/;

/** Creates `<tempRoot>/devopsshield/<id>`: parent private to the agent user, leaf writable by the container. */
export function createPrivateDir(tempRoot: string, id: string): string {
  const parent = path.join(tempRoot, 'devopsshield');
  fs.mkdirSync(parent, { recursive: true, mode: 0o700 });
  fs.chmodSync(parent, 0o700);
  const leaf = path.join(parent, id);
  fs.mkdirSync(leaf, { mode: 0o777 });
  // umask narrows the mkdir mode; the container user must be able to write here.
  fs.chmodSync(leaf, 0o777);
  return leaf;
}

/** Diagnostic file next to the run directory so it is never collected as output. */
export function diagnosticPath(privateDir: string): string {
  return `${privateDir}-diagnostic.log`;
}

export function removePrivateDir(privateDir: string): boolean {
  try {
    fs.rmSync(privateDir, { recursive: true, force: true });
  } catch {
    return false;
  }
  return !fs.existsSync(privateDir);
}

export interface ResultCounts {
  total: number;
  error: number;
  warning: number;
  note: number;
}

export interface ValidatedReports {
  files: { name: string; bytes: Buffer }[];
  counts: ResultCounts;
  redactedFields: number;
}

function readRegularFile(filePath: string): Buffer | undefined {
  const stat = fs.lstatSync(filePath);
  if (stat.isSymbolicLink() || !stat.isFile()) {
    return undefined;
  }
  if (stat.size > MAX_REPORT_BYTES) {
    throw new TaskError('ReportTooLarge', [path.basename(filePath)]);
  }
  const fd = fs.openSync(filePath, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0));
  try {
    const opened = fs.fstatSync(fd);
    if (!opened.isFile() || opened.size > MAX_REPORT_BYTES) {
      return undefined;
    }
    const bytes = fs.readFileSync(fd);
    if (bytes.length > MAX_REPORT_BYTES) {
      throw new TaskError('ReportTooLarge', [path.basename(filePath)]);
    }
    return bytes;
  } finally {
    fs.closeSync(fd);
  }
}

/** Reads only the two fixed report names as regular files; anything else rejects the run. */
export function collectReports(privateDir: string): { sarif: Buffer; csv?: Buffer } {
  let unexpected = 0;
  let sarif: Buffer | undefined;
  let csv: Buffer | undefined;
  for (const entry of fs.readdirSync(privateDir, { withFileTypes: true })) {
    if (entry.name !== SARIF_NAME && entry.name !== CSV_NAME) {
      unexpected++;
      continue;
    }
    const bytes = readRegularFile(path.join(privateDir, entry.name));
    if (bytes === undefined) {
      unexpected++;
    } else if (entry.name === SARIF_NAME) {
      sarif = bytes;
    } else {
      csv = bytes;
    }
  }
  if (unexpected > 0) {
    throw new TaskError('ReportUnexpectedEntries', [unexpected]);
  }
  if (sarif === undefined) {
    throw new TaskError('ReportSarifMissing');
  }
  return { sarif, csv };
}

function decodeText(bytes: Buffer): string {
  const text = bytes.toString('utf8');
  return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

const LEVELS = new Set(['none', 'note', 'warning', 'error']);

/** Parses SARIF 2.1.0 and counts results; SARIF's default level is `warning`. */
export function parseSarif(bytes: Buffer): { document: Record<string, unknown>; counts: ResultCounts } {
  const invalid = new TaskError('ReportSarifInvalid');
  let document: unknown;
  try {
    document = JSON.parse(decodeText(bytes));
  } catch {
    throw invalid;
  }
  if (!isObject(document) || document.version !== '2.1.0' || !Array.isArray(document.runs) || document.runs.length < 1) {
    throw invalid;
  }
  const counts: ResultCounts = { total: 0, error: 0, warning: 0, note: 0 };
  for (const run of document.runs as unknown[]) {
    if (!isObject(run)) {
      throw invalid;
    }
    if (run.results === undefined) {
      continue;
    }
    if (!Array.isArray(run.results)) {
      throw invalid;
    }
    for (const result of run.results as unknown[]) {
      if (!isObject(result)) {
        throw invalid;
      }
      const level = result.level ?? 'warning';
      if (typeof level !== 'string' || !LEVELS.has(level)) {
        throw invalid;
      }
      counts.total++;
      if (level === 'error' || level === 'warning' || level === 'note') {
        counts[level]++;
      }
    }
  }
  return { document, counts };
}

/** Removes log-bearing fields the scanner writes into SARIF; returns how many were removed. */
export function redactSarifLogs(document: Record<string, unknown>): number {
  let removed = 0;
  for (const run of document.runs as Record<string, unknown>[]) {
    if (Array.isArray(run.invocations)) {
      for (const invocation of run.invocations as unknown[]) {
        if (isObject(invocation) && 'toolExecutionNotifications' in invocation) {
          delete invocation.toolExecutionNotifications;
          removed++;
        }
      }
    }
    const description = isObject(run.automationDetails) ? run.automationDetails.description : undefined;
    if (isObject(description)) {
      for (const key of ['text', 'markdown']) {
        const value = description[key];
        if (typeof value === 'string') {
          const match = LOGS_MARKER.exec(value);
          if (match) {
            description[key] = value.slice(0, match.index);
            removed++;
          }
        }
      }
    }
  }
  return removed;
}

export function containsSecret(bytes: Buffer, token: string): boolean {
  const text = bytes.toString('utf8');
  return secretForms(token).some((form) => text.includes(form));
}

/** Validates scanner output and returns the bytes to publish. Throws before anything is published. */
export function validateReports(privateDir: string, token: string): ValidatedReports {
  const { sarif, csv } = collectReports(privateDir);
  const { document, counts } = parseSarif(sarif);
  if (csv !== undefined) {
    const first = decodeText(csv).trimStart().charAt(0);
    if (first === '{' || first === '[') {
      throw new TaskError('ReportCsvInvalid');
    }
  }
  if (containsSecret(sarif, token) || (csv !== undefined && containsSecret(csv, token))) {
    throw new TaskError('ReportContainsSecret');
  }
  const redactedFields = redactSarifLogs(document);
  const files = [{ name: SARIF_NAME, bytes: redactedFields > 0 ? Buffer.from(JSON.stringify(document, null, 2), 'utf8') : sarif }];
  if (csv !== undefined) {
    files.push({ name: CSV_NAME, bytes: csv });
  }
  return { files, counts, redactedFields };
}

function sha256(bytes: Buffer): string {
  return createHash('sha256').update(bytes).digest('hex');
}

/** Copies validated bytes into a fresh `<staging>/devopsshield/<id>` folder and verifies them. */
export function writePublishFolder(stagingRoot: string, id: string, files: ValidatedReports['files']): string {
  const parent = path.join(stagingRoot, 'devopsshield');
  fs.mkdirSync(parent, { recursive: true });
  const destination = path.join(parent, id);
  fs.mkdirSync(destination);
  for (const file of files) {
    const target = path.join(destination, file.name);
    fs.writeFileSync(target, file.bytes, { flag: 'wx' });
    if (sha256(fs.readFileSync(target)) !== sha256(file.bytes)) {
      throw new TaskError('PublishVerificationFailed');
    }
  }
  return destination;
}
