import { randomUUID } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  CanceledError,
  CliDockerRunner,
  type Clock,
  collectReports,
  containsSecret,
  createPrivateDir,
  CSV_NAME,
  diagnosticPath,
  type DockerRunner,
  parseSarif,
  RECEIPT_NAME,
  type ReceiptReportInput,
  type ReceiptVerification,
  removePrivateDir,
  resolveImage,
  SARIF_NAME,
  ScanSession,
  secretForms,
  severityGate,
  systemClock,
  TaskError,
  validateReports,
  verifyReceipt,
  writePublishFolder,
} from './vendor/scanner-core/src';
import { buildCodeScanningSarif, CODE_SCANNING_SARIF_NAME, type CodeScanningContext, codeScanningInScope } from './code-scanning';
import { type ActionsCore, STATE_OWNER, STATE_PRIVATE_DIR } from './core-api';
import {
  parseBooleanInput,
  parseImageDigest,
  parseOrganization,
  parseSeverityThreshold,
  parseTimeoutMinutes,
  requireGitHubDotCom,
} from './inputs';
import { message } from './messages';
import { newNonce, withRunNonce } from './nonce';
import { takeReceipt, type TakenReceipt } from './receipt-file';
import { DEFAULT_PINS } from './pins';
import { sanitizeForActions } from './sanitize';
import { renderSummary } from './summary';
import { findExecutable } from './which';

export interface SignalSource {
  on(signal: NodeJS.Signals, handler: () => void): unknown;
  off(signal: NodeJS.Signals, handler: () => void): unknown;
}

export interface MainDeps {
  core: ActionsCore;
  platform: NodeJS.Platform;
  env: NodeJS.ProcessEnv;
  clock: Clock;
  createRunner(dockerPath: string): DockerRunner;
  findDocker(pathValue: string | undefined): string | undefined;
  newId(): string;
  newNonce(): string;
  signals: SignalSource;
  writeSummary(markdown: string): Promise<void>;
}

export function defaultMainDeps(core: ActionsCore, writeSummary: (markdown: string) => Promise<void>): MainDeps {
  return {
    core,
    platform: process.platform,
    env: process.env,
    clock: systemClock,
    createRunner: (dockerPath) => new CliDockerRunner(dockerPath),
    findDocker: (pathValue) => findExecutable('docker', pathValue),
    newId: randomUUID,
    newNonce,
    signals: process,
    writeSummary,
  };
}

const CANCEL_SIGNALS: NodeJS.Signals[] = ['SIGINT', 'SIGTERM'];
const MAX_REASONS_IN_MESSAGE = 10;

function sarifRunGuid(sarif: Buffer): string | undefined {
  const run = (parseSarif(sarif).document.runs as unknown[])[0] as { automationDetails?: { guid?: unknown } } | null;
  const guid = run?.automationDetails?.guid;
  return typeof guid === 'string' ? guid : undefined;
}

function verify(
  taken: TakenReceipt,
  raw: { sarif: Buffer; csv?: Buffer },
  binding: { nonce: string; organization: string; image: string },
): ReceiptVerification {
  if (taken.state === 'missing') {
    return { status: 'incomplete', reasons: ['receiptMissing'] };
  }
  if (taken.state === 'unreadable') {
    return { status: 'invalid', reasons: ['receiptUnreadable'] };
  }
  const reports: ReceiptReportInput[] = [{ name: SARIF_NAME, bytes: raw.sarif }];
  if (raw.csv !== undefined) {
    reports.push({ name: CSV_NAME, bytes: raw.csv });
  }
  return verifyReceipt({
    receipt: taken.bytes,
    expectedNonce: binding.nonce,
    expectedProvider: 'GitHub',
    expectedOrganization: binding.organization,
    expectedImageDigest: binding.image.slice(binding.image.indexOf('@') + 1),
    sarifRunGuid: sarifRunGuid(raw.sarif),
    reports,
  });
}

function reasonList(reasons: readonly string[]): string {
  const shown = reasons.slice(0, MAX_REASONS_IN_MESSAGE).join(', ');
  return reasons.length > MAX_REASONS_IN_MESSAGE ? `${shown} and ${reasons.length - MAX_REASONS_IN_MESSAGE} more` : shown;
}

export async function runAction(deps: MainDeps): Promise<void> {
  const { core } = deps;
  let secrets: string[] = [];
  const say = (key: string, ...args: (string | number)[]): void => core.info(sanitizeForActions(message(key, ...args), secrets));

  let session: ScanSession | undefined;
  let privateDir: string | undefined;
  const onSignal = (): void => session?.cancel();

  try {
    const token = core.getInput('token');
    if (token !== '') {
      secrets = secretForms(token);
      for (const form of secrets) {
        core.setSecret(form);
      }
    }

    if (deps.platform !== 'linux') {
      throw new TaskError('PlatformUnsupported', [deps.platform]);
    }
    requireGitHubDotCom(deps.env.GITHUB_API_URL);
    if (token === '') {
      throw new TaskError('TokenMissing');
    }
    const organization = parseOrganization(core.getInput('organization'));
    const timeoutMinutes = parseTimeoutMinutes(core.getInput('timeout-minutes'));
    const failOnSeverity = parseSeverityThreshold(core.getInput('fail-on-severity'));
    const requireReceipt = parseBooleanInput('require-receipt', core.getInput('require-receipt'), true);
    const wantCodeScanning = parseBooleanInput('code-scanning-sarif', core.getInput('code-scanning-sarif'), false);
    const image = resolveImage('linux', parseImageDigest(core.getInput('image-digest')), DEFAULT_PINS);
    const scannerVersion = image === DEFAULT_PINS.linux ? (DEFAULT_PINS.version ?? 'unknown') : 'unknown (image-digest override)';
    say('ImageSelected', image);

    const runnerTemp = deps.env.RUNNER_TEMP ?? '';
    if (runnerTemp === '') {
      throw new TaskError('RunnerTempMissing');
    }
    const dockerPath = deps.findDocker(deps.env.PATH);
    if (dockerPath === undefined) {
      throw new TaskError('DockerNotFound');
    }

    const id = deps.newId();
    // Saved before the container starts so the post step can clean up if this process is killed.
    core.saveState(STATE_OWNER, id);
    privateDir = createPrivateDir(runnerTemp, id);
    core.saveState(STATE_PRIVATE_DIR, privateDir);
    const nonce = deps.newNonce();
    core.setSecret(nonce);
    session = new ScanSession(
      withRunNonce(deps.createRunner(dockerPath), nonce),
      deps.clock,
      { id, image, platform: 'linux', hostDir: privateDir, organization, token, timeoutMs: timeoutMinutes * 60_000, provider: 'GitHub' },
      (key) => say(key),
    );
    for (const signal of CANCEL_SIGNALS) {
      deps.signals.on(signal, onSignal);
    }

    await session.execute();
    if (session.isCanceled) {
      throw new CanceledError();
    }

    say('ValidatingReports');
    const taken = takeReceipt(privateDir);
    // The receipt hashes the bytes the scanner wrote, before redaction.
    const raw = collectReports(privateDir);
    const reports = validateReports(privateDir, token);
    if (taken.state === 'present' && containsSecret(taken.bytes, token)) {
      throw new TaskError('ReportContainsSecret');
    }
    if (reports.redactedFields > 0) {
      say('SarifFieldsRedacted', reports.redactedFields);
    }
    const verification = verify(taken, raw, { nonce, organization, image });
    const { status, reasons } = verification;
    const severity = status === 'complete' ? verification.counts : undefined;
    const complete = severity !== undefined;
    const observation = taken.state === 'missing' && !requireReceipt;
    say('ScanVerification', status, reasons.length > 0 ? ` (${reasonList(reasons)})` : '');
    if (taken.state === 'missing') {
      say('ReceiptMissing');
    }
    if (session.isCanceled) {
      throw new CanceledError();
    }

    const files = [...reports.files];
    if (taken.state === 'present') {
      files.push({ name: RECEIPT_NAME, bytes: taken.bytes });
    }
    let codeScanning: { kept: number; dropped: number } | undefined;
    if (wantCodeScanning) {
      const context: CodeScanningContext = {
        organization,
        repository: deps.env.GITHUB_REPOSITORY ?? '',
        sha: deps.env.GITHUB_SHA ?? '',
        workspace: deps.env.GITHUB_WORKSPACE ?? '',
      };
      if (!complete) {
        say('CodeScanningSkipped');
      } else if (!codeScanningInScope(context)) {
        core.warning(message('CodeScanningOutOfScope'));
      } else {
        // validateReports lists the redacted SARIF first.
        const built = buildCodeScanningSarif(parseSarif(reports.files[0].bytes).document, context);
        files.push({ name: CODE_SCANNING_SARIF_NAME, bytes: built.bytes });
        codeScanning = built;
        say('CodeScanningWritten', built.kept, built.dropped);
      }
    }

    // A fresh folder per run, distinct from the container-writable directory.
    const reportDir = writePublishFolder(runnerTemp, deps.newId(), files);
    say('ReportsWritten', reportDir);

    const hasCsv = reports.files.some((file) => file.name === CSV_NAME);
    core.setOutput('scan-status', status);
    core.setOutput('incomplete-reasons', reasons.join(','));
    core.setOutput('sarif-file', path.join(reportDir, SARIF_NAME));
    core.setOutput('csv-file', hasCsv ? path.join(reportDir, CSV_NAME) : '');
    core.setOutput('receipt-file', taken.state === 'present' ? path.join(reportDir, RECEIPT_NAME) : '');
    core.setOutput('code-scanning-sarif-file', codeScanning !== undefined ? path.join(reportDir, CODE_SCANNING_SARIF_NAME) : '');

    const { total, error, warning, note } = reports.counts;
    let failure: string | undefined;
    let policy: { threshold: typeof failOnSeverity; failed: boolean; matching: number } | undefined;
    if (severity !== undefined) {
      const gate = severityGate(severity, failOnSeverity);
      policy = { threshold: failOnSeverity, ...gate };
      core.setOutput('results-count', total);
      core.setOutput('error-count', error);
      core.setOutput('findings-count', severity.total);
      core.setOutput('critical-count', severity.critical);
      core.setOutput('high-count', severity.high);
      core.setOutput('medium-count', severity.medium);
      core.setOutput('low-count', severity.low);
      core.setOutput('policy-conclusion', gate.failed ? 'fail' : 'pass');
      say('VerifiedScanSummary', severity.total, severity.critical, severity.high, severity.medium, severity.low, severity.unknown);
      if (gate.failed) {
        failure = message('SeverityGateFailed', gate.matching, failOnSeverity);
      }
    } else if (observation) {
      core.setOutput('results-count', total);
      core.setOutput('error-count', error);
      core.setOutput('policy-conclusion', 'not-evaluated');
      core.warning(message('ReceiptMissingObservation'));
      say('ObservationsSummary', total, error, warning, note);
      if (failOnSeverity !== 'none') {
        failure = message('SeverityGateNeedsReceipt', failOnSeverity);
      }
    } else {
      core.setOutput('policy-conclusion', 'not-evaluated');
      failure = message('ScanIncomplete', status, reasonList(reasons));
    }

    try {
      await deps.writeSummary(
        renderSummary({
          organization,
          image,
          scannerVersion,
          status,
          reasons,
          counts: complete || observation ? reports.counts : undefined,
          severity,
          policy,
          codeScanningResults: codeScanning?.kept,
        }),
      );
    } catch (summaryError) {
      say('SummaryFailed', summaryError instanceof Error ? summaryError.message : String(summaryError));
    }
    if (failure !== undefined) {
      core.setFailed(sanitizeForActions(failure, secrets));
    }
  } catch (error) {
    if (error instanceof CanceledError) {
      core.setFailed(message('ScanCanceled'));
    } else if (error instanceof TaskError) {
      core.setFailed(sanitizeForActions(message(error.key, ...error.args), secrets));
    } else {
      const text = error instanceof Error ? error.message : String(error);
      core.setFailed(message('UnexpectedError', sanitizeForActions(text, secrets)));
    }
    if (privateDir !== undefined && session !== undefined && session.diagnosticTail !== '') {
      const target = diagnosticPath(privateDir);
      try {
        fs.writeFileSync(target, sanitizeForActions(session.diagnosticTail, secrets), { mode: 0o600 });
        say('DiagnosticWritten', target);
      } catch {
        // Diagnostics are best effort.
      }
    }
  } finally {
    for (const signal of CANCEL_SIGNALS) {
      deps.signals.off(signal, onSignal);
    }
    if (privateDir !== undefined && !removePrivateDir(privateDir)) {
      core.warning(sanitizeForActions(message('PrivateDirCleanupFailed', privateDir), secrets));
    }
  }
}
