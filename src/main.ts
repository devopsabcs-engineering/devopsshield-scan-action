import { randomUUID } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  CanceledError,
  CliDockerRunner,
  type Clock,
  createPrivateDir,
  CSV_NAME,
  diagnosticPath,
  type DockerRunner,
  removePrivateDir,
  resolveImage,
  SARIF_NAME,
  ScanSession,
  secretForms,
  systemClock,
  TaskError,
  validateReports,
  writePublishFolder,
} from './vendor/scanner-core/src';
import { type ActionsCore, STATE_OWNER, STATE_PRIVATE_DIR } from './core-api';
import { parseImageDigest, parseOrganization, parseTimeoutMinutes, requireGitHubDotCom } from './inputs';
import { message } from './messages';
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
    signals: process,
    writeSummary,
  };
}

const CANCEL_SIGNALS: NodeJS.Signals[] = ['SIGINT', 'SIGTERM'];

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
    session = new ScanSession(
      deps.createRunner(dockerPath),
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
    const reports = validateReports(privateDir, token);
    if (reports.redactedFields > 0) {
      say('SarifFieldsRedacted', reports.redactedFields);
    }
    if (session.isCanceled) {
      throw new CanceledError();
    }
    // A fresh folder per run, distinct from the container-writable directory.
    const reportDir = writePublishFolder(runnerTemp, deps.newId(), reports.files);
    say('ReportsWritten', reportDir);

    const { total, error, warning, note } = reports.counts;
    const hasCsv = reports.files.some((file) => file.name === CSV_NAME);
    core.setOutput('sarif-file', path.join(reportDir, SARIF_NAME));
    core.setOutput('csv-file', hasCsv ? path.join(reportDir, CSV_NAME) : '');
    core.setOutput('results-count', total);
    core.setOutput('error-count', error);
    say('ObservationsSummary', total, error, warning, note);
    try {
      await deps.writeSummary(renderSummary({ organization, image, scannerVersion, counts: reports.counts }));
    } catch (summaryError) {
      say('SummaryFailed', summaryError instanceof Error ? summaryError.message : String(summaryError));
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
