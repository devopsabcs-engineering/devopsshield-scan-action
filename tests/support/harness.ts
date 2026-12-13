import { EventEmitter } from 'node:events';
import * as fs from 'node:fs';
import * as path from 'node:path';
import type { ActionsCore } from '../../src/core-api';
import type { MainDeps } from '../../src/main';
import {
  FakeClock,
  FakeRunner,
  hostDirFromArgs,
  INJECTED_TEXT,
  ok,
  TOKEN,
} from '../../src/vendor/scanner-core/tests/support/fakes';
import { NONCE, writeScan } from './receipts';

/** GitHub workflow commands a hostile scanner could print. */
export const GITHUB_COMMAND = '::set-output name=injected::pwned';
export const DOCKER_PATH = '/usr/bin/docker';

export class FakeCore implements ActionsCore {
  readonly reads: string[] = [];
  readonly secrets: string[] = [];
  readonly outputs: Record<string, string | number> = {};
  readonly failures: string[] = [];
  readonly infos: string[] = [];
  readonly warnings: string[] = [];
  readonly state: Record<string, string> = {};

  constructor(readonly inputs: Record<string, string> = {}) {}

  getInput(name: string): string {
    this.reads.push(name);
    return this.inputs[name] ?? '';
  }

  setSecret(secret: string): void {
    this.secrets.push(secret);
  }

  setOutput(name: string, value: string | number): void {
    this.outputs[name] = value;
  }

  setFailed(message: string): void {
    this.failures.push(message);
  }

  info(message: string): void {
    this.infos.push(message);
  }

  warning(message: string): void {
    this.warnings.push(message);
  }

  saveState(name: string, value: string): void {
    this.state[name] = value;
  }

  getState(name: string): string {
    return this.state[name] ?? '';
  }

  /** Everything the action could have written to the job log or step outputs. */
  everything(): string {
    return JSON.stringify([this.outputs, this.failures, this.infos, this.warnings, this.state]);
  }
}

export class FakeSignals extends EventEmitter {}

export interface MainHarness {
  deps: MainDeps;
  core: FakeCore;
  runner: FakeRunner;
  clock: FakeClock;
  signals: FakeSignals;
  summaries: string[];
  runnerTemp: string;
  createdRunners: number;
}

/** Ids handed out in order: the scan owner first, then the report folder. */
export const IDS = ['0f8fad5b-d9cb-469f-a165-70867728950e', '7c9e6679-7425-40de-944b-e07fc1f90ae7'];

export function mainHarness(root: string, inputs: Record<string, string> = {}, env: NodeJS.ProcessEnv = {}): MainHarness {
  const runnerTemp = path.join(root, 'runner-temp');
  fs.mkdirSync(runnerTemp, { recursive: true });
  const core = new FakeCore({ organization: 'contoso', token: TOKEN, ...inputs });
  const clock = new FakeClock();
  const runner = new FakeRunner(clock);
  const signals = new FakeSignals();
  const summaries: string[] = [];
  let next = 0;
  const h: MainHarness = {
    deps: {
      core,
      platform: 'linux',
      env: { RUNNER_TEMP: runnerTemp, GITHUB_API_URL: 'https://api.github.com', PATH: '/usr/bin', ...env },
      clock,
      createRunner: () => {
        h.createdRunners++;
        return runner;
      },
      findDocker: () => DOCKER_PATH,
      newId: () => IDS[next++ % IDS.length],
      newNonce: () => NONCE,
      signals,
      writeSummary: (markdown) => {
        summaries.push(markdown);
        return Promise.resolve();
      },
    },
    core,
    runner,
    clock,
    signals,
    summaries,
    runnerTemp,
    createdRunners: 0,
  };
  // Successful receipt-bearing scanner: binds its receipt to the nonce it received and emits hostile output.
  runner.onRun = (call) => {
    writeScan(hostDirFromArgs(call.args), { nonce: call.options.secretEnv?.dosRunNonce ?? null });
    return Promise.resolve(ok(`${INJECTED_TEXT}\n${GITHUB_COMMAND}\n${call.options.secretEnv?.dosPatToken ?? ''}`));
  };
  return h;
}
