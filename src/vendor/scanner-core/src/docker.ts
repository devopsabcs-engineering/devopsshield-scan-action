import { spawn } from 'node:child_process';
import { performance } from 'node:perf_hooks';
import { CanceledError, TaskError } from './errors';
import type { ScannerPlatform } from './image';

export const OWNER_LABEL = 'com.devopsshield.owner';
export const OUTPUT_TAIL_CHARS = 64 * 1024;
export const CANCEL_BUDGET_MS = 5_000;
export const STOP_GRACE_SECONDS = 30;
export const CLEANUP_RESERVE_MS = 120_000;
const POLL_INTERVAL_MS = 500;
const CLIENT_REAP_MS = 5_000;

const ENV_ALLOWLIST = new Set(
  [
    'PATH',
    'SystemRoot',
    'TEMP',
    'TMP',
    'HOME',
    'USERPROFILE',
    'DOCKER_HOST',
    'DOCKER_CONFIG',
    'DOCKER_CONTEXT',
    'DOCKER_CERT_PATH',
    'DOCKER_TLS_VERIFY',
  ].map((name) => name.toUpperCase()),
);

export interface Clock {
  /** Monotonic milliseconds. */
  now(): number;
  /** Resolves after `ms`, or early when `signal` aborts. */
  sleep(ms: number, signal?: AbortSignal): Promise<void>;
}

export const systemClock: Clock = {
  now: () => performance.now(),
  sleep: (ms, signal) =>
    new Promise<void>((resolve) => {
      if (signal?.aborted) {
        resolve();
        return;
      }
      const timer = setTimeout(done, Math.max(0, ms));
      function done(): void {
        clearTimeout(timer);
        signal?.removeEventListener('abort', done);
        resolve();
      }
      signal?.addEventListener('abort', done, { once: true });
    }),
};

export interface ExecOptions {
  timeoutMs?: number;
  signal?: AbortSignal;
  /** Values passed only through the child environment, never argv. */
  secretEnv?: Readonly<Record<string, string>>;
}

export interface ExecResult {
  code: number | null;
  timedOut: boolean;
  aborted: boolean;
  /** errno code when the docker client could not be started. */
  spawnError?: string;
  /** Bounded, unsanitized stdout+stderr tail. Never write to the agent log. */
  tail: string;
}

export type ContainerState = { state: 'absent' } | { state: 'present'; owner: string | undefined } | { state: 'unknown' };

export interface DockerRunner {
  pull(image: string, options: ExecOptions): Promise<ExecResult>;
  run(args: readonly string[], options: ExecOptions): Promise<ExecResult>;
  inspect(name: string, options: ExecOptions): Promise<ContainerState>;
  stop(name: string, graceSeconds: number, options: ExecOptions): Promise<ExecResult>;
  kill(name: string, options: ExecOptions): Promise<ExecResult>;
  remove(name: string, options: ExecOptions): Promise<ExecResult>;
}

export class TailBuffer {
  private chunks: string[] = [];
  private length = 0;

  constructor(private readonly limit: number) {}

  push(chunk: Buffer | string): void {
    const text = typeof chunk === 'string' ? chunk : chunk.toString('utf8');
    this.chunks.push(text);
    this.length += text.length;
    while (this.length > this.limit && this.chunks.length > 0) {
      const excess = this.length - this.limit;
      const first = this.chunks[0];
      if (first.length <= excess) {
        this.chunks.shift();
        this.length -= first.length;
      } else {
        this.chunks[0] = first.slice(excess);
        this.length -= excess;
      }
    }
  }

  toString(): string {
    return this.chunks.join('');
  }
}

/** Child environment: an allowlist of the agent environment plus explicit secret values. */
export function childEnv(base: NodeJS.ProcessEnv, secretEnv?: Readonly<Record<string, string>>): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const [name, value] of Object.entries(base)) {
    if (value !== undefined && ENV_ALLOWLIST.has(name.toUpperCase())) {
      env[name] = value;
    }
  }
  return { ...env, ...secretEnv };
}

type SpawnFn = typeof spawn;

export class CliDockerRunner implements DockerRunner {
  constructor(
    private readonly dockerPath: string,
    private readonly baseEnv: NodeJS.ProcessEnv = process.env,
    private readonly spawnFn: SpawnFn = spawn,
  ) {}

  pull(image: string, options: ExecOptions): Promise<ExecResult> {
    return this.exec(['pull', image], options);
  }

  run(args: readonly string[], options: ExecOptions): Promise<ExecResult> {
    return this.exec(args, options);
  }

  async inspect(name: string, options: ExecOptions): Promise<ContainerState> {
    const result = await this.exec(['inspect', '--type', 'container', '--format', '{{json .Config.Labels}}', name], options);
    if (result.code === 0) {
      try {
        const labels: unknown = JSON.parse(result.tail.trim());
        const owner =
          labels !== null && typeof labels === 'object' ? (labels as Record<string, unknown>)[OWNER_LABEL] : undefined;
        return { state: 'present', owner: typeof owner === 'string' ? owner : undefined };
      } catch {
        return { state: 'unknown' };
      }
    }
    if (result.code !== null && /no such (container|object)/i.test(result.tail)) {
      return { state: 'absent' };
    }
    return { state: 'unknown' };
  }

  stop(name: string, graceSeconds: number, options: ExecOptions): Promise<ExecResult> {
    return this.exec(['stop', '--time', String(graceSeconds), name], options);
  }

  kill(name: string, options: ExecOptions): Promise<ExecResult> {
    return this.exec(['kill', name], options);
  }

  remove(name: string, options: ExecOptions): Promise<ExecResult> {
    return this.exec(['rm', '-f', name], options);
  }

  private exec(args: readonly string[], options: ExecOptions): Promise<ExecResult> {
    return new Promise<ExecResult>((resolve) => {
      const tail = new TailBuffer(OUTPUT_TAIL_CHARS);
      let timedOut = false;
      let aborted = false;
      let settled = false;
      let timer: NodeJS.Timeout | undefined;
      let exitFallback: NodeJS.Timeout | undefined;
      let removeAbortListener = (): void => undefined;

      const finish = (code: number | null, spawnError?: string): void => {
        if (settled) {
          return;
        }
        settled = true;
        clearTimeout(timer);
        clearTimeout(exitFallback);
        removeAbortListener();
        resolve({ code, timedOut, aborted, spawnError, tail: tail.toString() });
      };

      if (options.signal?.aborted) {
        aborted = true;
        finish(null);
        return;
      }

      let started: ReturnType<SpawnFn>;
      try {
        started = this.spawnFn(this.dockerPath, [...args], {
          env: childEnv(this.baseEnv, options.secretEnv),
          stdio: ['ignore', 'pipe', 'pipe'],
          windowsHide: true,
          shell: false,
        });
      } catch (error) {
        finish(null, (error as NodeJS.ErrnoException).code ?? 'SPAWN_FAILED');
        return;
      }

      started.stdout?.on('data', (chunk: Buffer) => tail.push(chunk));
      started.stderr?.on('data', (chunk: Buffer) => tail.push(chunk));
      started.on('error', (error: NodeJS.ErrnoException) => finish(null, error.code ?? 'SPAWN_FAILED'));
      started.on('close', (code) => finish(code));
      // A grandchild holding the pipes must not keep the task waiting after exit.
      started.on('exit', (code) => {
        exitFallback = setTimeout(() => finish(code), 1_000);
      });

      const onAbort = (): void => {
        aborted = true;
        started.kill();
      };
      options.signal?.addEventListener('abort', onAbort, { once: true });
      removeAbortListener = () => options.signal?.removeEventListener('abort', onAbort);
      if (options.timeoutMs !== undefined) {
        timer = setTimeout(() => {
          timedOut = true;
          started.kill();
        }, Math.max(0, options.timeoutMs));
      }
    });
  }
}

export type ScannerProvider = 'AzureDevOps' | 'GitHub';

export interface ScanRequest {
  id: string;
  image: string;
  platform: ScannerPlatform;
  hostDir: string;
  organization: string;
  token: string;
  timeoutMs: number;
  /** Defaults to AzureDevOps, which the scanner also assumes when dosType is unset. */
  provider?: ScannerProvider;
}

export function containerMountPath(platform: ScannerPlatform): string {
  return platform === 'windows' ? 'C:\\devopsshield' : '/devopsshield';
}

/** Docker argv. Secret values are passed by name only. */
export function buildRunArgs(request: Pick<ScanRequest, 'id' | 'image' | 'platform' | 'hostDir' | 'provider'>): string[] {
  const provider = request.provider === 'GitHub' ? ['-e', 'dosType=GitHub'] : [];
  return [
    'run',
    '--rm',
    '--pull',
    'missing',
    '--name',
    `devopsshield-${request.id}`,
    '--label',
    `${OWNER_LABEL}=${request.id}`,
    '-e',
    'dosOvrIncQty=50',
    ...provider,
    '-e',
    'dosPatToken',
    '-e',
    'dosOrganizationName',
    '-v',
    `${request.hostDir}:${containerMountPath(request.platform)}`,
    request.image,
  ];
}

export type ProgressSink = (key: string) => void;

/** One owned scanner container run with a deadline and cancellation latch. */
export class ScanSession {
  readonly containerName: string;
  private canceled = false;
  private containerMayExist = false;
  private emergency: Promise<void> = Promise.resolve();
  private readonly clientAbort = new AbortController();
  private readonly cancelRequested: Promise<'canceled'>;
  private signalCanceled: () => void = () => undefined;
  private tail = '';

  constructor(
    private readonly runner: DockerRunner,
    private readonly clock: Clock,
    private readonly request: ScanRequest,
    private readonly progress: ProgressSink = () => undefined,
  ) {
    this.containerName = `devopsshield-${request.id}`;
    this.cancelRequested = new Promise((resolve) => {
      this.signalCanceled = () => resolve('canceled');
    });
  }

  get isCanceled(): boolean {
    return this.canceled;
  }

  /** Raw output tail of the last docker client; sanitize before writing anywhere. */
  get diagnosticTail(): string {
    return this.tail;
  }

  /** Latches cancellation and force-removes the owned container within CANCEL_BUDGET_MS. */
  cancel(): void {
    if (this.canceled) {
      return;
    }
    this.canceled = true;
    this.signalCanceled();
    if (this.containerMayExist) {
      this.emergency = this.emergencyCleanup().catch(() => undefined);
    } else {
      this.clientAbort.abort();
    }
  }

  async execute(): Promise<void> {
    const total = this.request.timeoutMs;
    const reserve = Math.min(CLEANUP_RESERVE_MS, Math.floor(total / 2));
    const deadline = this.clock.now() + total - reserve;
    const minutes = Math.round(total / 60_000);
    await this.throwIfCanceled();

    this.progress('PullingImage');
    const pulling = this.runner.pull(this.request.image, { signal: this.clientAbort.signal });
    const pull = await this.race(pulling, deadline);
    if (pull === 'canceled') {
      await this.reapClient(pulling);
      return this.throwCanceled();
    }
    if (pull === 'deadline') {
      this.clientAbort.abort();
      await this.reapClient(pulling);
      throw new TaskError('ScanTimedOut', [minutes]);
    }
    this.tail = pull.tail;
    if (pull.spawnError !== undefined) {
      throw new TaskError('DockerStartFailed', [pull.spawnError]);
    }
    if (pull.code !== 0) {
      throw new TaskError('ImagePullFailed', [String(pull.code)]);
    }
    await this.throwIfCanceled();

    this.progress('StartingScanner');
    this.containerMayExist = true;
    const running = this.runner.run(buildRunArgs(this.request), {
      signal: this.clientAbort.signal,
      secretEnv: { dosPatToken: this.request.token, dosOrganizationName: this.request.organization },
    });
    const outcome = await this.race(running, deadline);
    if (outcome === 'canceled') {
      await this.reapClient(running);
      return this.throwCanceled();
    }
    if (outcome === 'deadline') {
      const removed = await this.removeOwned(this.clock.now() + reserve, true);
      this.clientAbort.abort();
      await this.reapClient(running);
      if (this.canceled) {
        return this.throwCanceled();
      }
      throw removed ? new TaskError('ScanTimedOut', [minutes]) : new TaskError('ContainerCleanupUnverified', [this.request.id]);
    }

    this.tail = outcome.tail;
    if (outcome.spawnError !== undefined) {
      this.containerMayExist = false;
      throw new TaskError('DockerStartFailed', [outcome.spawnError]);
    }
    if (outcome.code === 125 && /already in use/i.test(outcome.tail)) {
      // The existing container is not ours; never touch it.
      this.containerMayExist = false;
      throw new TaskError('ContainerNameConflict');
    }
    // --rm normally removes the container; confirm no owned residue remains.
    const removed = await this.removeOwned(this.clock.now() + reserve, false);
    if (this.canceled) {
      return this.throwCanceled();
    }
    if (!removed) {
      throw new TaskError('ContainerCleanupUnverified', [this.request.id]);
    }
    this.containerMayExist = false;
    if (outcome.code !== 0) {
      throw new TaskError('ScannerExitCode', [String(outcome.code)]);
    }
    this.progress('ScannerFinished');
  }

  private async throwIfCanceled(): Promise<void> {
    if (this.canceled) {
      await this.throwCanceled();
    }
  }

  private async throwCanceled(): Promise<never> {
    await this.emergency;
    throw new CanceledError();
  }

  private async race<T>(work: Promise<T>, deadline: number): Promise<T | 'deadline' | 'canceled'> {
    const timer = new AbortController();
    try {
      return await Promise.race([
        work,
        this.cancelRequested,
        this.clock.sleep(Math.max(0, deadline - this.clock.now()), timer.signal).then(() => 'deadline' as const),
      ]);
    } finally {
      timer.abort();
    }
  }

  private async reapClient(running: Promise<ExecResult>): Promise<void> {
    await this.race(running, this.clock.now() + CLIENT_REAP_MS);
  }

  private remaining(deadline: number): number {
    return Math.max(0, deadline - this.clock.now());
  }

  /** Stops (optionally gracefully) and removes the container only if it carries our owner label. */
  private async removeOwned(deadline: number, graceful: boolean): Promise<boolean> {
    const name = this.containerName;
    let state = await this.runner.inspect(name, { timeoutMs: this.remaining(deadline) });
    if (state.state === 'absent') {
      return true;
    }
    if (state.state === 'unknown' || state.owner !== this.request.id) {
      return state.state !== 'unknown';
    }
    if (graceful) {
      await this.runner.stop(name, STOP_GRACE_SECONDS, {
        timeoutMs: Math.min(this.remaining(deadline), (STOP_GRACE_SECONDS + 10) * 1_000),
      });
    }
    await this.runner.remove(name, { timeoutMs: this.remaining(deadline) });
    for (;;) {
      state = await this.runner.inspect(name, { timeoutMs: this.remaining(deadline) });
      if (state.state === 'absent') {
        return true;
      }
      if (this.remaining(deadline) <= 0) {
        return false;
      }
      await this.clock.sleep(Math.min(POLL_INTERVAL_MS, this.remaining(deadline)));
    }
  }

  private async emergencyCleanup(): Promise<void> {
    const deadline = this.clock.now() + CANCEL_BUDGET_MS;
    const name = this.containerName;
    const forceRemove = async (): Promise<void> => {
      const state = await this.runner.inspect(name, { timeoutMs: this.remaining(deadline) });
      if (state.state === 'present' && state.owner === this.request.id) {
        await this.runner.kill(name, { timeoutMs: this.remaining(deadline) });
        await this.runner.remove(name, { timeoutMs: this.remaining(deadline) });
      }
    };
    try {
      await forceRemove();
    } finally {
      this.clientAbort.abort();
    }
    // The daemon may finish a create the killed client started; check once more within budget.
    if (this.remaining(deadline) > 0) {
      await forceRemove();
    }
  }
}
