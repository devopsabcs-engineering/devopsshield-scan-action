import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import type { Clock, ContainerState, DockerRunner, ExecOptions, ExecResult } from '../../src/docker';
import { CSV_NAME, SARIF_NAME } from '../../src/output';

/** Synthetic job token marker; not a credential. */
export const TOKEN = 'dsext-synthetic-token-marker-0b9e1f7c';
export const LINUX_IMAGE = `docker.io/devopsshield/devopsshield@sha256:${'a'.repeat(64)}`;
export const WINDOWS_IMAGE = `docker.io/devopsshield/devopsshield@sha256:${'b'.repeat(64)}`;
export const INJECTED_TEXT = '##vso[task.setvariable variable=injected]pwned';

/** Virtual monotonic clock that jumps to the next timer once the event loop has been quiet. */
export class FakeClock implements Clock {
  private current = 1_000;
  private readonly timers = new Set<{ at: number; fire: () => void }>();
  private version = 0;
  private pumping = false;

  now(): number {
    return this.current;
  }

  sleep(ms: number, signal?: AbortSignal): Promise<void> {
    return new Promise<void>((resolve) => {
      if (signal?.aborted) {
        resolve();
        return;
      }
      const timer = {
        at: this.current + Math.max(0, ms),
        fire: (): void => {
          if (this.timers.delete(timer)) {
            this.version++;
          }
          signal?.removeEventListener('abort', timer.fire);
          resolve();
        },
      };
      this.timers.add(timer);
      this.version++;
      signal?.addEventListener('abort', timer.fire, { once: true });
      this.pump();
    });
  }

  private pump(): void {
    if (this.pumping) {
      return;
    }
    this.pumping = true;
    void (async () => {
      while (this.timers.size > 0) {
        const seen = this.version;
        for (let hop = 0; hop < 5; hop++) {
          await new Promise((resolve) => setImmediate(resolve));
        }
        if (seen !== this.version || this.timers.size === 0) {
          continue;
        }
        this.current = Math.max(this.current, Math.min(...[...this.timers].map((timer) => timer.at)));
        for (const timer of [...this.timers]) {
          if (timer.at <= this.current) {
            timer.fire();
          }
        }
      }
      this.pumping = false;
    })();
  }
}

export interface RecordedCall {
  op: 'pull' | 'run' | 'inspect' | 'stop' | 'kill' | 'remove';
  target: string;
  args: readonly string[];
  options: ExecOptions;
  at: number;
}

export function ok(tail = ''): ExecResult {
  return { code: 0, timedOut: false, aborted: false, tail };
}

export function exited(code: number, tail = ''): ExecResult {
  return { code, timedOut: false, aborted: false, tail };
}

/** Docker double that records every call and simulates owned containers by name. */
export class FakeRunner implements DockerRunner {
  readonly calls: RecordedCall[] = [];
  readonly containers = new Map<string, string | undefined>();
  onPull: (call: RecordedCall) => Promise<ExecResult> = () => Promise.resolve(ok());
  onRun: (call: RecordedCall) => Promise<ExecResult> = () => Promise.resolve(ok());
  onInspect: (call: RecordedCall) => Promise<ContainerState> = (call) =>
    Promise.resolve(
      this.containers.has(call.target) ? { state: 'present', owner: this.containers.get(call.target) } : { state: 'absent' },
    );
  onStop: (call: RecordedCall) => Promise<ExecResult> = () => Promise.resolve(ok());
  onKill: (call: RecordedCall) => Promise<ExecResult> = () => Promise.resolve(ok());
  onRemove: (call: RecordedCall) => Promise<ExecResult> = (call) => {
    this.containers.delete(call.target);
    return Promise.resolve(ok());
  };

  constructor(readonly clock: Clock) {}

  ops(): string[] {
    return this.calls.map((call) => call.op);
  }

  /** Resolves when the client is aborted, or as timed out after `options.timeoutMs` on the fake clock. */
  hang(options: ExecOptions): Promise<ExecResult> {
    return new Promise<ExecResult>((resolve) => {
      const timer = new AbortController();
      const onAbort = (): void => {
        timer.abort();
        resolve({ code: null, timedOut: false, aborted: true, tail: '' });
      };
      if (options.signal?.aborted) {
        onAbort();
        return;
      }
      options.signal?.addEventListener('abort', onAbort, { once: true });
      if (options.timeoutMs !== undefined) {
        void this.clock.sleep(options.timeoutMs, timer.signal).then(() => {
          if (!timer.signal.aborted) {
            options.signal?.removeEventListener('abort', onAbort);
            resolve({ code: null, timedOut: true, aborted: false, tail: '' });
          }
        });
      }
    });
  }

  private record(op: RecordedCall['op'], target: string, args: readonly string[], options: ExecOptions): RecordedCall {
    const call = { op, target, args, options, at: this.clock.now() };
    this.calls.push(call);
    return call;
  }

  pull(image: string, options: ExecOptions): Promise<ExecResult> {
    return this.onPull(this.record('pull', image, ['pull', image], options));
  }

  run(args: readonly string[], options: ExecOptions): Promise<ExecResult> {
    const name = args[args.indexOf('--name') + 1];
    return this.onRun(this.record('run', name, args, options));
  }

  inspect(name: string, options: ExecOptions): Promise<ContainerState> {
    return this.onInspect(this.record('inspect', name, [], options));
  }

  stop(name: string, graceSeconds: number, options: ExecOptions): Promise<ExecResult> {
    return this.onStop(this.record('stop', name, ['stop', '--time', String(graceSeconds), name], options));
  }

  kill(name: string, options: ExecOptions): Promise<ExecResult> {
    return this.onKill(this.record('kill', name, ['kill', name], options));
  }

  remove(name: string, options: ExecOptions): Promise<ExecResult> {
    return this.onRemove(this.record('remove', name, ['rm', '-f', name], options));
  }
}

/** Host directory bound to the scanner output mount in `docker run` argv. */
export function hostDirFromArgs(args: readonly string[]): string {
  const volume = args[args.indexOf('-v') + 1];
  return volume.replace(/:(?:\/devopsshield|C:\\devopsshield)$/, '');
}

export function ownerFromArgs(args: readonly string[]): string {
  return args[args.indexOf('--label') + 1].split('=')[1];
}

export interface SarifResult {
  level?: string;
}

export function sarifDocument(results: SarifResult[], extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    version: '2.1.0',
    runs: [
      {
        tool: { driver: { name: 'DevOps Shield' } },
        results: results.map((result, index) => ({ ruleId: `R${index}`, message: { text: 'observation' }, ...result })),
        ...extra,
      },
    ],
  };
}

/** SARIF with the log-bearing fields the scanner emits. */
export function sarifWithLogs(): Record<string, unknown> {
  return sarifDocument([{ level: 'error' }, { level: 'warning' }], {
    invocations: [{ executionSuccessful: true, toolExecutionNotifications: [{ message: { text: 'log line' } }] }],
    automationDetails: { description: { text: 'Overview\n- Logs: secret log body', markdown: '**Overview**\n- Logs: body' } },
  });
}

/** Pass `csv: null` to omit the CSV. */
export function writeReports(dir: string, sarif: unknown = sarifWithLogs(), csv: string | null = 'Id,Title\n1,Observation\n'): void {
  fs.writeFileSync(path.join(dir, SARIF_NAME), typeof sarif === 'string' ? sarif : JSON.stringify(sarif));
  if (csv !== null) {
    fs.writeFileSync(path.join(dir, CSV_NAME), csv);
  }
}

export function tempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `dsext-${prefix}-`));
}
