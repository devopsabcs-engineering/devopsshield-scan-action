import assert from 'node:assert/strict';
import type { spawn } from 'node:child_process';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import {
  CANCEL_BUDGET_MS,
  childEnv,
  CliDockerRunner,
  containerMountPath,
  buildRunArgs,
  OWNER_LABEL,
  ScanSession,
  type ScanRequest,
  systemClock,
  TailBuffer,
} from '../../src/docker';
import { CanceledError, TaskError } from '../../src/errors';
import { exited, FakeClock, FakeRunner, LINUX_IMAGE, ok, ownerFromArgs, TOKEN } from '../support/fakes';

class FakeChild extends EventEmitter {
  readonly stdout = new PassThrough();
  readonly stderr = new PassThrough();
  killed = false;
  kill(): boolean {
    this.killed = true;
    setImmediate(() => {
      this.emit('exit', null);
      this.emit('close', null);
    });
    return true;
  }
  finish(code: number, stdout = '', stderr = ''): void {
    this.stdout.write(stdout);
    this.stderr.write(stderr);
    setImmediate(() => {
      this.emit('exit', code);
      this.emit('close', code);
    });
  }
}

interface SpawnRecord {
  command: string;
  args: string[];
  env: NodeJS.ProcessEnv;
  child: FakeChild;
}

function fakeSpawn(script: (child: FakeChild, args: string[]) => void): { spawnFn: typeof spawn; records: SpawnRecord[] } {
  const records: SpawnRecord[] = [];
  const spawnFn = ((command: string, args: string[], options: { env: NodeJS.ProcessEnv }) => {
    const child = new FakeChild();
    records.push({ command, args, env: options.env, child });
    setImmediate(() => script(child, args));
    return child;
  }) as unknown as typeof spawn;
  return { spawnFn, records };
}

function rejectsKey(promise: Promise<unknown>, key: string): Promise<void> {
  return assert.rejects(promise, (error: unknown) => error instanceof TaskError && error.key === key);
}

const ID = '11111111-2222-4333-8444-555555555555';
const NAME = `devopsshield-${ID}`;

function request(overrides: Partial<ScanRequest> = {}): ScanRequest {
  return {
    id: ID,
    image: LINUX_IMAGE,
    platform: 'linux',
    hostDir: '/agent/_temp/devopsshield/x',
    organization: 'contoso',
    token: TOKEN,
    timeoutMs: 60 * 60_000,
    ...overrides,
  };
}

/** Makes `run` behave like a long scan: the container exists until removed, the client waits until aborted. */
function longRun(runner: FakeRunner, onStarted?: () => void): void {
  runner.onRun = (call) => {
    runner.containers.set(call.target, ownerFromArgs(call.args));
    if (onStarted) {
      queueMicrotask(onStarted);
    }
    return runner.hang(call.options);
  };
}

describe('docker helpers', () => {
  it('builds argv with secret names only, an owned name and label, and no TTY, socket or ports', () => {
    const args = buildRunArgs(request());
    assert.deepEqual(args, [
      'run',
      '--rm',
      '--pull',
      'missing',
      '--name',
      NAME,
      '--label',
      `${OWNER_LABEL}=${ID}`,
      '-e',
      'dosOvrIncQty=50',
      '-e',
      'dosPatToken',
      '-e',
      'dosOrganizationName',
      '-v',
      '/agent/_temp/devopsshield/x:/devopsshield',
      LINUX_IMAGE,
    ]);
    const joined = args.join(' ');
    assert.ok(!joined.includes(TOKEN));
    assert.ok(!joined.includes('contoso'));
    assert.ok(!/(^| )(-t|-it|--tty|-p|--publish|--privileged)( |$)/.test(joined));
    assert.ok(!joined.includes('docker.sock'));
    assert.equal(containerMountPath('windows'), 'C:\\devopsshield');
    assert.ok(buildRunArgs(request({ platform: 'windows', hostDir: 'D:\\a\\_temp\\x' })).includes('D:\\a\\_temp\\x:C:\\devopsshield'));
  });

  it('selects the GitHub provider by a fixed dosType value and leaves Azure DevOps argv unchanged', () => {
    const ado = buildRunArgs(request());
    assert.deepEqual(buildRunArgs(request({ provider: 'AzureDevOps' })), ado);
    const github = buildRunArgs(request({ provider: 'GitHub' }));
    assert.deepEqual(github, [...ado.slice(0, 10), '-e', 'dosType=GitHub', ...ado.slice(10)]);
    assert.ok(!github.join(' ').includes(TOKEN));
  });

  it('keeps only allowlisted environment variables plus explicit secrets', () => {
    const env = childEnv(
      {
        Path: 'p',
        SystemRoot: 'C:\\Windows',
        DOCKER_HOST: 'tcp://h',
        HOME: '/home/a',
        SYSTEM_ACCESSTOKEN: 'leak',
        SECRET_SYSTEM_ACCESSTOKEN: 'leak',
        NODE_OPTIONS: '--require x',
        AGENT_TEMPDIRECTORY: '/t',
        TEMP: undefined,
      },
      { dosPatToken: TOKEN, dosOrganizationName: 'contoso' },
    );
    assert.deepEqual(env, {
      Path: 'p',
      SystemRoot: 'C:\\Windows',
      DOCKER_HOST: 'tcp://h',
      HOME: '/home/a',
      dosPatToken: TOKEN,
      dosOrganizationName: 'contoso',
    });
    assert.deepEqual(childEnv({ PATH: 'x' }), { PATH: 'x' });
  });

  it('bounds the output tail', () => {
    const tail = new TailBuffer(10);
    tail.push('abcdef');
    tail.push(Buffer.from('ghijkl'));
    assert.equal(tail.toString(), 'cdefghijkl');
    tail.push('0123456789XYZ');
    assert.equal(tail.toString(), '3456789XYZ');
  });

  it('system clock sleeps and wakes early on abort', async () => {
    const start = systemClock.now();
    await systemClock.sleep(5);
    assert.ok(systemClock.now() >= start);
    const aborted = new AbortController();
    aborted.abort();
    await systemClock.sleep(60_000, aborted.signal);
    const later = new AbortController();
    const sleeping = systemClock.sleep(60_000, later.signal);
    later.abort();
    await sleeping;
  });
});

describe('CliDockerRunner', () => {
  const baseEnv = { PATH: '/bin', SYSTEM_ACCESSTOKEN: 'leak', FOREIGN: 'x' };

  it('passes secrets only through the child environment', async () => {
    const { spawnFn, records } = fakeSpawn((child) => child.finish(0, 'out', 'err'));
    const runner = new CliDockerRunner('/usr/bin/docker', baseEnv, spawnFn);
    const result = await runner.run(buildRunArgs(request()), { secretEnv: { dosPatToken: TOKEN, dosOrganizationName: 'contoso' } });
    assert.equal(result.code, 0);
    assert.equal(result.tail, 'outerr');
    assert.equal(records[0].command, '/usr/bin/docker');
    assert.ok(!records[0].args.some((arg) => arg.includes(TOKEN)));
    assert.deepEqual(records[0].env, { PATH: '/bin', dosPatToken: TOKEN, dosOrganizationName: 'contoso' });
  });

  it('issues pull, stop, kill and rm with fixed argv', async () => {
    const { spawnFn, records } = fakeSpawn((child) => child.finish(0));
    const runner = new CliDockerRunner('docker', baseEnv, spawnFn);
    await runner.pull(LINUX_IMAGE, {});
    await runner.stop(NAME, 30, {});
    await runner.kill(NAME, {});
    await runner.remove(NAME, {});
    assert.deepEqual(
      records.map((record) => record.args),
      [['pull', LINUX_IMAGE], ['stop', '--time', '30', NAME], ['kill', NAME], ['rm', '-f', NAME]],
    );
    assert.deepEqual(records[0].env, { PATH: '/bin' });
  });

  const inspectCases: [string, number, string, string, unknown][] = [
    ['owned', 0, `{"${OWNER_LABEL}":"${ID}"}\n`, '', { state: 'present', owner: ID }],
    ['unlabelled', 0, 'null\n', '', { state: 'present', owner: undefined }],
    ['non-string label', 0, `{"${OWNER_LABEL}":5}`, '', { state: 'present', owner: undefined }],
    ['unparseable', 0, 'not json', '', { state: 'unknown' }],
    ['absent', 1, '', 'Error: No such container: x\n', { state: 'absent' }],
    ['absent object', 1, '', 'Error: No such object: x\n', { state: 'absent' }],
    ['daemon down', 1, '', 'Cannot connect to the Docker daemon\n', { state: 'unknown' }],
  ];
  for (const [label, code, stdout, stderr, expected] of inspectCases) {
    it(`inspect reports ${label}`, async () => {
      const { spawnFn, records } = fakeSpawn((child) => child.finish(code, stdout, stderr));
      const state = await new CliDockerRunner('docker', baseEnv, spawnFn).inspect(NAME, {});
      assert.deepEqual(state, expected);
      assert.deepEqual(records[0].args, ['inspect', '--type', 'container', '--format', '{{json .Config.Labels}}', NAME]);
    });
  }

  it('inspect reports unknown when the client cannot start', async () => {
    const { spawnFn } = fakeSpawn((child) => child.emit('error', Object.assign(new Error('nope'), { code: 'ENOENT' })));
    assert.deepEqual(await new CliDockerRunner('docker', baseEnv, spawnFn).inspect(NAME, {}), { state: 'unknown' });
  });

  it('kills the client on timeout', async () => {
    const { spawnFn, records } = fakeSpawn(() => undefined);
    const result = await new CliDockerRunner('docker', baseEnv, spawnFn).pull(LINUX_IMAGE, { timeoutMs: 5 });
    assert.equal(result.timedOut, true);
    assert.equal(records[0].child.killed, true);
  });

  it('kills the client on abort and skips spawning when already aborted', async () => {
    const { spawnFn, records } = fakeSpawn(() => undefined);
    const runner = new CliDockerRunner('docker', baseEnv, spawnFn);
    const controller = new AbortController();
    const pending = runner.pull(LINUX_IMAGE, { signal: controller.signal });
    controller.abort();
    const result = await pending;
    assert.equal(result.aborted, true);
    assert.equal(records[0].child.killed, true);
    const again = await runner.pull(LINUX_IMAGE, { signal: controller.signal });
    assert.equal(again.aborted, true);
    assert.equal(records.length, 1);
  });

  it('reports spawn failures', async () => {
    const throwing = (() => {
      throw Object.assign(new Error('bad'), { code: 'EACCES' });
    }) as unknown as typeof spawn;
    assert.equal((await new CliDockerRunner('docker', baseEnv, throwing).pull(LINUX_IMAGE, {})).spawnError, 'EACCES');
    const codeless = (() => {
      throw new Error('bad');
    }) as unknown as typeof spawn;
    assert.equal((await new CliDockerRunner('docker', baseEnv, codeless).pull(LINUX_IMAGE, {})).spawnError, 'SPAWN_FAILED');
    const { spawnFn } = fakeSpawn((child) => child.emit('error', new Error('x')));
    assert.equal((await new CliDockerRunner('docker', baseEnv, spawnFn).pull(LINUX_IMAGE, {})).spawnError, 'SPAWN_FAILED');
  });

  it('does not wait for pipes held open after the client exits', async () => {
    const { spawnFn } = fakeSpawn((child) => child.emit('exit', 0));
    const result = await new CliDockerRunner('docker', baseEnv, spawnFn).pull(LINUX_IMAGE, {});
    assert.equal(result.code, 0);
  });
});

describe('ScanSession', () => {
  let clock: FakeClock;
  let runner: FakeRunner;

  beforeEach(() => {
    clock = new FakeClock();
    runner = new FakeRunner(clock);
  });

  it('runs pull then the owned container and verifies its absence', async () => {
    const progress: string[] = [];
    runner.onRun = (call) => Promise.resolve(ok(`tail ${call.target}`));
    const session = new ScanSession(runner, clock, request(), (key) => progress.push(key));
    await session.execute();
    assert.deepEqual(runner.ops(), ['pull', 'run', 'inspect']);
    assert.deepEqual(progress, ['PullingImage', 'StartingScanner', 'ScannerFinished']);
    assert.equal(session.containerName, NAME);
    assert.equal(session.diagnosticTail, `tail ${NAME}`);
    const run = runner.calls[1];
    assert.ok(!run.args.some((arg) => arg.includes(TOKEN)));
    assert.deepEqual(run.options.secretEnv, { dosPatToken: TOKEN, dosOrganizationName: 'contoso' });
    assert.equal(runner.calls[0].options.secretEnv, undefined);
  });

  it('uses distinct names and labels across parallel sessions', async () => {
    const ids = ['a1', 'b2', 'c3', 'd4'];
    await Promise.all(ids.map((id) => new ScanSession(runner, clock, request({ id })).execute()));
    const runs = runner.calls.filter((call) => call.op === 'run');
    assert.deepEqual(new Set(runs.map((call) => call.target)).size, ids.length);
    assert.deepEqual(runs.map((call) => ownerFromArgs(call.args)).sort(), ids);
  });

  it('fails on a name conflict without touching the existing container', async () => {
    runner.containers.set(NAME, 'someone-else');
    runner.onRun = () =>
      Promise.resolve(exited(125, `docker: Error response from daemon: Conflict. The container name "/${NAME}" is already in use.`));
    const session = new ScanSession(runner, clock, request());
    await rejectsKey(session.execute(), 'ContainerNameConflict');
    session.cancel();
    assert.deepEqual(runner.ops(), ['pull', 'run']);
    assert.equal(runner.containers.get(NAME), 'someone-else');
  });

  it('never removes a container owned by someone else', async () => {
    runner.onRun = (call) => {
      runner.containers.set(call.target, 'someone-else');
      return Promise.resolve(ok());
    };
    await new ScanSession(runner, clock, request()).execute();
    assert.deepEqual(runner.ops(), ['pull', 'run', 'inspect']);
    assert.ok(runner.containers.has(NAME));
  });

  it('maps pull and run failures', async () => {
    runner.onPull = () => Promise.resolve({ ...exited(1), code: null, spawnError: 'ENOENT' });
    await rejectsKey(new ScanSession(runner, clock, request()).execute(), 'DockerStartFailed');
    runner.onPull = () => Promise.resolve(exited(1, 'manifest unknown'));
    await rejectsKey(new ScanSession(runner, clock, request()).execute(), 'ImagePullFailed');
    runner.onPull = () => Promise.resolve(ok());
    runner.onRun = () => Promise.resolve({ ...exited(1), code: null, spawnError: 'EACCES' });
    await rejectsKey(new ScanSession(runner, clock, request()).execute(), 'DockerStartFailed');
    runner.onRun = () => Promise.resolve(exited(2, 'scanner failed'));
    const session = new ScanSession(runner, clock, request());
    await assert.rejects(session.execute(), (error: unknown) => error instanceof TaskError && error.key === 'ScannerExitCode' && error.args[0] === '2');
    assert.equal(session.diagnosticTail, 'scanner failed');
  });

  it('times out during pull without starting a container', async () => {
    runner.onPull = (call) => runner.hang(call.options);
    const start = clock.now();
    await assert.rejects(
      new ScanSession(runner, clock, request({ timeoutMs: 10 * 60_000 })).execute(),
      (error: unknown) => error instanceof TaskError && error.key === 'ScanTimedOut' && error.args[0] === 10,
    );
    assert.deepEqual(runner.ops(), ['pull']);
    assert.equal(runner.calls[0].options.signal?.aborted, true);
    // Two of the ten minutes are reserved for cleanup.
    assert.equal(clock.now() - start, 8 * 60_000);
  });

  it('times out during run: stops, removes and verifies absence', async () => {
    longRun(runner);
    const start = clock.now();
    await rejectsKey(new ScanSession(runner, clock, request()).execute(), 'ScanTimedOut');
    assert.deepEqual(runner.ops(), ['pull', 'run', 'inspect', 'stop', 'remove', 'inspect']);
    assert.equal(runner.calls[2].at - start, 58 * 60_000);
    assert.deepEqual(runner.calls[3].args, ['stop', '--time', '30', NAME]);
    assert.equal(runner.containers.size, 0);
    assert.equal(runner.calls[1].options.signal?.aborted, true);
  });

  it('forces removal after a hung stop', async () => {
    longRun(runner);
    runner.onStop = (call) => runner.hang(call.options);
    await rejectsKey(new ScanSession(runner, clock, request()).execute(), 'ScanTimedOut');
    const stop = runner.calls.find((call) => call.op === 'stop');
    const remove = runner.calls.find((call) => call.op === 'remove');
    assert.ok(stop && remove);
    assert.equal(stop.options.timeoutMs, 40_000);
    assert.equal(remove.at - stop.at, 40_000);
    assert.equal(runner.containers.size, 0);
  });

  it('fails distinctly when absence cannot be verified after a deadline', async () => {
    longRun(runner);
    runner.onRemove = () => Promise.resolve(exited(1, 'removal in progress'));
    const start = clock.now();
    await rejectsKey(new ScanSession(runner, clock, request()).execute(), 'ContainerCleanupUnverified');
    // Bounded by the cleanup reserve.
    assert.ok(clock.now() - start <= 60 * 60_000);
  });

  it('fails distinctly when the post-run residue check cannot verify absence', async () => {
    runner.onRun = (call) => {
      runner.containers.set(call.target, ownerFromArgs(call.args));
      return Promise.resolve(ok());
    };
    runner.onRemove = () => Promise.resolve(exited(1));
    await rejectsKey(new ScanSession(runner, clock, request()).execute(), 'ContainerCleanupUnverified');
    const removes = runner.calls.filter((call) => call.op === 'remove');
    assert.equal(removes.length, 1);

    const unknown = new FakeRunner(clock);
    unknown.onInspect = () => Promise.resolve({ state: 'unknown' });
    await rejectsKey(new ScanSession(unknown, clock, request()).execute(), 'ContainerCleanupUnverified');
    assert.deepEqual(unknown.ops(), ['pull', 'run', 'inspect']);
  });

  it('reports a non-zero scanner exit only after removing an owned residue', async () => {
    runner.onRun = (call) => {
      runner.containers.set(call.target, ownerFromArgs(call.args));
      return Promise.resolve(exited(3));
    };
    await rejectsKey(new ScanSession(runner, clock, request()).execute(), 'ScannerExitCode');
    assert.deepEqual(runner.ops(), ['pull', 'run', 'inspect', 'remove', 'inspect']);
  });

  it('cancels before start without calling Docker', async () => {
    const session = new ScanSession(runner, clock, request());
    session.cancel();
    await assert.rejects(session.execute(), CanceledError);
    assert.deepEqual(runner.ops(), []);
    assert.equal(session.isCanceled, true);
  });

  it('cancels during pull by aborting the client only', async () => {
    const session = new ScanSession(runner, clock, request());
    runner.onPull = (call) => {
      queueMicrotask(() => session.cancel());
      return runner.hang(call.options);
    };
    await assert.rejects(session.execute(), CanceledError);
    assert.deepEqual(runner.ops(), ['pull']);
    assert.equal(runner.calls[0].options.signal?.aborted, true);
  });

  it('cancels during run with kill and rm inside the budget, once, even if canceled twice', async () => {
    let canceledAt = 0;
    const session = new ScanSession(runner, clock, request());
    longRun(runner, () => {
      canceledAt = clock.now();
      session.cancel();
      session.cancel();
    });
    await assert.rejects(session.execute(), CanceledError);
    assert.equal(session.isCanceled, true);
    const kills = runner.calls.filter((call) => call.op === 'kill');
    const removes = runner.calls.filter((call) => call.op === 'remove');
    assert.equal(kills.length, 1);
    assert.equal(removes.length, 1);
    assert.ok(!runner.ops().includes('stop'));
    for (const call of [...kills, ...removes]) {
      assert.ok(call.at - canceledAt <= CANCEL_BUDGET_MS);
      assert.ok((call.options.timeoutMs ?? Infinity) <= CANCEL_BUDGET_MS);
    }
    assert.ok(kills[0].at <= removes[0].at);
    assert.equal(runner.containers.size, 0);
    assert.equal(runner.calls[1].options.signal?.aborted, true);
  });

  it('keeps the whole cancel cleanup within 5 seconds when kill hangs', async () => {
    let canceledAt = 0;
    const session = new ScanSession(runner, clock, request());
    longRun(runner, () => {
      canceledAt = clock.now();
      session.cancel();
    });
    runner.onKill = (call) => runner.hang(call.options);
    await assert.rejects(session.execute(), CanceledError);
    const remove = runner.calls.find((call) => call.op === 'remove');
    assert.ok(remove);
    assert.ok(remove.at - canceledAt <= CANCEL_BUDGET_MS);
  });

  it('stays canceled when cancellation arrives during deadline cleanup', async () => {
    longRun(runner);
    const session = new ScanSession(runner, clock, request());
    runner.onStop = (call) => {
      queueMicrotask(() => session.cancel());
      return runner.hang(call.options);
    };
    await assert.rejects(session.execute(), CanceledError);
    assert.ok(runner.ops().includes('kill'));
    assert.equal(runner.containers.size, 0);
  });

  it('stays canceled when cancellation arrives as the run exits', async () => {
    const session = new ScanSession(runner, clock, request());
    runner.onRun = (call) => {
      runner.containers.set(call.target, ownerFromArgs(call.args));
      return Promise.resolve(ok());
    };
    runner.onInspect = (call) => {
      if (!session.isCanceled) {
        session.cancel();
      }
      return Promise.resolve(runner.containers.has(call.target) ? { state: 'present', owner: ID } : { state: 'absent' });
    };
    await assert.rejects(session.execute(), CanceledError);
  });
});
