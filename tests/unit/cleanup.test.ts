import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { CLEANUP_BUDGET_MS, type CleanupDeps, defaultCleanupDeps, runCleanup } from '../../src/cleanup';
import { STATE_OWNER, STATE_PRIVATE_DIR } from '../../src/core-api';
import { message } from '../../src/messages';
import { FakeClock, FakeRunner, ok, tempDir } from '../../src/vendor/scanner-core/tests/support/fakes';
import { DOCKER_PATH, FakeCore } from '../support/harness';

const OWNER = '0f8fad5b-d9cb-469f-a165-70867728950e';
const OTHER = '7c9e6679-7425-40de-944b-e07fc1f90ae7';
const NAME = `devopsshield-${OWNER}`;

interface CleanupHarness {
  deps: CleanupDeps;
  core: FakeCore;
  runner: FakeRunner;
  clock: FakeClock;
  runnerTemp: string;
}

function cleanupHarness(root: string, state: Record<string, string> = {}): CleanupHarness {
  const runnerTemp = path.join(root, 'runner-temp');
  fs.mkdirSync(runnerTemp, { recursive: true });
  const core = new FakeCore();
  Object.assign(core.state, state);
  const clock = new FakeClock();
  const runner = new FakeRunner(clock);
  return {
    deps: { core, env: { RUNNER_TEMP: runnerTemp }, clock, createRunner: () => runner, findDocker: () => DOCKER_PATH },
    core,
    runner,
    clock,
    runnerTemp,
  };
}

describe('runCleanup', () => {
  let root: string;

  beforeEach(() => {
    root = tempDir('cleanup');
  });

  afterEach(() => {
    fs.rmSync(root, { recursive: true, force: true });
  });

  it('does nothing when the main step never started a container', async () => {
    const h = cleanupHarness(root);
    await runCleanup(h.deps);
    assert.deepEqual(h.core.infos, [message('CleanupNothingToDo')]);
    assert.deepEqual(h.runner.calls, []);
  });

  it('ignores a malformed saved owner id', async () => {
    const h = cleanupHarness(root, { [STATE_OWNER]: '::set-output name=x::y' });
    await runCleanup(h.deps);
    assert.deepEqual(h.runner.calls, []);
    assert.equal(h.core.warnings.length, 1);
    assert.ok(!h.core.warnings[0].includes('::'));
    assert.deepEqual(h.core.failures, []);
  });

  it('removes only the container labelled with this run owner and its private directory', async () => {
    const h = cleanupHarness(root);
    const privateDir = path.join(h.runnerTemp, 'devopsshield', OWNER);
    const otherDir = path.join(h.runnerTemp, 'devopsshield', OTHER);
    fs.mkdirSync(privateDir, { recursive: true });
    fs.mkdirSync(otherDir, { recursive: true });
    Object.assign(h.core.state, { [STATE_OWNER]: OWNER, [STATE_PRIVATE_DIR]: privateDir });
    h.runner.containers.set(NAME, OWNER);
    h.runner.containers.set(`devopsshield-${OTHER}`, OTHER);
    h.runner.containers.set('unrelated', undefined);

    await runCleanup(h.deps);

    assert.deepEqual(h.core.failures, []);
    assert.deepEqual(h.runner.ops(), ['inspect', 'kill', 'remove', 'inspect']);
    assert.ok(h.runner.calls.every((call) => call.target === NAME));
    assert.deepEqual([...h.runner.containers.keys()].sort(), [`devopsshield-${OTHER}`, 'unrelated']);
    assert.ok(h.core.infos.includes(message('CleanupRemoved', NAME)));
    assert.equal(fs.existsSync(privateDir), false);
    assert.equal(fs.existsSync(otherDir), true);
  });

  it('reports an already removed container', async () => {
    const h = cleanupHarness(root, { [STATE_OWNER]: OWNER });
    await runCleanup(h.deps);
    assert.deepEqual(h.runner.ops(), ['inspect']);
    assert.deepEqual(h.core.infos, [message('CleanupAbsent', NAME)]);
    assert.deepEqual(h.core.failures, []);
  });

  it('leaves a same-named container with a different owner label untouched', async () => {
    const h = cleanupHarness(root, { [STATE_OWNER]: OWNER });
    h.runner.containers.set(NAME, OTHER);
    await runCleanup(h.deps);
    assert.deepEqual(h.runner.ops(), ['inspect']);
    assert.ok(h.runner.containers.has(NAME));
    assert.deepEqual(h.core.warnings, [message('CleanupForeign', NAME)]);
  });

  it('fails when the container state or the docker client is unavailable', async () => {
    const unknown = cleanupHarness(root, { [STATE_OWNER]: OWNER });
    unknown.runner.onInspect = () => Promise.resolve({ state: 'unknown' });
    await runCleanup(unknown.deps);
    assert.deepEqual(unknown.core.warnings, [message('CleanupUnknown', NAME)]);
    assert.deepEqual(unknown.core.failures, [message('ContainerCleanupUnverified', OWNER)]);

    const noDocker = cleanupHarness(root, { [STATE_OWNER]: OWNER });
    noDocker.deps.findDocker = () => undefined;
    await runCleanup(noDocker.deps);
    assert.deepEqual(noDocker.core.failures, [message('ContainerCleanupUnverified', OWNER)]);
  });

  it('fails after the budget when the container never disappears', async () => {
    const h = cleanupHarness(root, { [STATE_OWNER]: OWNER });
    h.runner.containers.set(NAME, OWNER);
    h.runner.onRemove = () => Promise.resolve(ok());
    const started = h.clock.now();
    await runCleanup(h.deps);
    assert.deepEqual(h.core.failures, [message('ContainerCleanupUnverified', OWNER)]);
    assert.ok(h.clock.now() - started >= CLEANUP_BUDGET_MS);
  });

  it('never removes a saved directory outside RUNNER_TEMP/devopsshield/<owner>', async () => {
    const outside = path.join(root, 'elsewhere');
    fs.mkdirSync(outside);
    const h = cleanupHarness(root, { [STATE_OWNER]: OWNER, [STATE_PRIVATE_DIR]: outside });
    await runCleanup(h.deps);
    assert.equal(fs.existsSync(outside), true);

    const noTemp = cleanupHarness(root, { [STATE_OWNER]: OWNER, [STATE_PRIVATE_DIR]: outside });
    noTemp.deps.env = {};
    await runCleanup(noTemp.deps);
    assert.equal(fs.existsSync(outside), true);
  });

  it('reports unexpected errors without throwing', async () => {
    const h = cleanupHarness(root, { [STATE_OWNER]: OWNER });
    h.runner.onInspect = () => Promise.reject(new Error('daemon gone ::error::x'));
    await runCleanup(h.deps);
    assert.equal(h.core.failures.length, 1);
    assert.ok(h.core.failures[0].startsWith('Unexpected error: daemon gone'));
    assert.ok(!h.core.failures[0].includes('::'));

    const plain = cleanupHarness(root, { [STATE_OWNER]: OWNER });
    // eslint-disable-next-line @typescript-eslint/prefer-promise-reject-errors -- exercises the non-Error branch
    plain.runner.onInspect = () => Promise.reject('plain');
    await runCleanup(plain.deps);
    assert.deepEqual(plain.core.failures, ['Unexpected error: plain']);
  });

  it('wires production dependencies', () => {
    const core = new FakeCore();
    const deps = defaultCleanupDeps(core);
    assert.equal(deps.core, core);
    assert.equal(deps.env, process.env);
    assert.ok(deps.createRunner(DOCKER_PATH));
    assert.equal(deps.findDocker(''), undefined);
  });
});
