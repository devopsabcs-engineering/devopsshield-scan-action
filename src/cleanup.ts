import * as path from 'node:path';
import { CliDockerRunner, type Clock, type DockerRunner, OWNER_LABEL, removePrivateDir, systemClock } from './vendor/scanner-core/src';
import { type ActionsCore, STATE_OWNER, STATE_PRIVATE_DIR } from './core-api';
import { message } from './messages';
import { sanitizeForActions } from './sanitize';
import { findExecutable } from './which';

export interface CleanupDeps {
  core: ActionsCore;
  env: NodeJS.ProcessEnv;
  clock: Clock;
  createRunner(dockerPath: string): DockerRunner;
  findDocker(pathValue: string | undefined): string | undefined;
}

export function defaultCleanupDeps(core: ActionsCore): CleanupDeps {
  return {
    core,
    env: process.env,
    clock: systemClock,
    createRunner: (dockerPath) => new CliDockerRunner(dockerPath),
    findDocker: (pathValue) => findExecutable('docker', pathValue),
  };
}

export const CLEANUP_BUDGET_MS = 30_000;
const POLL_INTERVAL_MS = 500;
const OWNER_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/**
 * The main step names its only container `devopsshield-<owner>` and labels it OWNER_LABEL=<owner>;
 * a container with that name is removed only when the label matches.
 */
async function removeOwnedContainer(deps: CleanupDeps, owner: string): Promise<void> {
  const { core, clock } = deps;
  const dockerPath = deps.findDocker(deps.env.PATH);
  if (dockerPath === undefined) {
    core.setFailed(message('ContainerCleanupUnverified', owner));
    return;
  }
  const runner = deps.createRunner(dockerPath);
  const name = `devopsshield-${owner}`;
  const deadline = clock.now() + CLEANUP_BUDGET_MS;
  const remaining = (): number => Math.max(0, deadline - clock.now());

  let state = await runner.inspect(name, { timeoutMs: remaining() });
  if (state.state === 'absent') {
    core.info(message('CleanupAbsent', name));
    return;
  }
  if (state.state === 'unknown') {
    core.warning(message('CleanupUnknown', name));
    core.setFailed(message('ContainerCleanupUnverified', owner));
    return;
  }
  if (state.owner !== owner) {
    core.warning(message('CleanupForeign', name));
    return;
  }
  await runner.kill(name, { timeoutMs: remaining() });
  await runner.remove(name, { timeoutMs: remaining() });
  for (;;) {
    state = await runner.inspect(name, { timeoutMs: remaining() });
    if (state.state === 'absent') {
      core.info(message('CleanupRemoved', name));
      return;
    }
    if (remaining() <= 0) {
      core.setFailed(message('ContainerCleanupUnverified', owner));
      return;
    }
    await clock.sleep(Math.min(POLL_INTERVAL_MS, remaining()));
  }
}

/** Accepts only the `<RUNNER_TEMP>/devopsshield/<owner>` directory the main step created. */
function ownedPrivateDir(env: NodeJS.ProcessEnv, owner: string, saved: string): string | undefined {
  const runnerTemp = env.RUNNER_TEMP ?? '';
  if (saved === '' || runnerTemp === '') {
    return undefined;
  }
  const expected = path.join(runnerTemp, 'devopsshield', owner);
  return path.resolve(saved) === path.resolve(expected) ? expected : undefined;
}

export async function runCleanup(deps: CleanupDeps): Promise<void> {
  const { core } = deps;
  const owner = core.getState(STATE_OWNER);
  if (owner === '') {
    core.info(message('CleanupNothingToDo'));
    return;
  }
  if (!OWNER_ID.test(owner)) {
    core.warning(message('CleanupUnknown', sanitizeForActions(`${OWNER_LABEL}=${owner.slice(0, 64)}`, [])));
    return;
  }
  try {
    await removeOwnedContainer(deps, owner);
    const privateDir = ownedPrivateDir(deps.env, owner, core.getState(STATE_PRIVATE_DIR));
    if (privateDir !== undefined && !removePrivateDir(privateDir)) {
      core.warning(message('PrivateDirCleanupFailed', privateDir));
    }
  } catch (error) {
    const text = error instanceof Error ? error.message : String(error);
    core.setFailed(message('UnexpectedError', sanitizeForActions(text, [])));
  }
}
