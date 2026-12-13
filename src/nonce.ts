import { randomBytes } from 'node:crypto';
import type { DockerRunner, ExecOptions, ExecResult } from './vendor/scanner-core/src';

export const NONCE_ENV = 'dosRunNonce';

/** 256 random bits, base64url: matches the receipt schema's `^[A-Za-z0-9_-]{32,128}$`. */
export function newNonce(): string {
  return randomBytes(32).toString('base64url');
}

/**
 * Passes the run nonce to the scanner container the same way scanner-core passes the token: the name in
 * `docker run` argv, the value only in the docker client's environment.
 */
export function withRunNonce(runner: DockerRunner, nonce: string): DockerRunner {
  return {
    pull: (image, options) => runner.pull(image, options),
    run: (args: readonly string[], options: ExecOptions): Promise<ExecResult> => {
      // The image reference is the last argument; environment flags must precede it.
      const withEnv = [...args.slice(0, -1), '-e', NONCE_ENV, ...args.slice(-1)];
      return runner.run(withEnv, { ...options, secretEnv: { ...options.secretEnv, [NONCE_ENV]: nonce } });
    },
    inspect: (name, options) => runner.inspect(name, options),
    stop: (name, graceSeconds, options) => runner.stop(name, graceSeconds, options),
    kill: (name, options) => runner.kill(name, options),
    remove: (name, options) => runner.remove(name, options),
  };
}
