/** The subset of @actions/core the action uses; injected so tests run without the runner. */
export interface ActionsCore {
  getInput(name: string): string;
  setSecret(secret: string): void;
  setOutput(name: string, value: string | number): void;
  setFailed(message: string): void;
  info(message: string): void;
  warning(message: string): void;
  saveState(name: string, value: string): void;
  getState(name: string): string;
}

export const STATE_OWNER = 'devopsshield-owner';
export const STATE_PRIVATE_DIR = 'devopsshield-private-dir';
