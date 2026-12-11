/** Failure carrying a task.json message key so modules stay independent of task-lib. */
export class TaskError extends Error {
  constructor(
    public readonly key: string,
    public readonly args: ReadonlyArray<string | number> = [],
  ) {
    super(args.length > 0 ? `${key}: ${args.join(', ')}` : key);
    this.name = 'TaskError';
  }
}

export class CanceledError extends Error {
  constructor() {
    super('ScanCanceled');
    this.name = 'CanceledError';
  }
}
