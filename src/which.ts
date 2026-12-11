import * as fs from 'node:fs';
import * as path from 'node:path';

/** Resolves an executable on PATH the way a POSIX shell would; returns undefined when absent. */
export function findExecutable(name: string, pathValue: string | undefined, delimiter = path.delimiter): string | undefined {
  for (const dir of (pathValue ?? '').split(delimiter)) {
    if (dir === '' || !path.isAbsolute(dir)) {
      continue;
    }
    const candidate = path.join(dir, name);
    try {
      if (fs.statSync(candidate).isFile()) {
        fs.accessSync(candidate, fs.constants.X_OK);
        return candidate;
      }
    } catch {
      // Not here; keep looking.
    }
  }
  return undefined;
}
