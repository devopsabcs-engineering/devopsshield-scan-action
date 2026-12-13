import * as fs from 'node:fs';
import * as path from 'node:path';
import { MAX_RECEIPT_BYTES, RECEIPT_NAME } from './vendor/scanner-core/src';

export type TakenReceipt = { state: 'missing' } | { state: 'unreadable' } | { state: 'present'; bytes: Buffer };

/**
 * Reads the scanner's receipt as a bounded regular file and removes it from the scan directory, so
 * scanner-core's report collection (which accepts only the two report names) still rejects anything else.
 */
export function takeReceipt(privateDir: string): TakenReceipt {
  const file = path.join(privateDir, RECEIPT_NAME);
  let stat: fs.Stats;
  try {
    stat = fs.lstatSync(file);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
      return { state: 'missing' };
    }
    throw error;
  }
  if (!stat.isFile()) {
    // Left in place: report collection then rejects the run as an unexpected entry.
    return { state: 'unreadable' };
  }
  let taken: TakenReceipt = { state: 'unreadable' };
  if (stat.size <= MAX_RECEIPT_BYTES) {
    const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0));
    try {
      const bytes = fs.readFileSync(fd);
      if (fs.fstatSync(fd).isFile() && bytes.length <= MAX_RECEIPT_BYTES) {
        taken = { state: 'present', bytes };
      }
    } finally {
      fs.closeSync(fd);
    }
  }
  fs.rmSync(file, { force: true });
  return taken;
}
