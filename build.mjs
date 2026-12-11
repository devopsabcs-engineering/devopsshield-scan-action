// Bundles the main and post entry points into self-contained dist/index.js and dist/cleanup.js.
import fs from 'node:fs';
import path from 'node:path';
import { build } from 'esbuild';

const root = import.meta.dirname;
const dist = path.join(root, 'dist');

fs.rmSync(dist, { recursive: true, force: true });

for (const [entry, outfile] of [
  ['entry-main.ts', 'index.js'],
  ['entry-cleanup.ts', 'cleanup.js'],
]) {
  await build({
    entryPoints: [path.join(root, 'src', entry)],
    outfile: path.join(dist, outfile),
    bundle: true,
    platform: 'node',
    target: 'node24',
    format: 'cjs',
    legalComments: 'eof',
    charset: 'utf8',
    logLevel: 'warning',
  });
}
