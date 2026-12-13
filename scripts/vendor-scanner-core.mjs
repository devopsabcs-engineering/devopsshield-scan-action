// Refreshes src/vendor/scanner-core from one commit of the extension repository and rewrites scanner-core.lock.json.
// Usage: node scripts/vendor-scanner-core.mjs --source <extension checkout> --commit <40-character sha>
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';

const REPOSITORY = 'https://github.com/devopsabcs-engineering/devopsshield-scanner-extension';
const SOURCE_PATH = 'packages/scanner-core';
const VENDOR_PATH = 'src/vendor/scanner-core';
const DIRECTORIES = ['src', 'tests'];
// receipt.ts imports the vendored receipt schema; its README records the schema provenance.
const EXTENSIONS = ['.ts', '.json', '.md'];
const root = path.resolve(import.meta.dirname, '..');
const vendorDir = path.join(root, ...VENDOR_PATH.split('/'));

const { values } = parseArgs({ options: { source: { type: 'string' }, commit: { type: 'string' } } });
if (!values.source || !/^[0-9a-f]{40}$/.test(values.commit ?? '')) {
  console.error('Usage: --source <extension checkout> --commit <40-character sha>');
  process.exit(2);
}

const git = (...args) => execFileSync('git', ['-C', values.source, ...args], { maxBuffer: 1 << 26 });
const names = git('ls-tree', '-r', '--name-only', values.commit, '--', ...DIRECTORIES.map((dir) => `${SOURCE_PATH}/${dir}`))
  .toString('utf8')
  .trim()
  .split('\n')
  .filter((name) => EXTENSIONS.some((extension) => name.endsWith(extension)))
  .sort();

fs.rmSync(vendorDir, { recursive: true, force: true });
const files = {};
for (const name of names) {
  const relative = path.posix.relative(SOURCE_PATH, name);
  // Blob bytes, so hashes do not depend on the checkout's line endings.
  const bytes = git('show', `${values.commit}:${name}`);
  const target = path.join(vendorDir, ...relative.split('/'));
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, bytes);
  files[relative] = createHash('sha256').update(bytes).digest('hex');
}

const lock = {
  schema: 'devopsshield.vendor-lock/v1',
  sourceRepository: REPOSITORY,
  sourceCommit: values.commit,
  sourceTree: git('rev-parse', `${values.commit}:${SOURCE_PATH}`).toString('utf8').trim(),
  sourcePath: SOURCE_PATH,
  vendorPath: VENDOR_PATH,
  files,
};
fs.writeFileSync(path.join(root, 'scanner-core.lock.json'), `${JSON.stringify(lock, null, 2)}\n`);
console.log(`Vendored ${names.length} files from ${REPOSITORY}@${values.commit}.`);
