import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { MAX_REPORT_BYTES } from './vendor/scanner-core/src';

export const CODE_SCANNING_SARIF_NAME = 'DevOpsShield-CodeScanning.sarif';

export interface CodeScanningContext {
  organization: string;
  /** `GITHUB_REPOSITORY` (owner/name). */
  repository: string;
  /** `GITHUB_SHA`, the commit checked out in the workspace. */
  sha: string;
  /** `GITHUB_WORKSPACE`, the checkout root. */
  workspace: string;
}

export interface CodeScanningSarif {
  bytes: Buffer;
  kept: number;
  dropped: number;
}

type Json = Record<string, unknown>;

const LEVELS = new Set(['none', 'note', 'warning', 'error']);

function isObject(value: unknown): value is Json {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/** True when the workflow repository belongs to the scanned organization and the checkout is known. */
export function codeScanningInScope(context: CodeScanningContext): boolean {
  const [owner, name, extra] = context.repository.split('/');
  return (
    extra === undefined &&
    name !== undefined &&
    name !== '' &&
    owner.toLowerCase() === context.organization.toLowerCase() &&
    /^[0-9a-f]{40}$/i.test(context.sha) &&
    context.workspace !== '' &&
    path.isAbsolute(context.workspace)
  );
}

/** Repository-relative path segments, or undefined for absolute, schemed, traversing or Windows-style URIs. */
function relativeSegments(uri: string): string[] | undefined {
  if (uri === '' || uri.startsWith('/') || uri.includes('\\') || uri.includes(':') || uri.includes('?') || uri.includes('#')) {
    return undefined;
  }
  let decoded: string;
  try {
    decoded = decodeURIComponent(uri);
  } catch {
    return undefined;
  }
  const segments = decoded.split('/');
  if (decoded.includes('\\') || segments.some((segment) => segment === '' || segment === '.' || segment === '..')) {
    return undefined;
  }
  return segments;
}

/** The checked-out file's line count when it is a regular file inside the workspace, else undefined. */
function lineCount(workspace: string, segments: string[]): number | undefined {
  try {
    const root = fs.realpathSync(workspace);
    const file = path.join(root, ...segments);
    const stat = fs.lstatSync(file);
    if (!stat.isFile() || stat.size > MAX_REPORT_BYTES) {
      return undefined;
    }
    const real = fs.realpathSync(file);
    if (real !== file || !real.startsWith(root + path.sep)) {
      return undefined;
    }
    const text = fs.readFileSync(file, 'utf8');
    return text === '' ? 0 : text.split('\n').length - (text.endsWith('\n') ? 1 : 0);
  } catch {
    return undefined;
  }
}

interface Located {
  uri: string;
  startLine: number;
}

function realLocation(result: Json, context: CodeScanningContext): Located | undefined {
  const properties = isObject(result.properties) ? result.properties : {};
  if (typeof properties.commitSha !== 'string' || properties.commitSha.toLowerCase() !== context.sha.toLowerCase()) {
    return undefined;
  }
  const location = Array.isArray(result.locations) ? (result.locations as unknown[])[0] : undefined;
  const physical = isObject(location) && isObject(location.physicalLocation) ? location.physicalLocation : undefined;
  const artifact = physical !== undefined && isObject(physical.artifactLocation) ? physical.artifactLocation : undefined;
  const region = physical !== undefined && isObject(physical.region) ? physical.region : undefined;
  if (artifact === undefined || region === undefined || typeof artifact.uri !== 'string') {
    return undefined;
  }
  if (artifact.uriBaseId !== undefined && artifact.uriBaseId !== '%SRCROOT%') {
    return undefined;
  }
  const startLine = region.startLine;
  const segments = relativeSegments(artifact.uri);
  if (segments === undefined || typeof startLine !== 'number' || !Number.isInteger(startLine) || startLine < 1) {
    return undefined;
  }
  const lines = lineCount(context.workspace, segments);
  if (lines === undefined || startLine > lines) {
    return undefined;
  }
  return { uri: segments.join('/'), startLine };
}

/**
 * Builds a code-scanning SARIF from a validated scanner SARIF, keeping only results bound to a real file and
 * line of the checked-out commit (`properties.commitSha` equal to `GITHUB_SHA`). Posture findings about
 * organization or repository settings have no such location and are always dropped. Call only for a
 * complete scan: an upload, even an empty one, replaces the previous results for its category.
 */
export function buildCodeScanningSarif(document: Json, context: CodeScanningContext): CodeScanningSarif {
  const rules = new Map<string, unknown>();
  const results: Json[] = [];
  let dropped = 0;
  for (const run of document.runs as unknown[]) {
    if (!isObject(run)) {
      continue;
    }
    const driver = isObject(run.tool) && isObject(run.tool.driver) ? run.tool.driver : {};
    const driverRules = Array.isArray(driver.rules) ? (driver.rules as unknown[]) : [];
    for (const result of Array.isArray(run.results) ? (run.results as unknown[]) : []) {
      const located = isObject(result) && typeof result.ruleId === 'string' ? realLocation(result, context) : undefined;
      if (!isObject(result) || located === undefined) {
        dropped++;
        continue;
      }
      const ruleId = result.ruleId as string;
      const rule = driverRules.find((candidate) => isObject(candidate) && candidate.id === ruleId);
      if (!rules.has(ruleId)) {
        rules.set(ruleId, isObject(rule) ? rule : { id: ruleId });
      }
      const text = isObject(result.message) && typeof result.message.text === 'string' ? result.message.text : ruleId;
      const fingerprint = createHash('sha256').update(`${ruleId}|${context.repository.toLowerCase()}|${located.uri}|${located.startLine}`).digest('hex');
      results.push({
        ruleId,
        level: typeof result.level === 'string' && LEVELS.has(result.level) ? result.level : 'warning',
        message: { text },
        locations: [{ physicalLocation: { artifactLocation: { uri: located.uri }, region: { startLine: located.startLine } } }],
        partialFingerprints: { 'devopsshield/v1': fingerprint },
      });
    }
  }
  const sarif = {
    version: '2.1.0',
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [
      {
        tool: { driver: { name: 'DevOps Shield', rules: [...rules.values()] } },
        automationDetails: { id: `devopsshield/github/${context.organization.toLowerCase()}/` },
        results,
      },
    ],
  };
  return { bytes: Buffer.from(`${JSON.stringify(sarif, null, 2)}\n`, 'utf8'), kept: results.length, dropped };
}
