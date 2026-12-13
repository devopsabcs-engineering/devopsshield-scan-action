import { isPinnedReference, type SeverityThreshold, TaskError } from './vendor/scanner-core/src';

const DEFAULT_TIMEOUT_MINUTES = 60;
export const MAX_TIMEOUT_MINUTES = 360;
export const GITHUB_DOT_COM_API = 'https://api.github.com';
// GitHub logins: alphanumerics and hyphens, no leading or trailing hyphen, at most 39 characters.
const ORGANIZATION = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/;

export function parseOrganization(raw: string): string {
  const value = raw.trim();
  if (!ORGANIZATION.test(value)) {
    throw new TaskError('OrganizationInvalid');
  }
  return value;
}

export function parseTimeoutMinutes(raw: string): number {
  const value = raw.trim();
  if (value === '') {
    return DEFAULT_TIMEOUT_MINUTES;
  }
  const minutes = /^\d{1,3}$/.test(value) ? Number(value) : NaN;
  if (!(minutes >= 1 && minutes <= MAX_TIMEOUT_MINUTES)) {
    throw new TaskError('TimeoutInvalid');
  }
  return minutes;
}

/** Returns the override, or undefined when empty; anything but a pinned devopsshield digest is rejected. */
export function parseImageDigest(raw: string): string | undefined {
  const value = raw.trim();
  if (value === '') {
    return undefined;
  }
  if (!isPinnedReference(value)) {
    throw new TaskError('ImageOverrideInvalid');
  }
  return value;
}

const SEVERITY_THRESHOLDS: readonly SeverityThreshold[] = ['none', 'low', 'medium', 'high', 'critical'];

export function parseSeverityThreshold(raw: string): SeverityThreshold {
  const value = raw.trim().toLowerCase();
  if (value === '') {
    return 'none';
  }
  if (!(SEVERITY_THRESHOLDS as readonly string[]).includes(value)) {
    throw new TaskError('SeverityThresholdInvalid', [raw.trim().slice(0, 20)]);
  }
  return value as SeverityThreshold;
}

/** Parses a boolean input the way the runner documents (`true`/`false`, any case); empty takes the default. */
export function parseBooleanInput(name: string, raw: string, defaultValue: boolean): boolean {
  const value = raw.trim().toLowerCase();
  if (value === '') {
    return defaultValue;
  }
  if (value !== 'true' && value !== 'false') {
    throw new TaskError('BooleanInputInvalid', [name]);
  }
  return value === 'true';
}

/** The v6 scanner hard-codes api.github.com, so GitHub Enterprise Server and GHE.com hosts cannot be scanned. */
export function requireGitHubDotCom(apiUrl: string | undefined): void {
  const value = (apiUrl ?? '').trim().replace(/\/+$/, '');
  if (value !== GITHUB_DOT_COM_API) {
    throw new TaskError('GitHubHostUnsupported', [value === '' ? '(unset)' : value.slice(0, 200)]);
  }
}
