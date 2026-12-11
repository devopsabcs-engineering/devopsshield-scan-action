import type { ResultCounts } from './vendor/scanner-core/src';
import { PERMISSIONS_URL } from './messages';

export interface SummaryInput {
  organization: string;
  image: string;
  scannerVersion: string;
  counts: ResultCounts;
}

/** Job summary markdown: counts by SARIF level, the scanner identity and the observation disclaimer. */
export function renderSummary({ organization, image, scannerVersion, counts }: SummaryInput): string {
  return [
    `## DevOps Shield observations for \`${organization}\``,
    '',
    '| Level | Count |',
    '| --- | ---: |',
    `| error | ${counts.error} |`,
    `| warning | ${counts.warning} |`,
    `| note | ${counts.note} |`,
    `| **total** | **${counts.total}** |`,
    '',
    `Scanner version: ${scannerVersion}`,
    '',
    `Scanner image: \`${image}\``,
    '',
    '> [!IMPORTANT]',
    '> Observation mode. Results reflect only what the supplied token could read. The scanner treats missing permissions as',
    '> non-fatal, so controls the token cannot read can be omitted without an error. An absent observation is not evidence',
    `> that a control is satisfied. See the [required permissions](${PERMISSIONS_URL}).`,
    '',
  ].join('\n');
}
