import type { ReceiptStatus, ResultCounts, SeverityCounts, SeverityThreshold } from './vendor/scanner-core/src';
import { PERMISSIONS_URL } from './messages';

export interface SummaryInput {
  organization: string;
  image: string;
  scannerVersion: string;
  status: ReceiptStatus;
  reasons: readonly string[];
  /** SARIF level counts; rendered only for a complete scan or an observation-mode run without a receipt. */
  counts?: ResultCounts;
  /** Receipt severity counts of a complete scan. */
  severity?: SeverityCounts;
  policy?: { threshold: SeverityThreshold; failed: boolean; matching: number };
  /** Code-scanning results kept, when a code-scanning SARIF was written. */
  codeScanningResults?: number;
}

const MAX_REASONS = 50;

function levelTable(counts: ResultCounts): string[] {
  return [
    '| Level | Count |',
    '| --- | ---: |',
    `| error | ${counts.error} |`,
    `| warning | ${counts.warning} |`,
    `| note | ${counts.note} |`,
    `| **total** | **${counts.total}** |`,
    '',
  ];
}

/** Job summary markdown: verification status, counts only when coverage is verified, and the scanner identity. */
export function renderSummary(input: SummaryInput): string {
  const { organization, image, scannerVersion, status, reasons, counts, severity, policy } = input;
  const lines = [`## DevOps Shield scan of \`${organization}\``, '', `Scan status: **${status}**`, ''];
  if (reasons.length > 0) {
    lines.push('Reasons:', '');
    for (const reason of reasons.slice(0, MAX_REASONS)) {
      lines.push(`* \`${reason}\``);
    }
    if (reasons.length > MAX_REASONS) {
      lines.push(`* ... ${reasons.length - MAX_REASONS} more`);
    }
    lines.push('');
  }
  if (status === 'complete' && severity !== undefined) {
    lines.push(
      '| Severity | Count |',
      '| --- | ---: |',
      `| critical | ${severity.critical} |`,
      `| high | ${severity.high} |`,
      `| medium | ${severity.medium} |`,
      `| low | ${severity.low} |`,
      `| unknown | ${severity.unknown} |`,
      `| **total** | **${severity.total}** |`,
      '',
    );
    if (counts !== undefined) {
      lines.push(...levelTable(counts));
    }
    if (policy !== undefined) {
      lines.push(
        policy.threshold === 'none'
          ? 'Policy: `fail-on-severity: none` (findings do not fail the step).'
          : `Policy: \`fail-on-severity: ${policy.threshold}\` **${policy.failed ? 'failed' : 'passed'}** (${policy.matching} findings at or above the threshold).`,
        '',
      );
    }
    if (input.codeScanningResults !== undefined) {
      lines.push(`Code-scanning SARIF: ${input.codeScanningResults} results with a real file location.`, '');
    }
    lines.push('Coverage verified by the scan receipt.', '');
  } else if (counts !== undefined) {
    lines.push(...levelTable(counts));
    lines.push(
      '> [!IMPORTANT]',
      '> Observation mode: the scanner wrote no receipt and `require-receipt` is `false`. Results reflect only what the token',
      '> could read; an absent observation is not evidence that a control is satisfied.',
      '',
    );
  } else {
    lines.push('Counts are not reported because the scan coverage could not be verified.', '');
  }
  lines.push(
    `Scanner version: ${scannerVersion}`,
    '',
    `Scanner image: \`${image}\``,
    '',
    `Required token permissions: [docs/permissions.md](${PERMISSIONS_URL}).`,
    '',
  );
  return lines.join('\n');
}
