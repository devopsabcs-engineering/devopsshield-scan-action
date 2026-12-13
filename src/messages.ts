export const PERMISSIONS_URL = 'https://github.com/devopsabcs-engineering/devopsshield-scan-action/blob/main/docs/permissions.md';

const TEMPLATES: Record<string, string> = {
  // scanner-core keys
  PlatformUnsupported: "Runner platform '%s' is not supported. The DevOps Shield scanner image is pinned for Linux only; use a Linux runner such as ubuntu-24.04.",
  ImageOverrideInvalid: 'Input image-digest must be docker.io/devopsshield/devopsshield@sha256:<64 lowercase hexadecimal characters>.',
  ImagePinUnavailable: 'This build of the action has no verified DevOps Shield image pin for %s runners.',
  PullingImage: 'Pulling the DevOps Shield image.',
  StartingScanner: 'Starting the DevOps Shield scanner container.',
  ScannerFinished: 'The DevOps Shield scanner container finished.',
  ScanTimedOut: 'The scan did not finish within %s minutes. The owned scanner container was removed.',
  DockerStartFailed: 'The Docker client could not be started (%s).',
  ImagePullFailed: 'Pulling the DevOps Shield image failed (exit code %s).',
  ContainerNameConflict: 'A container with the generated name already exists. It was left untouched.',
  ContainerCleanupUnverified:
    "The scanner container could not be confirmed removed. Remove containers labelled com.devopsshield.owner=%s from the runner's Docker host.",
  ScannerExitCode: 'The DevOps Shield scanner exited with code %s.',
  ReportTooLarge: '%s exceeds the 50 MiB limit. No reports were written.',
  ReportUnexpectedEntries:
    'The scanner output contained %s unexpected entries (links, directories or unknown files). No reports were written.',
  ReportSarifMissing: `The scanner exited without writing DevOpsShield-SecurityScanner-Report.sarif. The v6 scanner writes no report when it collected no evaluation data, which usually means the token could not read the organization or its repositories. Check the token permissions: ${PERMISSIONS_URL}`,
  ReportSarifInvalid: 'The SARIF report is not valid SARIF 2.1.0 JSON. No reports were written.',
  ReportCsvInvalid: 'The CSV report contains JSON instead of CSV. No reports were written.',
  ReportContainsSecret: 'A report contains the supplied token. No reports were written.',
  PublishVerificationFailed: 'The copied report did not match the validated bytes. No reports were written.',
  SeverityThresholdInvalid: "Input fail-on-severity must be one of none, low, medium, high or critical (got '%s').",
  // action keys
  BooleanInputInvalid: 'Input %s must be true or false.',
  ReceiptMissing:
    'The scanner wrote no DevOpsShield-SecurityScanner-Receipt.json. The pinned v6.0.374 scanner predates scan receipts; v2 needs a receipt-bearing scanner release.',
  ReceiptMissingObservation: 'The scanner wrote no scan receipt and require-receipt is false: reporting unverified observations (scan-status incomplete).',
  ScanVerification: 'Scan status: %s%s',
  ScanIncomplete: 'Scan incomplete (status %s): %s. Counts are not reported because the scan coverage could not be verified.',
  VerifiedScanSummary: 'DevOps Shield verified scan: %s findings (%s critical, %s high, %s medium, %s low, %s unknown).',
  SeverityGateFailed: 'Policy failed: %s findings at or above fail-on-severity %s.',
  SeverityGateNeedsReceipt: 'fail-on-severity %s needs a verified scan receipt; the scanner wrote none.',
  CodeScanningWritten: 'Code-scanning SARIF written with %s results that have a real file location (%s posture results excluded).',
  CodeScanningSkipped: 'No code-scanning SARIF was written because the scan is not complete.',
  CodeScanningOutOfScope:
    'No code-scanning SARIF was written: GITHUB_REPOSITORY must belong to the scanned organization, and GITHUB_SHA and GITHUB_WORKSPACE must be set.',
  TokenMissing: 'Input token is required. The Actions GITHUB_TOKEN cannot read organization settings; use a GitHub App installation token or a fine-grained personal access token.',
  OrganizationInvalid: 'Input organization must be a GitHub organization login (letters, digits and hyphens, no leading or trailing hyphen, at most 39 characters).',
  TimeoutInvalid: 'Input timeout-minutes must be a whole number from 1 to 360.',
  GitHubHostUnsupported:
    'GITHUB_API_URL is %s. The DevOps Shield scanner only calls https://api.github.com, so GitHub Enterprise Server and GHE.com hosts are not supported.',
  RunnerTempMissing: 'RUNNER_TEMP is not set; run this action on a GitHub Actions runner.',
  DockerNotFound: 'The docker client was not found on PATH.',
  ImageSelected: 'Scanner image: %s',
  ValidatingReports: 'Validating the scanner reports.',
  SarifFieldsRedacted: 'Removed %s log-bearing SARIF fields before writing the reports.',
  ReportsWritten: 'Reports written to %s.',
  ObservationsSummary:
    'DevOps Shield observations: %s results (%s error, %s warning, %s note). These are observations, not a coverage-verified assessment.',
  SummaryFailed: 'The job summary could not be written: %s',
  ScanCanceled: 'The scan was canceled.',
  UnexpectedError: 'Unexpected error: %s',
  DiagnosticWritten: 'Sanitized scanner output written to %s.',
  PrivateDirCleanupFailed: 'Could not remove the private scan directory %s.',
  CleanupNothingToDo: 'No scanner container was started by this step; nothing to clean up.',
  CleanupRemoved: 'Removed scanner container %s.',
  CleanupAbsent: 'Scanner container %s is not present.',
  CleanupForeign: 'Container %s does not carry this run owner label and was left untouched.',
  CleanupUnknown: 'The state of container %s could not be determined.',
};

/** Formats a message key with `%s` placeholders, falling back to the key itself. */
export function message(key: string, ...args: ReadonlyArray<string | number>): string {
  const template = TEMPLATES[key];
  if (template === undefined) {
    return args.length > 0 ? `${key}: ${args.join(', ')}` : key;
  }
  let index = 0;
  return template.replace(/%s/g, () => String(args[index++] ?? ''));
}
