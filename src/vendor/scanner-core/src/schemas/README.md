# Vendored schemas

`scan-receipt.v1.schema.json` is a byte-for-byte copy of the producer contract. Do not edit it here;
update it from the producer and record the new source below.

| Field | Value |
| --- | --- |
| Source repository | `devopsabcs-engineering/Cad4DevOps-Cad4DevOps` |
| Source path | `src/Cad4DevOps.ADO.Compliance.Services/ScanReceipts/scan-receipt.v1.schema.json` |
| Source commit | `a30366e4c6ba2afbcec2f4472ecdfd8018492bdc` (branch `feature/2653-scan-receipt`, AB#2653) |
| Git blob | `a8fd8a9d69091fd7585d79ed6c71967807105843` |
| SHA-256 (LF) | `02fdb76fb9c2e7ee8c69b644cefdad94287da4a8dd6c81071e22cb665f3a0e37` |

`src/receipt.ts` validates receipts against this file with a small interpreter for the JSON Schema
keywords the file uses. An unsupported keyword is reported as `schemaUnsupported`, never ignored, so a
schema update that adds one fails the unit tests instead of weakening validation.

## Severity mapping

The producer counts non-compliant evaluations by policy severity in `findings.bySeverity`:
`critical`, `high`, `medium`, `low`, and `unknown` for a policy without a severity. SARIF levels merge
Critical and High into `error` (Medium is `warning`, Low is `note`), so `severityGate` reads the receipt
counts, never SARIF levels.

| Threshold | Fails when the scan has any finding of severity |
| --- | --- |
| `none` | never |
| `low` | low, medium, high, critical or unknown |
| `medium` | medium, high, critical or unknown |
| `high` | high, critical or unknown |
| `critical` | critical or unknown |

A finding of unknown severity fails every threshold except `none`. Apply the gate only to a `complete`
verification.
