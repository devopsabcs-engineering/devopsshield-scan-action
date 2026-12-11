import { sanitizeText } from './vendor/scanner-core/src';

/** Breaks `::` and `##` so relayed text cannot form GitHub (`::cmd::`) or Azure-style (`##[cmd]`) workflow commands. */
export function neutralizeWorkflowCommands(text: string): string {
  let out = text;
  let previous: string;
  do {
    previous = out;
    out = out.replace(/::/g, ': :').replace(/##/g, '# #');
  } while (out !== previous);
  return out;
}

/** Makes untrusted child text inert for GitHub Actions logs and diagnostic files. */
export function sanitizeForActions(text: string, secrets: readonly string[]): string {
  // Mask first so neutralization cannot split a secret past the mask.
  return neutralizeWorkflowCommands(sanitizeText(text, secrets));
}
